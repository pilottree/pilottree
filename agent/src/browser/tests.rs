use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use super::*;

/// A stand-in for the runtime: keeps containers by name, answers what
/// Docker answers, and notes every request.
#[derive(Default)]
struct Fake {
    /// name → (running, what it was made with).
    containers: BTreeMap<String, (bool, Value)>,
    volumes: Vec<String>,
    asked: Vec<String>,
    /// The images that are on the machine.
    images: Vec<String>,
}

impl Fake {
    fn answer(&mut self, method: &str, path: &str, body: &str) -> (u16, String) {
        self.asked.push(format!("{method} {path}"));
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["containers", "json"]) => {
                let listed: Vec<Value> = self
                    .containers
                    .values()
                    .map(|(running, made)| {
                        json!({ "State": if *running { "running" } else { "exited" }, "Labels": made["Labels"] })
                    })
                    // Something that is nobody's browser.
                    .chain([json!({ "State": "running", "Labels": { "com.docker.compose.project": "shop" } })])
                    .chain([json!({ "State": "running", "Labels": null })])
                    .collect();
                (200, Value::from(listed).to_string())
            }
            ("POST", ["containers", "create"]) => {
                let made: Value = serde_json::from_str(body).unwrap();
                let name = query.trim_start_matches("name=").to_owned();
                if !self
                    .images
                    .iter()
                    .any(|image| made["Image"] == image.as_str())
                {
                    return (404, json!({ "message": "No such image" }).to_string());
                }
                if self.containers.contains_key(&name) {
                    return (409, json!({ "message": "that name is in use" }).to_string());
                }
                for bind in made["HostConfig"]["Binds"].as_array().unwrap() {
                    let volume = bind.as_str().unwrap().split(':').next().unwrap().to_owned();
                    if !self.volumes.contains(&volume) {
                        self.volumes.push(volume);
                    }
                }
                self.containers.insert(name, (false, made));
                (201, json!({ "Id": "c" }).to_string())
            }
            ("POST", ["containers", name, action @ ("start" | "stop")]) => {
                match self.containers.get_mut(*name) {
                    Some(container) => {
                        let run = *action == "start";
                        if container.0 == run {
                            (304, String::new())
                        } else {
                            container.0 = run;
                            (204, String::new())
                        }
                    }
                    None => (404, json!({ "message": "no such container" }).to_string()),
                }
            }
            ("DELETE", ["containers", name]) => {
                if self.containers.remove(*name).is_some() {
                    (204, String::new())
                } else {
                    (404, json!({ "message": "no such container" }).to_string())
                }
            }
            ("DELETE", ["volumes", name]) => {
                if self.containers.values().any(|(_, made)| {
                    made["HostConfig"]["Binds"][0]
                        .as_str()
                        .is_some_and(|bind| bind.starts_with(&format!("{name}:")))
                }) {
                    return (409, json!({ "message": "volume is in use" }).to_string());
                }
                let before = self.volumes.len();
                self.volumes.retain(|volume| volume != name);
                (
                    if self.volumes.len() < before {
                        204
                    } else {
                        404
                    },
                    String::new(),
                )
            }
            _ => (
                500,
                json!({ "message": format!("not played: {method} {path}") }).to_string(),
            ),
        }
    }
}

struct World {
    dir: PathBuf,
    fake: Arc<Mutex<Fake>>,
    inner: Arc<Inner>,
    out: mpsc::Receiver<Up>,
}

fn world(change: impl FnOnce(&mut Browser)) -> World {
    let dir = std::env::temp_dir().join(format!("pt-agent-browser-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("runtime.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let fake = Arc::new(Mutex::new(Fake {
        images: vec![
            "pilottree-browser:1".to_owned(),
            "pilottree-browser:2".to_owned(),
        ],
        ..Fake::default()
    }));
    let playing = Arc::clone(&fake);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            let (head, body) = loop {
                let read = stream.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .map_or(0, |length| length.parse().unwrap());
                    if body.len() >= length {
                        break (head.to_owned(), body.to_owned());
                    }
                }
            };
            let mut first = head.lines().next().unwrap().split(' ');
            let (method, path) = (first.next().unwrap(), first.next().unwrap());
            let (status, answer) = locked(&playing).answer(method, path, &body);
            let answer = format!("HTTP/1.0 {status} X\r\n\r\n{answer}");
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    let mut config = Browser {
        image: "pilottree-browser:1".to_owned(),
        address: "203.0.113.7".to_owned(),
        ports: "52000-52002".to_owned(),
        ..Browser::default()
    };
    change(&mut config);
    let (out, received) = mpsc::channel(64);
    World {
        dir,
        fake,
        inner: Arc::new(Inner {
            config,
            socket,
            out,
            tunnels: Mutex::default(),
        }),
        out: received,
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn spec(n: u128, run: bool) -> BrowserSpec {
    BrowserSpec {
        id: Uuid::from_u128(n),
        account: format!("user{n}"),
        run,
        secret: format!("secret-{n}"),
        home: "https://pilottree.example.com/entrances".to_owned(),
    }
}

fn asked(world: &World) -> Vec<String> {
    std::mem::take(&mut locked(&world.fake).asked)
}

#[tokio::test]
async fn a_browser_is_made_once_started_and_stopped_and_keeps_what_it_holds() {
    let world = world(|_| {});
    let one = name(Uuid::from_u128(1));

    let states = world.inner.settle(&[spec(1, true)]).await;
    assert_eq!(states.len(), 1);
    assert_eq!(
        (states[0].state, states[0].port),
        (BrowserRun::Running, 52000)
    );
    assert_eq!(
        asked(&world),
        [
            "GET /containers/json?all=true".to_owned(),
            format!("POST /containers/create?name={one}"),
            format!("POST /containers/{one}/start"),
        ]
    );
    let made = locked(&world.fake).containers[&one].1.clone();
    assert_eq!(made["Image"], "pilottree-browser:1");
    assert_eq!(made["Hostname"], "browser");
    // What it is signed in to is in a volume of its own.
    assert_eq!(
        made["HostConfig"]["Binds"],
        json!([format!("{one}:/home/neko/.config/chromium")])
    );
    // Only the port its picture is sent from is published on the machine.
    assert_eq!(
        made["HostConfig"]["PortBindings"],
        json!({ "52000/udp": [{ "HostIp": "", "HostPort": "52000" }], "52000/tcp": [{ "HostIp": "", "HostPort": "52000" }] })
    );
    assert_eq!(made["HostConfig"]["Memory"], 2u64 << 30);
    assert_eq!(made["HostConfig"]["NanoCpus"], 2_000_000_000u64);
    assert_eq!(made["HostConfig"]["ShmSize"], 2u64 << 30);
    let env: Vec<&str> = made["Env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect();
    for line in [
        "NEKO_SERVER_BIND=:8080",
        "NEKO_WEBRTC_UDPMUX=52000",
        "NEKO_WEBRTC_TCPMUX=52000",
        "NEKO_WEBRTC_NAT1TO1=203.0.113.7",
        "NEKO_MEMBER_MULTIUSER_USER_PASSWORD=secret-1",
        "PT_BROWSER_HOME=https://pilottree.example.com/entrances",
    ] {
        assert!(env.contains(&line), "{line}");
    }
    let token = format!("NEKO_SESSION_API_TOKEN={}", spec(1, true).api_token());
    assert!(env.contains(&token.as_str()));

    // Told the same again: nothing is done.
    world.inner.settle(&[spec(1, true)]).await;
    assert_eq!(asked(&world), ["GET /containers/json?all=true"]);

    // Not to run: stopped, not removed.
    let states = world.inner.settle(&[spec(1, false)]).await;
    assert_eq!(states[0].state, BrowserRun::Stopped);
    assert_eq!(
        asked(&world)[1],
        format!("POST /containers/{one}/stop?t=10")
    );
    assert!(locked(&world.fake).containers.contains_key(&one));

    // To run again: started, not made again; on the port it had.
    let states = world.inner.settle(&[spec(1, true)]).await;
    assert_eq!(
        (states[0].state, states[0].port),
        (BrowserRun::Running, 52000)
    );
    assert_eq!(
        asked(&world),
        [
            "GET /containers/json?all=true".to_owned(),
            format!("POST /containers/{one}/start")
        ]
    );

    // No longer listed at all: stopped, and still there with its volume.
    assert!(world.inner.settle(&[]).await.is_empty());
    assert!(!locked(&world.fake).containers[&one].0);
    assert_eq!(locked(&world.fake).volumes, std::slice::from_ref(&one));
}

#[tokio::test]
async fn each_has_a_port_of_its_own_and_the_machine_runs_only_so_many() {
    let world = world(|config| config.max = 2);
    let states = world
        .inner
        .settle(&[spec(1, true), spec(2, true), spec(3, true)])
        .await;
    assert_eq!(
        states
            .iter()
            .map(|state| (state.state, state.port))
            .collect::<Vec<_>>(),
        [
            (BrowserRun::Running, 52000),
            (BrowserRun::Running, 52001),
            (BrowserRun::Failed, 0)
        ]
    );
    assert_eq!(
        states[2].error,
        "this machine runs no more than 2 browsers at once"
    );
    // One stops: there is room, and a port nobody has.
    let states = world
        .inner
        .settle(&[spec(1, false), spec(2, true), spec(3, true)])
        .await;
    assert_eq!(
        states
            .iter()
            .map(|state| (state.state, state.port))
            .collect::<Vec<_>>(),
        [
            (BrowserRun::Stopped, 52000),
            (BrowserRun::Running, 52001),
            (BrowserRun::Running, 52002)
        ]
    );
    // Every port is someone's: a fourth cannot be made.
    let world = self::world(|config| {
        config.max = 9;
        config.ports = "52000-52000".to_owned();
    });
    let states = world.inner.settle(&[spec(1, true), spec(2, true)]).await;
    assert_eq!(
        states[1].error,
        "every port this machine keeps for browsers is taken"
    );
}

#[tokio::test]
async fn one_made_with_something_else_is_made_again_around_what_it_holds() {
    let mut world = world(|_| {});
    world.inner.settle(&[spec(1, true)]).await;
    world.inner.settle(&[spec(1, false)]).await;
    asked(&world);
    let one = name(Uuid::from_u128(1));
    // The machine's owner names a newer image.
    let mut config = world.inner.config.clone();
    config.image = "pilottree-browser:2".to_owned();
    let (out, received) = mpsc::channel(64);
    world.out = received;
    world.inner = Arc::new(Inner {
        config,
        socket: world.inner.socket.clone(),
        out,
        tunnels: Mutex::default(),
    });
    let states = world.inner.settle(&[spec(1, true)]).await;
    assert_eq!(
        (states[0].state, states[0].port),
        (BrowserRun::Running, 52000)
    );
    assert_eq!(
        asked(&world),
        [
            "GET /containers/json?all=true".to_owned(),
            format!("DELETE /containers/{one}?force=true"),
            format!("POST /containers/create?name={one}"),
            format!("POST /containers/{one}/start"),
        ]
    );
    assert_eq!(
        locked(&world.fake).containers[&one].1["Image"],
        "pilottree-browser:2"
    );
    assert_eq!(locked(&world.fake).volumes, [one]);
}

#[tokio::test]
async fn an_image_that_is_not_there_is_said_and_never_fetched() {
    let world = world(|config| config.image = "somewhere/else:latest".to_owned());
    let states = world.inner.settle(&[spec(1, true)]).await;
    assert_eq!(states[0].state, BrowserRun::Failed);
    assert!(
        states[0]
            .error
            .starts_with("the image `somewhere/else:latest` is not on this machine")
    );
    assert!(!asked(&world).iter().any(|asked| asked.contains("/images/")));
}

#[tokio::test]
async fn removing_a_browser_removes_what_it_held() {
    let world = world(|_| {});
    world.inner.settle(&[spec(1, true), spec(2, true)]).await;
    let (one, two) = (name(Uuid::from_u128(1)), name(Uuid::from_u128(2)));
    asked(&world);
    assert_eq!(world.inner.purge(Uuid::from_u128(1)).await, Ok(()));
    assert_eq!(
        asked(&world),
        [
            format!("DELETE /containers/{one}?force=true&v=true"),
            format!("DELETE /volumes/{one}")
        ]
    );
    {
        let fake = locked(&world.fake);
        assert!(!fake.containers.contains_key(&one));
        // Nobody else's.
        assert_eq!(fake.volumes, std::slice::from_ref(&two));
        assert!(fake.containers[&two].0);
    }
    // One that was never made: nothing to remove, and that is fine.
    assert_eq!(world.inner.purge(Uuid::from_u128(9)).await, Ok(()));
}

#[tokio::test]
async fn the_module_says_how_each_is_and_when_one_is_gone() {
    let mut world = world(|_| {});
    let (commands, received) = mpsc::channel(8);
    tokio::spawn(Arc::clone(&world.inner).run(received));
    let out = &mut world.out;
    commands
        .send(Command::Browsers(vec![spec(1, true)]))
        .await
        .unwrap();
    let Some(Up::Browsers { browsers }) = out.recv().await else {
        panic!("how each browser is");
    };
    assert_eq!(browsers[0].state, BrowserRun::Running);
    commands
        .send(Command::Purge(Uuid::from_u128(1)))
        .await
        .unwrap();
    assert_eq!(
        out.recv().await,
        Some(Up::BrowserPurged {
            browser: Uuid::from_u128(1),
            error: String::new()
        })
    );
    // A tunnel into a browser that cannot be reached says so.
    let tunnel = Uuid::from_u128(7);
    commands
        .send(Command::TunnelOpen {
            tunnel,
            browser: Uuid::from_u128(1),
            to: BrowserPort::Control,
        })
        .await
        .unwrap();
    let Some(Up::TunnelClosed {
        tunnel: closed,
        reason,
    }) = out.recv().await
    else {
        panic!("the tunnel's end");
    };
    assert_eq!(closed, tunnel);
    assert!(
        reason.starts_with("the browser could not be reached"),
        "{reason}"
    );
}

#[test]
fn a_browser_is_put_on_the_network_the_machine_names() {
    let on = |network: &str| {
        let config = Browser {
            image: "pilottree-browser:1".to_owned(),
            network: network.to_owned(),
            ..Browser::default()
        };
        container(&config, &spec(1, true), 52000)
    };
    // The runtime's own, unless the machine says otherwise.
    let default = on("");
    assert!(default["HostConfig"]["NetworkMode"].is_null());
    assert!(default["HostConfig"]["PortBindings"]["52000/udp"].is_array());
    let named = on("pt-browsers");
    assert_eq!(named["HostConfig"]["NetworkMode"], "pt-browsers");
    assert!(named["HostConfig"]["PortBindings"]["52000/tcp"].is_array());
    // On none it reaches nothing, and nothing of it is published.
    let none = on("none");
    assert_eq!(none["HostConfig"]["NetworkMode"], "none");
    assert!(none["HostConfig"]["PortBindings"].is_null());
    assert_eq!(none["ExposedPorts"], json!({}));
    // Another network is another container.
    assert_ne!(made_of(&default), made_of(&named));
    // The port is opened on the address the machine names, or on all.
    assert_eq!(
        default["HostConfig"]["PortBindings"]["52000/udp"][0]["HostIp"],
        ""
    );
    let config = Browser {
        image: "pilottree-browser:1".to_owned(),
        bind: "192.0.2.9".to_owned(),
        ..Browser::default()
    };
    let bound = container(&config, &spec(1, true), 52000);
    for protocol in ["52000/udp", "52000/tcp"] {
        assert_eq!(
            bound["HostConfig"]["PortBindings"][protocol][0]["HostIp"],
            "192.0.2.9"
        );
    }
}

#[test]
fn only_a_browsers_container_is_ever_touched() {
    let listed = json!([
        { "State": "running", "Labels": { LABEL: Uuid::from_u128(1).to_string(), LABEL_PORT: "52001", LABEL_MADE: "abc" } },
        { "State": "exited", "Labels": { LABEL: "not-an-id" } },
        { "State": "running", "Labels": { "com.docker.compose.service": "web" } },
        { "State": "running" },
    ]);
    let found = found(listed.to_string().as_bytes()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[&Uuid::from_u128(1)],
        Found {
            running: true,
            made: "abc".to_owned(),
            port: 52001
        }
    );
}

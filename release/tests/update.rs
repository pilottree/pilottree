//! `deploy/update/update.sh`, the script that brings an installation to
//! the newest release: run here as it is run on a host, against releases
//! made and signed on the spot, with a stand-in for `docker` that writes
//! down what it was asked.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use pilottree_release::keys;
use sha2::{Digest, Sha256};

/// What stands in for Docker: it says what it was asked, pulls unless told
/// that nothing can be fetched, and brings up any version but the ones
/// named as broken.
const DOCKER: &str = r#"#!/bin/sh
echo "$*" >> "$PT_FAKE/docker.log"
case "$*" in
    "compose version") [ ! -e "$PT_FAKE/no-docker" ] ;;
    *" config --images")
        while [ $# -gt 0 ]; do
            if [ "$1" = -f ]; then sed -n 's/^ *image: *//p' "$2"; fi
            shift
        done ;;
    "pull --quiet "*) [ ! -e "$PT_FAKE/no-pull" ] ;;
    "compose up -d --wait "*)
        echo "up $(cat VERSION)" >> "$PT_FAKE/docker.log"
        if [ -e "$PT_FAKE/broken-$(cat VERSION)" ]; then echo "container pilottree-server-1 is unhealthy"; exit 1; fi ;;
    *) echo "the stand-in for docker was asked something else: $*" >&2; exit 64 ;;
esac
"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../deploy/update/update.sh")
}

/// The files of a release, as an installation holds them.
fn files_of(dir: &Path, version: &str, key_pem: &str, forge: &Path) {
    write(&dir.join("VERSION"), &format!("{version}\n"));
    write(
        &dir.join("compose.yml"),
        &format!(
            "services:\n  server:\n    image: registry.test/pilottree/pilottree@sha256:{}\n  db:\n    image: postgres:18\n",
            hex(&Sha256::digest(version.as_bytes()))
        ),
    );
    write(
        &dir.join("init.sh"),
        &format!(
            "#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\nmkdir -p update/ask update/says secrets\necho {version} >> init.log\n"
        ),
    );
    std::fs::create_dir_all(dir.join("update")).unwrap();
    std::fs::copy(script(), dir.join("update/update.sh")).unwrap();
    write(&dir.join("update/release-key.pem"), key_pem);
    write(
        &dir.join("update/release.env"),
        &format!(
            "PILOTTREE_RELEASE_URL={}\nPILOTTREE_RELEASE_NEWEST={}\n",
            forge.join("download").display(),
            forge.join("newest").display()
        ),
    );
}

struct World {
    root: PathBuf,
    secret: [u8; 32],
    install: PathBuf,
    forge: PathBuf,
}

impl World {
    /// A host with PilotTree `installed` on it, and a place releases are
    /// published that has published nothing yet.
    fn new(installed: &str) -> Self {
        static WORLDS: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "pt-update-{}-{}-{installed}",
            std::process::id(),
            WORLDS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let secret = keys::generate(&root.join("release.key")).unwrap();
        let world = Self {
            install: root.join("install"),
            forge: root.join("forge"),
            root,
            secret,
        };
        files_of(&world.install, installed, &world.key_pem(), &world.forge);
        // What is the owner's, and no release's.
        write(
            &world.install.join("secrets/backup_passphrase"),
            "the owner's",
        );
        write(
            &world.install.join(".env"),
            "PILOTTREE_PUBLIC_URL=https://tree.test\n",
        );
        std::fs::create_dir_all(world.install.join("update/ask")).unwrap();
        std::fs::create_dir_all(world.install.join("update/says")).unwrap();
        std::fs::create_dir_all(world.forge.join("newest")).unwrap();
        write(&world.root.join("bin/docker"), DOCKER);
        std::fs::set_permissions(
            world.root.join("bin/docker"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::create_dir_all(world.root.join("fake")).unwrap();
        world
    }

    fn key_pem(&self) -> String {
        keys::pem(&pilottree_proto::update::public_key(&self.secret))
    }

    /// Publishes a release signed with the release key, and makes it the newest.
    fn publish(&self, version: &str) {
        self.publish_as(version, &self.secret, |_| {}, |list| list);
    }

    /// Publishes a release: signed with `secret`; `spoil` may change the
    /// files after the list was written, `relist` the list before it is signed.
    fn publish_as(
        &self,
        version: &str,
        secret: &[u8; 32],
        spoil: impl FnOnce(&Path),
        relist: impl FnOnce(String) -> String,
    ) {
        let name = format!("pilottree-{version}");
        let made = self.root.join("made");
        let _ = std::fs::remove_dir_all(&made);
        files_of(&made.join(&name), version, &self.key_pem(), &self.forge);
        let at = self.forge.join("download").join(format!("v{version}"));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).unwrap();
        let bundle = at.join(format!("{name}.tar.gz"));
        let packed = Command::new("tar")
            .arg("-czf")
            .arg(&bundle)
            .arg("-C")
            .arg(&made)
            .arg(&name)
            .status()
            .unwrap();
        assert!(packed.success());
        let list = relist(format!(
            "{}  install.sh\n{}  {name}.tar.gz\n",
            hex(&Sha256::digest(b"an installer")),
            hex(&Sha256::digest(std::fs::read(&bundle).unwrap())),
        ));
        spoil(&bundle);
        write(&at.join("SHA256SUMS"), &list);
        write(
            &at.join("SHA256SUMS.sig"),
            &keys::sign_file(secret, list.as_bytes()).unwrap(),
        );
        for file in ["SHA256SUMS", "SHA256SUMS.sig"] {
            std::fs::copy(at.join(file), self.forge.join("newest").join(file)).unwrap();
        }
    }

    /// Runs the script as the host would. Whether it ended well, and what it said.
    fn run(&self, what: &str) -> (bool, String) {
        let path = format!(
            "{}:{}",
            self.root.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let output = Command::new("sh")
            .arg(self.install.join("update/update.sh"))
            .arg(what)
            .env("PATH", path)
            .env("PT_FAKE", self.root.join("fake"))
            // Wherever it is run from: it finds its installation by itself.
            .current_dir(&self.root)
            .output()
            .unwrap();
        (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }

    /// What the console is told.
    fn said(&self) -> BTreeMap<String, String> {
        read(&self.install.join("update/says/status"))
            .lines()
            .map(|line| {
                let (word, value) = line.split_once(' ').unwrap_or((line, ""));
                (word.to_owned(), value.to_owned())
            })
            .collect()
    }

    fn says(&self, word: &str) -> String {
        self.said().get(word).cloned().unwrap_or_default()
    }

    fn installed(&self) -> String {
        read(&self.install.join("VERSION")).trim().to_owned()
    }

    /// What Docker was asked, in order.
    fn docker(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("fake/docker.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Whether anything was fetched from a registry or started.
    fn touched_docker(&self) -> bool {
        self.docker()
            .iter()
            .any(|line| line.starts_with("pull") || line.starts_with("up "))
    }

    fn mark(&self, name: &str) {
        write(&self.root.join("fake").join(name), "");
    }

    fn ask(&self, name: &str, content: &str) {
        write(&self.install.join("update/ask").join(name), content);
    }

    fn asks(&self) -> usize {
        std::fs::read_dir(self.install.join("update/ask"))
            .unwrap()
            .count()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_check_says_which_release_is_the_newest_and_changes_nothing() {
    let world = World::new("0.2.0");
    world.publish("0.2.0");
    let (ok, out) = world.run("check");
    assert!(ok, "{out}");
    assert!(
        out.contains("PilotTree 0.2.0 is the newest release"),
        "{out}"
    );
    assert_eq!(
        (
            world.says("installed"),
            world.says("newest"),
            world.says("newer"),
            world.says("state")
        ),
        (
            "0.2.0".to_owned(),
            "0.2.0".to_owned(),
            "no".to_owned(),
            "idle".to_owned()
        )
    );
    // Run by hand: nobody said that anything watches for the console.
    assert_eq!(world.says("watched"), "no");
    assert!(world.says("checked").parse::<u64>().unwrap() > 1_700_000_000);

    let compose = read(&world.install.join("compose.yml"));
    world.publish("0.3.0");
    let (ok, out) = world.run("check");
    assert!(ok, "{out}");
    assert!(
        out.contains("PilotTree 0.3.0 is out; this is 0.2.0"),
        "{out}"
    );
    assert_eq!(
        (
            world.says("installed"),
            world.says("newest"),
            world.says("newer"),
            world.says("state")
        ),
        (
            "0.2.0".to_owned(),
            "0.3.0".to_owned(),
            "yes".to_owned(),
            "idle".to_owned()
        )
    );
    assert_eq!(world.installed(), "0.2.0");
    assert_eq!(read(&world.install.join("compose.yml")), compose);
    assert_eq!(
        world.docker(),
        Vec::<String>::new(),
        "a check asks Docker nothing"
    );
}

#[test]
fn an_update_installs_the_newest_release_and_leaves_what_is_the_owners() {
    let world = World::new("0.2.1");
    world.publish("0.3.0");
    let (ok, out) = world.run("now");
    assert!(ok, "{out}");
    assert!(
        out.contains("PilotTree is now 0.3.0 (it was 0.2.1)"),
        "{out}"
    );
    assert_eq!(world.installed(), "0.3.0");
    let digest = hex(&Sha256::digest(b"0.3.0"));
    assert!(read(&world.install.join("compose.yml")).contains(&digest));
    // The new release's own setting-up was run; what is the owner's is as it was.
    assert_eq!(read(&world.install.join("init.log")), "0.3.0\n");
    assert_eq!(
        read(&world.install.join("secrets/backup_passphrase")),
        "the owner's"
    );
    assert_eq!(
        read(&world.install.join(".env")),
        "PILOTTREE_PUBLIC_URL=https://tree.test\n"
    );
    assert_eq!(
        (
            world.says("installed"),
            world.says("before"),
            world.says("newer"),
            world.says("state")
        ),
        (
            "0.3.0".to_owned(),
            "0.2.1".to_owned(),
            "no".to_owned(),
            "idle".to_owned()
        )
    );

    // The image the release names by its digest was fetched — that one,
    // not the database's — and only then was anything started.
    let docker = world.docker();
    let pulls: Vec<&String> = docker
        .iter()
        .filter(|line| line.starts_with("pull"))
        .collect();
    assert_eq!(
        pulls,
        [&format!(
            "pull --quiet registry.test/pilottree/pilottree@sha256:{digest}"
        )]
    );
    let pulled = docker
        .iter()
        .position(|line| line.starts_with("pull"))
        .unwrap();
    let started = docker.iter().position(|line| line == "up 0.3.0").unwrap();
    assert!(pulled < started, "{docker:?}");
    assert_eq!(
        docker.iter().filter(|line| line.starts_with("up ")).count(),
        1
    );
    // It read the new release's compose.yml with this installation's .env.
    assert!(
        docker.iter().any(|line| line.starts_with(&format!(
            "compose --project-directory {} -f ",
            world.install.display()
        )) && line.ends_with("/new/compose.yml config --images")),
        "{docker:?}"
    );

    // Again: there is nothing newer, and nothing is touched.
    let (ok, out) = world.run("now");
    assert!(ok, "{out}");
    assert!(
        out.contains("PilotTree 0.3.0 is the newest release"),
        "{out}"
    );
    assert_eq!(
        world
            .docker()
            .iter()
            .filter(|line| line.starts_with("up "))
            .count(),
        1
    );
}

#[test]
fn a_release_signed_by_someone_else_is_not_installed() {
    let world = World::new("0.2.2");
    // Whoever took over the place releases are published has every file
    // of it, and not the release key.
    let other = keys::generate(&world.root.join("other.key")).unwrap();
    world.publish_as("0.3.0", &other, |_| {}, |list| list);
    for what in ["check", "now"] {
        let (ok, out) = world.run(what);
        assert!(!ok, "{what}: {out}");
        assert!(
            out.contains("not signed with this installation's release key"),
            "{out}"
        );
        assert_eq!(
            (world.says("state"), world.says("error")),
            ("failed".to_owned(), "signature".to_owned())
        );
        // What was not signed is not so much as named.
        assert_eq!(world.says("newest"), "");
        assert_eq!(world.installed(), "0.2.2");
        assert!(!world.touched_docker());
    }
    // And a list changed after it was signed is one nobody signed.
    world.publish("0.3.0");
    let list = world.forge.join("newest/SHA256SUMS");
    write(&list, &read(&list).replace("0.3.0", "0.4.0"));
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(world.says("error"), "signature");
    assert_eq!(world.installed(), "0.2.2");
}

#[test]
fn a_file_that_is_not_the_one_listed_is_not_unpacked() {
    let world = World::new("0.2.3");
    world.publish_as(
        "0.3.0",
        &world.secret,
        |bundle| {
            // Another release's files under this one's name: a real
            // archive, and not the one that was listed.
            let made = bundle.parent().unwrap().join("other");
            files_of(
                &made.join("pilottree-0.3.0"),
                "0.3.0",
                "not the key",
                Path::new("/elsewhere"),
            );
            assert!(
                Command::new("tar")
                    .arg("-czf")
                    .arg(bundle)
                    .arg("-C")
                    .arg(&made)
                    .arg("pilottree-0.3.0")
                    .status()
                    .unwrap()
                    .success()
            );
        },
        |list| list,
    );
    // The list is signed: a check finds nothing wrong, it reads no more.
    assert!(world.run("check").0);
    let before = read(&world.install.join("update/release-key.pem"));
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "bundle".to_owned())
    );
    assert_eq!(world.installed(), "0.2.3");
    assert_eq!(read(&world.install.join("update/release-key.pem")), before);
    assert!(!world.touched_docker());
}

#[test]
fn a_list_that_does_not_name_one_release_is_not_gone_by() {
    let world = World::new("0.2.4");
    for relist in [
        // Two releases' files in one list.
        (|list: String| format!("{list}{}  pilottree-9.9.9.tar.gz\n", "0".repeat(64)))
            as fn(String) -> String,
        // None.
        |list: String| list.lines().next().unwrap().to_owned() + "\n",
        // A name that is no version.
        |list: String| list.replace("pilottree-0.3.0.tar.gz", "pilottree-../../0.3.0.tar.gz"),
        |list: String| list.replace("pilottree-0.3.0.tar.gz", "pilottree-latest.tar.gz"),
    ] {
        world.publish_as("0.3.0", &world.secret, |_| {}, relist);
        let (ok, out) = world.run("now");
        assert!(!ok, "{out}");
        assert_eq!(
            (world.says("state"), world.says("error")),
            ("failed".to_owned(), "list".to_owned()),
            "{out}"
        );
        assert_eq!(world.installed(), "0.2.4");
        assert!(!world.touched_docker());
    }
}

#[test]
fn a_release_that_is_not_newer_is_never_installed_whoever_signed_it() {
    // (installed, published as the newest, whether it is newer)
    for (installed, newest, newer) in [
        // An older release, properly signed, offered as the newest: what
        // someone who can put files where releases are published can do.
        ("0.3.0", "0.2.0", false),
        ("0.3.0", "0.3.0", false),
        ("0.3.0", "0.3.1", true),
        ("0.3.9", "0.4.0", true),
        ("0.9.9", "1.0.0", true),
        ("1.0.0", "0.9.9", false),
        // Numbers, not letters.
        ("0.9.0", "0.10.0", true),
        ("0.10.0", "0.9.0", false),
        ("0.2.10", "0.2.9", false),
        // One that is not final comes before the same that is; two that
        // are not final are in no order.
        ("1.0.0-rc.1", "1.0.0", true),
        ("1.0.0", "1.0.0-rc.1", false),
        ("1.0.0-rc.1", "1.0.0-rc.2", false),
        ("1.0.0-rc.1", "1.0.1-rc.1", true),
    ] {
        let world = World::new(installed);
        world.publish(newest);
        let (ok, out) = world.run("now");
        assert!(ok, "{installed} → {newest}: {out}");
        assert_eq!(world.says("newer"), "no", "after: {installed} → {newest}");
        if newer {
            assert_eq!(world.installed(), newest, "{installed} → {newest}");
            assert_eq!(world.says("before"), installed);
        } else {
            assert_eq!(world.installed(), installed, "{installed} → {newest}");
            assert!(!world.touched_docker(), "{installed} → {newest}");
            assert_eq!(world.says("newest"), newest);
        }
    }
}

#[test]
fn images_that_cannot_be_fetched_change_nothing() {
    let world = World::new("0.2.5");
    world.publish("0.3.0");
    world.mark("no-pull");
    let compose = read(&world.install.join("compose.yml"));
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "pull".to_owned())
    );
    assert_eq!(world.installed(), "0.2.5");
    assert_eq!(read(&world.install.join("compose.yml")), compose);
    assert!(!world.install.join("init.log").exists());
    assert!(!world.docker().iter().any(|line| line.starts_with("up ")));
    // It still says what there is to be had.
    assert_eq!(
        (world.says("newest"), world.says("newer")),
        ("0.3.0".to_owned(), "yes".to_owned())
    );
}

#[test]
fn a_release_that_does_not_come_up_is_put_back() {
    let world = World::new("0.2.6");
    world.publish("0.3.0");
    world.mark("broken-0.3.0");
    let compose = read(&world.install.join("compose.yml"));
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert!(out.contains("0.2.6 was put back and runs"), "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "start".to_owned())
    );
    assert!(
        world
            .says("detail")
            .contains("container pilottree-server-1 is unhealthy")
    );
    assert_eq!(world.installed(), "0.2.6");
    assert_eq!(world.says("installed"), "0.2.6");
    assert_eq!(read(&world.install.join("compose.yml")), compose);
    assert_eq!(
        read(&world.install.join("update/release.env"))
            .lines()
            .count(),
        2
    );
    let ups: Vec<String> = world
        .docker()
        .into_iter()
        .filter(|line| line.starts_with("up "))
        .collect();
    assert_eq!(ups, ["up 0.3.0", "up 0.2.6"]);

    // And where the one before does not come back either, it says that.
    world.mark("broken-0.2.6");
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "start-and-back".to_owned())
    );
    assert_eq!(world.installed(), "0.2.6");
}

#[test]
fn what_the_console_asks_is_a_files_name_and_nothing_in_it() {
    let world = World::new("0.2.7");
    world.publish("0.3.0");
    // Nothing asked: it says that it is there to be asked, and no more.
    let (ok, out) = world.run("asked");
    assert!(ok, "{out}");
    assert_eq!(
        (world.says("watched"), world.says("state")),
        ("yes".to_owned(), "idle".to_owned())
    );
    assert_eq!(world.says("checked"), "", "nobody asked it to look");

    // Something else by name, a directory, a file with a command in it:
    // removed, and nothing done.
    world.ask("install-0.1.0", "");
    world.ask("now", "");
    world.ask("update.sh", "rm -rf /");
    world.ask("a/directory/deep", "");
    let (ok, out) = world.run("asked");
    assert!(ok, "{out}");
    assert_eq!(world.asks(), 0);
    assert_eq!(world.says("checked"), "");
    assert_eq!(world.installed(), "0.2.7");

    // A check, whatever is written in the file.
    world.ask("check", "now\nupdate\n$(touch /tmp/pt-update-was-run)\n");
    let (ok, out) = world.run("asked");
    assert!(ok, "{out}");
    assert_eq!(world.asks(), 0);
    assert_eq!(
        (world.says("newest"), world.says("newer")),
        ("0.3.0".to_owned(), "yes".to_owned())
    );
    assert_eq!(world.installed(), "0.2.7");
    assert!(!world.touched_docker());

    // An update — and with a check beside it, the update.
    world.ask("check", "");
    world.ask("update", "0.1.0 https://elsewhere.example/");
    let (ok, out) = world.run("asked");
    assert!(ok, "{out}");
    assert_eq!(world.asks(), 0);
    assert_eq!(world.installed(), "0.3.0");
    assert_eq!(
        (world.says("watched"), world.says("before")),
        ("yes".to_owned(), "0.2.7".to_owned())
    );

    // By hand afterwards: it is still watched.
    assert!(world.run("check").0);
    assert_eq!(world.says("watched"), "yes");
}

#[test]
fn asked_to_look_again_within_the_minute_it_says_what_it_found_then() {
    let world = World::new("0.2.8");
    world.publish("0.2.8");
    world.ask("check", "");
    assert!(world.run("asked").0);
    assert_eq!(world.says("newest"), "0.2.8");
    world.publish("0.3.0");
    world.ask("check", "");
    assert!(world.run("asked").0);
    assert_eq!(
        world.says("newest"),
        "0.2.8",
        "the place releases are published was asked twice in a minute"
    );
    assert_eq!(world.asks(), 0);

    // A minute later it looks.
    let status = world.install.join("update/says/status");
    let checked: u64 = world.says("checked").parse().unwrap();
    write(
        &status,
        &read(&status).replace(
            &format!("checked {checked}"),
            &format!("checked {}", checked - 60),
        ),
    );
    world.ask("check", "");
    assert!(world.run("asked").0);
    assert_eq!(
        (world.says("newest"), world.says("newer")),
        ("0.3.0".to_owned(), "yes".to_owned())
    );
}

#[test]
fn what_cannot_be_done_is_said_in_words_the_console_can_show() {
    // Nothing published where it looks; and a place with a name nobody
    // should have to read back as markup.
    let world = World::new("0.2.9");
    let odd = world.root.join("for<ge>&\"here\"");
    write(
        &world.install.join("update/release.env"),
        &format!(
            "PILOTTREE_RELEASE_URL={0}/download\nPILOTTREE_RELEASE_NEWEST={0}/newest\n",
            odd.display()
        ),
    );
    let (ok, out) = world.run("check");
    assert!(!ok, "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "fetch".to_owned())
    );
    let detail = world.says("detail");
    assert!(detail.contains("could not be fetched"), "{detail}");
    assert!(
        detail.len() <= 300
            && detail
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " .,:;()/_=+@-".contains(c)),
        "{detail}"
    );
    // Somewhere that is neither a directory here nor reached over TLS: not fetched from.
    write(
        &world.install.join("update/release.env"),
        "PILOTTREE_RELEASE_URL=http://releases.example/download\nPILOTTREE_RELEASE_NEWEST=http://releases.example/newest\n",
    );
    let (ok, _) = world.run("check");
    assert!(!ok);
    assert_eq!(world.says("error"), "fetch");

    // Docker that does not answer for whoever runs it.
    let world = World::new("0.2.9");
    world.publish("0.3.0");
    world.mark("no-docker");
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(world.says("error"), "docker");
    assert_eq!(world.installed(), "0.2.9");

    // An installation built from the source: there is no release to go to.
    let world = World::new("0.2.9");
    world.publish("0.3.0");
    std::fs::remove_file(world.install.join("VERSION")).unwrap();
    let (ok, out) = world.run("now");
    assert!(!ok, "{out}");
    assert_eq!(
        (world.says("state"), world.says("error")),
        ("failed".to_owned(), "not-a-release".to_owned())
    );
    assert!(!world.touched_docker());
    // Nor one that does not say whose releases it takes.
    let world = World::new("0.2.9");
    world.publish("0.3.0");
    std::fs::remove_file(world.install.join("update/release-key.pem")).unwrap();
    assert!(!world.run("now").0);
    assert_eq!(world.says("error"), "not-a-release");
    assert_eq!(world.installed(), "0.2.9");

    // And anything else it is told is answered with how it is used.
    let (ok, out) = world.run("install");
    assert!(!ok);
    assert!(out.contains("sh update/update.sh check"), "{out}");
}

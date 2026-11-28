//! What sessions may reach on the network, where the machine's own file
//! limits it (`[sessions.network] mode = "limited"`).
//!
//! Every account's sessions run as a Linux user of their own, and the
//! kernel knows whose socket a packet comes from. One nftables table of
//! PilotTree's own sends the packets of those users, and of nobody else,
//! through a list: the machine itself, the resolvers, port 443 anywhere if
//! the file says so, the database the machine gives its sessions, and what
//! the file names. Everything else is refused, at once and visibly — a
//! connection is reset, not left to time out.
//!
//! There is no rule that lets connections already open go on: when the
//! list gets shorter, what is no longer on it is cut with the next packet.
//!
//! It is the privileged helper that does this — the rules need root — and
//! it takes them from the machine's file, which it reads itself. Nothing
//! the agent says changes them: an agent that has been taken over can ask
//! for sessions to be started, and cannot widen what they reach.
//!
//! What this is not: a filter by name. A name in the list is looked up
//! when the rules are written, and the rules are by address; and with port
//! 443 open, a session reaches every web server there is.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::config::{Config, Network, Reach};
use crate::exec::{self, As, Cmd, SESSIONS_GROUP, find_user, in_group, valid_user};

/// The table, in the `inet` family: PilotTree's own, replaced whole.
pub const TABLE: &str = "pilottree_sessions";
/// The most addresses taken for one name.
const MAX_ADDRESSES: usize = 32;
/// How long looking the names up may take, all of them together.
const LOOKUP: Duration = Duration::from_secs(8);

/// What an entry of the list names: an address or a network, or a name
/// that is looked up when the rules are written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Net(IpAddr, u8),
    Name(String),
}

/// One entry of the list: where, and on which port — any, if none is said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub host: Host,
    pub port: Option<u16>,
}

fn valid_name(name: &str) -> bool {
    // A last part made of digits is an address written short, which a
    // resolver would take as one: `10.0.0` is not a machine's name.
    let numbers = name
        .rsplit('.')
        .next()
        .is_some_and(|last| last.chars().all(|c| c.is_ascii_digit()));
    !name.is_empty()
        && !numbers
        && name.len() <= 253
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// The network an address is in, written as its first address.
fn network(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// Reads one entry: `10.0.0.5`, `10.0.0.0/8`, `10.0.0.5:5432`,
/// `fd00::1`, `[fd00::1]:22`, `git.example.com`, `git.example.com:22`.
///
/// # Errors
/// What is wrong with it.
pub fn parse(entry: &str) -> Result<Place, String> {
    let wrong = |why: &str| format!("`{entry}` {why}");
    let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| wrong("has no closing bracket"))?;
        match after.strip_prefix(':') {
            Some(port) => (inside, Some(port)),
            None if after.is_empty() => (inside, None),
            None => return Err(wrong("has something after its bracket that is not a port")),
        }
    } else if entry.matches(':').count() == 1 {
        let (host, port) = entry.split_once(':').expect("counted");
        (host, Some(port))
    } else {
        (entry, None)
    };
    let port = match port {
        None => None,
        Some(text) => Some(
            text.parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| wrong("does not end in a port"))?,
        ),
    };
    let (address, prefix) = match host.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (host, None),
    };
    if let Ok(address) = address.parse::<IpAddr>() {
        let most = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => most,
            Some(text) => text
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= most)
                .ok_or_else(|| wrong("does not name a network"))?,
        };
        return Ok(Place {
            host: Host::Net(network(address, prefix), prefix),
            port,
        });
    }
    if prefix.is_some() || !valid_name(host) {
        return Err(wrong(
            "is neither an address, a network nor a machine's name",
        ));
    }
    Ok(Place {
        host: Host::Name(host.to_lowercase()),
        port,
    })
}

/// One line of the rules: an address or a network, a port or any, and
/// what the file called it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    pub address: IpAddr,
    pub prefix: u8,
    pub port: Option<u16>,
    pub note: String,
}

/// Everything the rules are written from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The users the rules are about: nobody else's packets are looked at.
    pub uids: BTreeSet<u32>,
    pub dns: Vec<IpAddr>,
    pub https: bool,
    pub allow: Vec<Allowed>,
}

fn set<T: std::fmt::Display>(items: impl IntoIterator<Item = T>) -> String {
    let parts: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    format!("{{ {} }}", parts.join(", "))
}

/// The rules, as `nft -f` takes them. Declaring the table and deleting it
/// first makes the file one that loads whether or not the table is there,
/// and the change from the old rules to the new is one step.
#[must_use]
pub fn render(plan: &Plan) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "table inet {TABLE}");
    let _ = writeln!(out, "delete table inet {TABLE}");
    let _ = writeln!(out, "table inet {TABLE} {{");
    out.push_str("\tchain output {\n");
    out.push_str("\t\ttype filter hook output priority filter; policy accept;\n");
    if !plan.uids.is_empty() {
        // Only packets from a session user's socket are looked at. Root's,
        // the agent's and everyone else's go as they always did.
        let _ = writeln!(out, "\t\tmeta skuid {} jump sessions", set(&plan.uids));
    }
    out.push_str("\t}\n");
    out.push_str("\tchain sessions {\n");
    out.push_str("\t\toifname \"lo\" accept\n");
    for (family, wanted) in [("ip", true), ("ip6", false)] {
        let resolvers: Vec<&IpAddr> = plan
            .dns
            .iter()
            .filter(|address| address.is_ipv4() == wanted)
            .collect();
        if !resolvers.is_empty() {
            let _ = writeln!(
                out,
                "\t\t{family} daddr {} meta l4proto {{ tcp, udp }} th dport 53 accept",
                set(resolvers)
            );
        }
    }
    if plan.https {
        out.push_str("\t\ttcp dport 443 accept\n");
    }
    for allowed in &plan.allow {
        let family = if allowed.address.is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        let most = if allowed.address.is_ipv4() { 32 } else { 128 };
        let to = if allowed.prefix == most {
            allowed.address.to_string()
        } else {
            format!("{}/{}", allowed.address, allowed.prefix)
        };
        // Nothing but what a name or an address is written with gets into
        // the file: the rest of it is the rules.
        let note: String = allowed
            .note
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || ".:/[]-_ ".contains(*c))
            .take(120)
            .collect();
        let port = allowed
            .port
            .map_or_else(String::new, |port| format!(" tcp dport {port}"));
        let _ = writeln!(
            out,
            "\t\t{family} daddr {to}{port} accept comment \"{note}\""
        );
    }
    out.push_str("\t\tmeta l4proto tcp counter reject with tcp reset\n");
    out.push_str("\t\tcounter reject with icmpx type admin-prohibited\n");
    out.push_str("\t}\n}\n");
    out
}

/// The resolvers a machine's `/etc/resolv.conf` names, those on the
/// machine itself left out: the machine itself is always reachable.
#[must_use]
pub fn nameservers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| {
            // An address with a zone (`fe80::1%eth0`) is taken without it.
            let address = rest.trim().split('%').next().unwrap_or_default();
            address.parse::<IpAddr>().ok()
        })
        .filter(|address| !address.is_loopback())
        .collect()
}

/// The Linux users sessions run as on this machine: the members of the
/// group only the helper puts users in.
#[must_use]
pub fn session_uids(passwd: &str, groups: &str) -> BTreeSet<u32> {
    passwd
        .lines()
        .filter_map(|line| line.split(':').next())
        .filter(|name| valid_user(name))
        .filter_map(|name| find_user(passwd, name))
        .filter(|user| user.uid >= 1000 && in_group(groups, SESSIONS_GROUP, user))
        .map(|user| user.uid)
        .collect()
}

/// Where the PostgreSQL is in which the machine makes each session a
/// database: the machine gives it to them, so they may reach it.
fn database(url_file: &str) -> Vec<Place> {
    if url_file.is_empty() {
        return Vec::new();
    }
    let Ok(config) = std::fs::read_to_string(url_file)
        .unwrap_or_default()
        .trim()
        .parse::<tokio_postgres::Config>()
    else {
        return Vec::new();
    };
    let ports = config.get_ports();
    config
        .get_hosts()
        .iter()
        .enumerate()
        .filter_map(|(n, host)| {
            let tokio_postgres::config::Host::Tcp(name) = host else {
                return None;
            };
            let port = ports.get(n).or(ports.first()).copied().unwrap_or(5432);
            parse(name).ok().map(|place| Place {
                host: place.host,
                port: Some(port),
            })
        })
        .collect()
}

/// Looks the names up and turns the list into lines of the rules. A name
/// that cannot be looked up is left out, and said: what it names is not
/// reachable until the rules are written again.
async fn lines(places: Vec<(Place, String)>) -> (Vec<Allowed>, Vec<String>) {
    let looked_up = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        let mut allowed = Vec::new();
        let mut missing = Vec::new();
        for (place, note) in places {
            match place.host {
                Host::Net(address, prefix) => allowed.push(Allowed {
                    address,
                    prefix,
                    port: place.port,
                    note,
                }),
                Host::Name(name) => {
                    let found: BTreeSet<IpAddr> = (name.as_str(), 0)
                        .to_socket_addrs()
                        .map(|addresses| addresses.map(|address| address.ip()).collect())
                        .unwrap_or_default();
                    if found.is_empty() {
                        missing.push(name);
                    }
                    for address in found.into_iter().take(MAX_ADDRESSES) {
                        allowed.push(Allowed {
                            address,
                            prefix: if address.is_ipv4() { 32 } else { 128 },
                            port: place.port,
                            note: note.clone(),
                        });
                    }
                }
            }
        }
        (allowed, missing)
    });
    match tokio::time::timeout(LOOKUP, looked_up).await {
        Ok(Ok(found)) => found,
        _ => (
            Vec::new(),
            vec!["looking the names up took too long".to_owned()],
        ),
    }
}

/// What is in force.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    /// The machine's file does not limit sessions.
    Open,
    /// The rules are in place for these users.
    Limited(BTreeSet<u32>),
    /// The file limits sessions and the rules are not in place.
    Failed(String),
}

/// Keeps the rules as the machine's file says, and knows whom they cover.
#[derive(Debug)]
pub struct Keeper {
    config: PathBuf,
    state: Mutex<State>,
    /// One writing of the rules at a time.
    turn: tokio::sync::Mutex<()>,
}

impl Keeper {
    #[must_use]
    pub fn new(config: &Path) -> Self {
        Self {
            config: config.to_owned(),
            // Until the file has been read, nothing is known to be open.
            state: Mutex::new(State::Failed(
                "the machine's file has not been read yet".to_owned(),
            )),
            turn: tokio::sync::Mutex::default(),
        }
    }

    fn set(&self, state: State) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }

    fn state(&self) -> State {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// In a word, for whoever asks the helper what it is: `open`,
    /// `limited`, or `failed`.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self.state() {
            State::Open => "open",
            State::Limited(_) => "limited",
            State::Failed(_) => "failed",
        }
    }

    /// Whether something may be started as a user: always where sessions
    /// are not limited; where they are, only when the rules in place are
    /// about that user too.
    ///
    /// # Errors
    /// Why nothing is started.
    pub fn covers(&self, uid: u32) -> Result<(), String> {
        let refused = |why: &str| {
            format!(
                "this machine limits what sessions reach on the network, and the rules are not in place: {why}"
            )
        };
        match self.state() {
            State::Open => Ok(()),
            State::Limited(uids) if uids.contains(&uid) => Ok(()),
            State::Limited(_) => Err(refused("they are not about this user yet")),
            State::Failed(why) => Err(refused(&why)),
        }
    }

    /// Reads the machine's file and puts in place what it says, for every
    /// session user there is now.
    ///
    /// # Errors
    /// Why the rules are not in place. Nothing is started for anyone then.
    pub async fn apply(&self) -> Result<(), String> {
        let _turn = self.turn.lock().await;
        let done = self.write().await;
        match &done {
            Ok(state) => self.set(state.clone()),
            Err(why) => {
                tracing::error!(%why, "what sessions reach is limited here, and the rules could not be put in place: nothing is started as a session user");
                self.set(State::Failed(why.clone()));
            }
        }
        done.map(|_| ())
    }

    async fn write(&self) -> Result<State, String> {
        let config = Config::load(&self.config).map_err(|error| error.to_string())?;
        let network: &Network = &config.sessions.network;
        if network.mode == Reach::Open {
            // Rules left from when the file said otherwise.
            if self.state() != State::Open {
                let gone = Cmd::new(["nft", "delete", "table", "inet", TABLE]).timeout(20);
                let _ = exec::run(As::Me, &gone).await;
            }
            return Ok(State::Open);
        }
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let uids = session_uids(&read("/etc/passwd"), &read("/etc/group"));
        let mut dns = Vec::new();
        for entry in &network.dns {
            match parse(entry)? {
                Place {
                    host: Host::Net(address, _),
                    ..
                } => dns.push(address),
                Place { .. } => {
                    return Err(format!("sessions.network.dns: `{entry}` is not an address"));
                }
            }
        }
        if dns.is_empty() {
            dns = nameservers(&read("/etc/resolv.conf"));
        }
        let mut places = Vec::new();
        for entry in &network.allow {
            places.push((parse(entry)?, entry.clone()));
        }
        for place in database(&config.sessions.postgres_url_file) {
            places.push((place, "the sessions' PostgreSQL".to_owned()));
        }
        let (allow, missing) = lines(places).await;
        for name in missing {
            tracing::warn!(%name, "a name sessions may reach could not be looked up: it is not reachable until the rules are written again");
        }
        let plan = Plan {
            uids: uids.clone(),
            dns,
            https: network.https,
            allow,
        };
        let load = Cmd::new(["nft", "-f", "-"])
            .stdin(render(&plan))
            .timeout(30);
        let out = exec::run(As::Me, &load)
            .await
            .map_err(|error| format!("nft: {error} (is the nftables package installed?)"))?;
        if !out.ok() {
            return Err(format!("nft: {}", out.reason()));
        }
        Ok(State::Limited(uids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(address: &str, prefix: u8) -> Host {
        Host::Net(address.parse().unwrap(), prefix)
    }

    #[test]
    fn an_entry_is_an_address_a_network_or_a_name_with_a_port_or_without() {
        let place = |entry: &str| parse(entry).unwrap();
        assert_eq!(
            place("10.0.0.5"),
            Place {
                host: net("10.0.0.5", 32),
                port: None
            }
        );
        assert_eq!(
            place("10.0.0.5:5432"),
            Place {
                host: net("10.0.0.5", 32),
                port: Some(5432)
            }
        );
        // A network is written as its first address, whichever was given.
        assert_eq!(
            place("10.1.2.3/8"),
            Place {
                host: net("10.0.0.0", 8),
                port: None
            }
        );
        assert_eq!(
            place("192.168.7.9/24:22"),
            Place {
                host: net("192.168.7.0", 24),
                port: Some(22)
            }
        );
        assert_eq!(
            place("0.0.0.0/0"),
            Place {
                host: net("0.0.0.0", 0),
                port: None
            }
        );
        assert_eq!(
            place("fd00::1"),
            Place {
                host: net("fd00::1", 128),
                port: None
            }
        );
        assert_eq!(
            place("[fd00::1]:22"),
            Place {
                host: net("fd00::1", 128),
                port: Some(22)
            }
        );
        assert_eq!(
            place("fd00:1::9/32"),
            Place {
                host: net("fd00:1::", 32),
                port: None
            }
        );
        assert_eq!(
            place("[fd00::/8]:443"),
            Place {
                host: net("fd00::", 8),
                port: Some(443)
            }
        );
        assert_eq!(
            place("Git.Example.com:22"),
            Place {
                host: Host::Name("git.example.com".to_owned()),
                port: Some(22)
            }
        );
        assert_eq!(
            place("registry.internal"),
            Place {
                host: Host::Name("registry.internal".to_owned()),
                port: None
            }
        );

        for wrong in [
            "",
            "10.0.0.5:0",
            "10.0.0.5:port",
            "10.0.0.5:70000",
            "10.0.0.0/33",
            "fd00::/129",
            "[fd00::1",
            "[fd00::1]22",
            "example.com/24",
            "-bad.example.com",
            "bad..example.com",
            "a name with spaces",
            "10.0.0",
            "1234",
            "x\"; flush ruleset; #",
            "host:22:33x",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }

    fn plan() -> Plan {
        Plan {
            uids: [1001, 1002].into(),
            dns: vec!["10.0.0.2".parse().unwrap(), "fd00::53".parse().unwrap()],
            https: true,
            allow: vec![
                Allowed {
                    address: "10.0.0.5".parse().unwrap(),
                    prefix: 32,
                    port: Some(5432),
                    note: "the sessions' PostgreSQL".to_owned(),
                },
                Allowed {
                    address: "10.9.0.0".parse().unwrap(),
                    prefix: 16,
                    port: None,
                    note: "10.9.0.0/16".to_owned(),
                },
                Allowed {
                    address: "fd00::7".parse().unwrap(),
                    prefix: 128,
                    port: Some(22),
                    note: "git.example.com:22\" accept; flush ruleset; #".to_owned(),
                },
            ],
        }
    }

    #[test]
    fn only_session_users_are_limited_and_what_is_not_listed_is_refused() {
        let rules = render(&plan());
        // The table is replaced in one step, whether or not it was there.
        assert!(rules.starts_with(
            "table inet pilottree_sessions\ndelete table inet pilottree_sessions\ntable inet pilottree_sessions {\n"
        ));
        // Nobody's packets but the session users' are looked at.
        let output =
            &rules[rules.find("chain output").unwrap()..rules.find("chain sessions").unwrap()];
        assert!(output.contains("policy accept;"));
        assert!(output.contains("meta skuid { 1001, 1002 } jump sessions"));
        assert!(!output.contains("reject") && !output.contains("drop"));

        let sessions = &rules[rules.find("chain sessions").unwrap()..];
        let lines: Vec<&str> = sessions.lines().map(str::trim).collect();
        assert_eq!(
            lines[1..],
            [
                "oifname \"lo\" accept",
                "ip daddr { 10.0.0.2 } meta l4proto { tcp, udp } th dport 53 accept",
                "ip6 daddr { fd00::53 } meta l4proto { tcp, udp } th dport 53 accept",
                "tcp dport 443 accept",
                "ip daddr 10.0.0.5 tcp dport 5432 accept comment \"the sessions PostgreSQL\"",
                "ip daddr 10.9.0.0/16 accept comment \"10.9.0.0/16\"",
                // What the file called it cannot end the comment and go on as rules.
                "ip6 daddr fd00::7 tcp dport 22 accept comment \"git.example.com:22 accept flush ruleset \"",
                "meta l4proto tcp counter reject with tcp reset",
                "counter reject with icmpx type admin-prohibited",
                "}",
                "}",
            ]
        );
        // Connections already open are not waved through: what leaves the
        // list is cut with its next packet.
        assert!(!rules.contains("established"));
    }

    #[test]
    fn nothing_is_open_that_the_file_does_not_open() {
        let bare = Plan {
            uids: [1001].into(),
            ..Plan::default()
        };
        let rules = render(&bare);
        assert!(!rules.contains("dport 443"));
        assert!(!rules.contains("dport 53"));
        let sessions = &rules[rules.find("chain sessions").unwrap()..];
        let accepts: Vec<&str> = sessions
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("accept"))
            .collect();
        assert_eq!(accepts, ["oifname \"lo\" accept"]);
        // No session users yet: nobody is sent through the list, and the
        // rules still load.
        let nobody = render(&Plan::default());
        assert!(!nobody.contains("skuid"));
        assert!(nobody.contains("chain sessions {"));
    }

    #[test]
    fn the_resolvers_are_the_machines_own_and_the_users_are_the_helpers_own() {
        let resolv = "# made by something\nsearch example.com\nnameserver 127.0.0.53\nnameserver 10.0.0.2\n nameserver fe80::1%eth0\nnameserver ::1\noptions edns0\n";
        assert_eq!(
            nameservers(resolv),
            [
                "10.0.0.2".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );

        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      pt-agent:x:990:990::/var/lib/pilottree-agent:/usr/sbin/nologin\n\
                      pt-alice:x:1001:1001::/home/pt-alice:/bin/bash\n\
                      pt-bob:x:1002:1002::/home/pt-bob:/bin/bash\n\
                      pt-x-bench:x:1003:1003::/home/pt-x-bench:/bin/bash\n\
                      pt-mallory:x:1004:1004::/home/pt-mallory:/bin/bash\n\
                      pt-low:x:200:200::/home/pt-low:/bin/bash\n\
                      carol:x:1005:1005::/home/carol:/bin/bash\n";
        let groups = "root:x:0:\npt-sessions:x:989:pt-alice,pt-bob,pt-x-bench,pt-low,carol\npt-alice:x:1001:\n";
        // A session's user and a module's; not one somebody else made with
        // such a name, not a system account, not anyone named otherwise.
        assert_eq!(session_uids(passwd, groups), [1001, 1002, 1003].into());
    }

    #[test]
    fn nothing_runs_as_a_user_the_rules_are_not_about() {
        let keeper = Keeper::new(Path::new("/nonexistent/agent.toml"));
        // Before the file has been read, nothing is known to be open.
        assert!(keeper.covers(1001).is_err());
        assert_eq!(keeper.word(), "failed");
        keeper.set(State::Open);
        assert!(keeper.covers(1001).is_ok());
        assert_eq!(keeper.word(), "open");
        keeper.set(State::Limited([1001].into()));
        assert!(keeper.covers(1001).is_ok());
        let refused = keeper.covers(1002).unwrap_err();
        assert!(refused.contains("not about this user yet"), "{refused}");
        assert_eq!(keeper.word(), "limited");
        keeper.set(State::Failed("nft: not found".to_owned()));
        let refused = keeper.covers(1001).unwrap_err();
        assert!(refused.contains("nft: not found"), "{refused}");
    }

    #[tokio::test]
    async fn a_machine_whose_file_limits_nothing_is_open() {
        // No file at all: nothing says sessions are limited.
        let dir = std::env::temp_dir().join(format!("pt-network-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("agent.toml");
        let keeper = Keeper::new(&file);
        keeper.set(State::Open);
        keeper.apply().await.unwrap();
        assert_eq!(keeper.word(), "open");
        // A file that cannot be read as one: nothing is started.
        std::fs::write(&file, "[sessions.network]\nmode = \"sideways\"\n").unwrap();
        assert!(keeper.apply().await.is_err());
        assert_eq!(keeper.word(), "failed");
        assert!(keeper.covers(1001).is_err());
        // An entry that names nothing: the same.
        std::fs::write(
            &file,
            "[sessions.network]\nmode = \"limited\"\nallow = [\"not an address\"]\n",
        )
        .unwrap();
        assert!(keeper.apply().await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

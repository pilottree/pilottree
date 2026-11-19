//! What the machine's reverse proxies send where, read from nginx's
//! configuration — its own, or the files Nginx Proxy Manager writes for it.
//!
//! Only the files in the directories the machine's configuration names are
//! read, and of them only this: which names a `server` answers to, whether
//! over TLS, and where it passes requests. `include` is not followed; a
//! destination that depends on the request is left out.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pilottree_proto::inventory::{Found, ProxyRoute, Upstream};

/// More files than this in one directory are not a proxy's configuration.
const MAX_FILES: usize = 1000;
/// A larger file is not read.
const MAX_BYTES: u64 = 512 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Open,
    Close,
    End,
}

fn tokens(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut chars = text.chars().peekable();
    let flush = |word: &mut String, out: &mut Vec<Token>| {
        if !word.is_empty() {
            out.push(Token::Word(std::mem::take(word)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '#' if word.is_empty() => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
            }
            '"' | '\'' if word.is_empty() => {
                let mut quoted = String::new();
                while let Some(next) = chars.next() {
                    if next == '\\' {
                        if let Some(escaped) = chars.next() {
                            quoted.push(escaped);
                        }
                    } else if next == c {
                        break;
                    } else {
                        quoted.push(next);
                    }
                }
                out.push(Token::Word(quoted));
            }
            '{' => {
                flush(&mut word, &mut out);
                out.push(Token::Open);
            }
            '}' => {
                flush(&mut word, &mut out);
                out.push(Token::Close);
            }
            ';' => {
                flush(&mut word, &mut out);
                out.push(Token::End);
            }
            c if c.is_whitespace() => flush(&mut word, &mut out),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut out);
    out
}

/// A directive with its arguments and, for a block, what is inside.
#[derive(Debug, Default)]
struct Directive {
    words: Vec<String>,
    inside: Vec<Directive>,
}

fn directives(tokens: &[Token], at: &mut usize) -> Vec<Directive> {
    let mut found = Vec::new();
    let mut words = Vec::new();
    while *at < tokens.len() {
        let token = &tokens[*at];
        *at += 1;
        match token {
            Token::Word(word) => words.push(word.clone()),
            Token::End => {
                if !words.is_empty() {
                    found.push(Directive {
                        words: std::mem::take(&mut words),
                        inside: Vec::new(),
                    });
                }
            }
            Token::Open => found.push(Directive {
                words: std::mem::take(&mut words),
                inside: directives(tokens, at),
            }),
            Token::Close => break,
        }
    }
    found
}

/// `http://host:port/path` as where it leads; `None` when that depends on
/// something not known here.
fn destination(url: &str) -> Option<Upstream> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?']).next()?;
    if authority.is_empty() || authority.contains('$') || scheme.contains('$') {
        return None;
    }
    let default = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("grpcs") {
        443
    } else {
        80
    };
    // `[::1]:8080`, `host:8080`, `host`.
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']')?;
            (host, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(port) => port.parse().ok()?,
        None => default,
    };
    (!host.is_empty()).then(|| Upstream {
        host: host.to_owned(),
        port,
    })
}

fn substituted(text: &str, variables: &BTreeMap<String, String>) -> String {
    let mut out = text.to_owned();
    // The longest names first, so that `$port` does not eat `$port_b`.
    let mut names: Vec<&String> = variables.keys().collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    for name in names {
        out = out.replace(&format!("${{{name}}}"), &variables[name]);
        out = out.replace(&format!("${name}"), &variables[name]);
    }
    out
}

struct Seen<'a> {
    upstreams: &'a BTreeMap<String, Vec<Upstream>>,
    variables: BTreeMap<String, String>,
    domains: Vec<String>,
    passes: Vec<String>,
    tls: bool,
}

fn look(directive: &Directive, seen: &mut Seen<'_>) {
    let words: Vec<&str> = directive.words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["server_name", names @ ..] => {
            for name in names {
                // Not a pattern, and not nginx's "no name".
                let plain = !name.is_empty()
                    && *name != "_"
                    && !name.starts_with('~')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-.*".contains(c));
                if plain && !seen.domains.iter().any(|known| known == name) {
                    seen.domains.push((*name).to_owned());
                }
            }
        }
        ["listen", what @ ..] => {
            let port = what.first().and_then(|first| first.rsplit(':').next());
            if what.contains(&"ssl") || port == Some("443") {
                seen.tls = true;
            }
        }
        ["set", name, value] => {
            if let Some(name) = name.strip_prefix('$') {
                seen.variables.insert(name.to_owned(), (*value).to_owned());
            }
        }
        ["proxy_pass" | "grpc_pass", url] => seen.passes.push((*url).to_owned()),
        _ => {}
    }
    for inner in &directive.inside {
        look(inner, seen);
    }
}

fn servers_in(
    found: &[Directive],
    upstreams: &BTreeMap<String, Vec<Upstream>>,
    file: &str,
    out: &mut Vec<ProxyRoute>,
) {
    for directive in found {
        if directive.words.first().map(String::as_str) != Some("server")
            || directive.words.len() != 1
        {
            servers_in(&directive.inside, upstreams, file, out);
            continue;
        }
        let mut seen = Seen {
            upstreams,
            variables: BTreeMap::new(),
            domains: Vec::new(),
            passes: Vec::new(),
            tls: false,
        };
        for inner in &directive.inside {
            look(inner, &mut seen);
        }
        // Nginx Proxy Manager names a host's destination in three
        // variables and passes to them from a file it includes
        // (`proxy_pass $forward_scheme://$server:$port$request_uri`, in its
        // templates as read 2026-11-19); the locations someone added by
        // hand pass where they say themselves.
        if let (Some(server), Some(port)) =
            (seen.variables.get("server"), seen.variables.get("port"))
        {
            let scheme = seen
                .variables
                .get("forward_scheme")
                .map_or("http", String::as_str);
            seen.passes.push(format!("{scheme}://{server}:{port}"));
        }
        let mut to: Vec<Upstream> = Vec::new();
        for pass in &seen.passes {
            let Some(direct) = destination(&substituted(pass, &seen.variables)) else {
                continue;
            };
            // A name defined as a group of servers stands for them.
            let several = seen.upstreams.get(&direct.host).cloned();
            for upstream in several.unwrap_or_else(|| vec![direct]) {
                if !to.contains(&upstream) {
                    to.push(upstream);
                }
            }
        }
        if !seen.domains.is_empty() && !to.is_empty() {
            out.push(ProxyRoute {
                file: file.to_owned(),
                domains: seen.domains,
                upstreams: to,
                tls: seen.tls,
            });
        }
    }
}

fn groups(found: &[Directive], out: &mut BTreeMap<String, Vec<Upstream>>) {
    for directive in found {
        if let [kind, name] = directive.words.as_slice()
            && kind == "upstream"
        {
            let servers: Vec<Upstream> = directive
                .inside
                .iter()
                .filter_map(|inner| match inner.words.as_slice() {
                    [word, address, ..] if word == "server" => {
                        destination(&format!("http://{address}"))
                    }
                    _ => None,
                })
                .collect();
            out.insert(name.clone(), servers);
        }
        groups(&directive.inside, out);
    }
}

/// The routes one file of configuration describes.
#[must_use]
pub fn parse(file: &str, text: &str) -> Vec<ProxyRoute> {
    let tokens = tokens(text);
    let found = directives(&tokens, &mut 0);
    let mut upstreams = BTreeMap::new();
    groups(&found, &mut upstreams);
    let mut routes = Vec::new();
    servers_in(&found, &upstreams, file, &mut routes);
    routes
}

/// Reads the `.conf` files of the directories the machine's configuration
/// names. A path that is a file is read as it is.
pub fn read(places: &[PathBuf]) -> Found<ProxyRoute> {
    if places.is_empty() {
        return Found::Off;
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let mut problems = Vec::new();
    for place in places {
        if place.is_file() {
            files.push(place.clone());
            continue;
        }
        match std::fs::read_dir(place) {
            Ok(entries) => {
                let mut here: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.extension().is_some_and(|ext| ext == "conf") && path.is_file()
                    })
                    .collect();
                here.sort();
                here.truncate(MAX_FILES);
                files.extend(here);
            }
            Err(error) => problems.push(format!("{}: {error}", place.display())),
        }
    }
    // Nothing could be looked at: say why, rather than "no routes".
    if files.is_empty() && !problems.is_empty() {
        return Found::Unavailable {
            reason: problems.join("; "),
        };
    }
    let mut items = Vec::new();
    for file in files {
        if std::fs::metadata(&file).map_or(true, |meta| meta.len() > MAX_BYTES) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&file) {
            items.extend(parse(&file.to_string_lossy(), &text));
        }
    }
    Found::Ok { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to(host: &str, port: u16) -> Upstream {
        Upstream {
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn a_server_block_says_which_names_go_where() {
        let text = r#"
            # the shop
            upstream api_servers {
                server 10.0.0.5:9000 weight=2;
                server api-2:9000;   # the second
            }
            server {
                listen 80;
                listen 443 ssl http2;
                server_name shop.example.com www.shop.example.com _;
                ssl_certificate /etc/ssl/shop.pem;
                location / {
                    proxy_set_header Host $host;
                    proxy_pass http://shop-web-1:3000;
                }
                location /api/ { proxy_pass http://api_servers/v1/; }
                location ~ ^/u/(.+)$ { proxy_pass http://$1.internal; }
            }
            server {
                listen 8081;
                server_name "admin.example.com";
                location / { proxy_pass https://127.0.0.1; }
            }
            server { listen 80; server_name static.example.com; root /srv/www; }
            server { listen 80; location / { proxy_pass http://nameless:1; } }
        "#;
        let routes = parse("/etc/nginx/conf.d/shop.conf", text);
        assert_eq!(routes.len(), 2, "{routes:?}");
        assert_eq!(routes[0].file, "/etc/nginx/conf.d/shop.conf");
        assert_eq!(
            routes[0].domains,
            ["shop.example.com", "www.shop.example.com"]
        );
        assert!(routes[0].tls);
        // What depends on the request is left out; a group stands for its servers.
        assert_eq!(
            routes[0].upstreams,
            [
                to("shop-web-1", 3000),
                to("10.0.0.5", 9000),
                to("api-2", 9000)
            ]
        );
        assert_eq!(routes[1].domains, ["admin.example.com"]);
        assert!(!routes[1].tls);
        assert_eq!(routes[1].upstreams, [to("127.0.0.1", 443)]);
    }

    #[test]
    fn what_nginx_proxy_manager_writes_is_read_the_same_way() {
        let text = r#"
            # ------------------------------------------------------------
            # shop.example.com
            # ------------------------------------------------------------
            map $scheme $hsts_header { https "max-age=63072000; preload"; }
            server {
              set $forward_scheme http;
              set $server         "172.18.0.7";
              set $port           8080;

              listen 80;
              listen [::]:80;
              listen 443 ssl;
              listen [::]:443 ssl;

              server_name shop.example.com;
              include conf.d/include/letsencrypt-acme-challenge.conf;
              location /api {
                proxy_set_header Host $host;
                proxy_pass http://shop-api:9000;
              }
              location / {
                include conf.d/include/proxy.conf;
              }
            }
        "#;
        let routes = parse("/data/nginx/proxy_host/1.conf", text);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].domains, ["shop.example.com"]);
        // The host's own destination, and that of a location added by hand.
        assert_eq!(
            routes[0].upstreams,
            [to("shop-api", 9000), to("172.18.0.7", 8080)]
        );
        assert!(routes[0].tls);
    }

    #[test]
    fn a_destination_is_a_host_and_a_port() {
        assert_eq!(destination("http://web:3000/x"), Some(to("web", 3000)));
        assert_eq!(destination("http://web"), Some(to("web", 80)));
        assert_eq!(destination("https://web"), Some(to("web", 443)));
        assert_eq!(destination("http://[::1]:8080"), Some(to("::1", 8080)));
        assert_eq!(destination("http://[::1]"), Some(to("::1", 80)));
        for unknown in [
            "http://$upstream",
            "$scheme://web",
            "web:3000",
            "http://",
            "http://web:http",
        ] {
            assert_eq!(destination(unknown), None, "{unknown}");
        }
        let variables = BTreeMap::from([
            ("port".to_owned(), "8080".to_owned()),
            ("port_b".to_owned(), "9090".to_owned()),
        ]);
        assert_eq!(
            substituted("http://a:$port_b/${port}", &variables),
            "http://a:9090/8080"
        );
    }

    #[test]
    fn only_the_named_places_are_read_and_a_missing_one_is_said() {
        assert_eq!(read(&[]), Found::Off);
        let dir = std::env::temp_dir().join(format!("pt-proxies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let conf = "server { server_name a.example.com; location / { proxy_pass http://a:1; } }";
        std::fs::write(dir.join("a.conf"), conf).unwrap();
        std::fs::write(dir.join("b.conf.disabled"), conf.replace("a.", "b.")).unwrap();
        std::fs::write(dir.join("sub/c.conf"), conf.replace("a.", "c.")).unwrap();
        let Found::Ok { items } = read(&[dir.clone(), dir.join("nowhere")]) else {
            panic!("the directory is there")
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].domains, ["a.example.com"]);
        assert!(matches!(
            read(&[dir.join("nowhere")]),
            Found::Unavailable { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

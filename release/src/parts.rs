//! Everything a release is made of besides PilotTree's own code: the
//! crates compiled into its programs and the packages bundled into its
//! console. Two things are written from the one list — a bill of
//! materials a scanner reads (CycloneDX), and the notices their licences
//! ask to travel with what is distributed.
//!
//! The list is read from what the build itself is held to: `cargo
//! metadata` for the machines a release is built for, `Cargo.lock`, and the
//! console's `package-lock.json`. Nothing is fetched.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Where a part comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A crate compiled into `pt` or `pt-agent`.
    Crate,
    /// A package bundled into the console.
    Npm,
}

/// One thing a release contains that PilotTree's authors did not write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub kind: Kind,
    pub name: String,
    pub version: String,
    /// As its authors state it: an SPDX expression, when they gave one.
    pub licence: String,
    /// Where its source is kept, when it says.
    pub home: String,
    /// The hash its lock file pins it to: the algorithm and hexadecimal.
    pub hash: Option<(&'static str, String)>,
    /// Where it is unpacked on this machine, to read its licence from.
    pub dir: Option<PathBuf>,
}

impl Part {
    /// The name scanners know it by.
    #[must_use]
    pub fn purl(&self) -> String {
        match self.kind {
            Kind::Crate => format!("pkg:cargo/{}@{}", self.name, self.version),
            Kind::Npm => format!("pkg:npm/{}@{}", self.name.replace('@', "%40"), self.version),
        }
    }
}

/// The checksums `Cargo.lock` pins each crate to, by name and version.
#[must_use]
pub fn lock_checksums(lock: &str) -> HashMap<(String, String), String> {
    let mut found = HashMap::new();
    let (mut name, mut version) = (String::new(), String::new());
    let value = |line: &str| line.split('"').nth(1).unwrap_or_default().to_owned();
    for line in lock.lines() {
        if line == "[[package]]" {
            name.clear();
            version.clear();
        } else if line.starts_with("name = ") {
            name = value(line);
        } else if line.starts_with("version = ") {
            version = value(line);
        } else if line.starts_with("checksum = ") {
            found.insert((name.clone(), version.clone()), value(line));
        }
    }
    found
}

/// The crates that end up in the programs named by `roots`, read from one
/// `cargo metadata`: what they depend on to be built and to run, and not
/// what only their tests need. The workspace's own crates are not parts.
pub fn crates(
    metadata: &Value,
    roots: &[&str],
    checksums: &HashMap<(String, String), String>,
) -> Result<Vec<Part>, String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("this is not what `cargo metadata` prints")?;
    let by_id: HashMap<&str, &Value> = packages
        .iter()
        .filter_map(|package| Some((package["id"].as_str()?, package)))
        .collect();
    let own: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let nodes: HashMap<&str, &Value> = metadata["resolve"]["nodes"]
        .as_array()
        .ok_or("`cargo metadata` was run with --no-deps")?
        .iter()
        .filter_map(|node| Some((node["id"].as_str()?, node)))
        .collect();

    let mut queue: VecDeque<&str> = VecDeque::new();
    for root in roots {
        let id = packages
            .iter()
            .find(|package| {
                package["name"] == *root && own.contains(package["id"].as_str().unwrap_or_default())
            })
            .and_then(|package| package["id"].as_str())
            .ok_or_else(|| format!("the workspace has no crate called {root}"))?;
        queue.push_back(id);
    }
    let mut seen: BTreeSet<&str> = queue.iter().copied().collect();
    while let Some(id) = queue.pop_front() {
        let deps = nodes
            .get(id)
            .and_then(|node| node["deps"].as_array())
            .ok_or_else(|| format!("`cargo metadata` does not say what {id} depends on"))?;
        for dep in deps {
            // Used to build it or to run it: anything but a test's alone.
            let used = dep["dep_kinds"]
                .as_array()
                .is_none_or(|kinds| kinds.iter().any(|kind| kind["kind"] != "dev"));
            let Some(pkg) = dep["pkg"].as_str() else {
                continue;
            };
            if used && seen.insert(pkg) {
                queue.push_back(pkg);
            }
        }
    }

    let mut parts = Vec::new();
    for id in seen {
        if own.contains(id) {
            continue;
        }
        let package = by_id
            .get(id)
            .ok_or_else(|| format!("`cargo metadata` does not describe {id}"))?;
        let text = |key: &str| package[key].as_str().unwrap_or_default().to_owned();
        let (name, version) = (text("name"), text("version"));
        let licence = match package["license"].as_str() {
            // The older way of writing "either".
            Some(expression) => expression.replace('/', " OR "),
            None => String::new(),
        };
        let home = [text("repository"), text("homepage")]
            .into_iter()
            .find(|url| !url.is_empty())
            .unwrap_or_default();
        parts.push(Part {
            kind: Kind::Crate,
            hash: checksums
                .get(&(name.clone(), version.clone()))
                .map(|sum| ("SHA-256", sum.clone())),
            dir: Path::new(&text("manifest_path"))
                .parent()
                .map(Path::to_owned),
            name,
            version,
            licence,
            home,
        });
    }
    Ok(parts)
}

/// The packages bundled into the console: every one in its lock file that
/// is not there for building or checking it only.
pub fn npm(lock: &Value, modules: &Path) -> Result<Vec<Part>, String> {
    let packages = lock["packages"]
        .as_object()
        .ok_or("this is not a package-lock.json (version 3)")?;
    let mut parts = Vec::new();
    for (path, package) in packages {
        // "" is the console itself; a `dev` one is not shipped.
        let Some(name) = path.rsplit_once("node_modules/").map(|(_, name)| name) else {
            continue;
        };
        if package["dev"] == true {
            continue;
        }
        let text = |key: &str| package[key].as_str().unwrap_or_default().to_owned();
        // `sha512-<base64>`, as npm writes it.
        let hash = text("integrity").strip_prefix("sha512-").and_then(|sum| {
            let bytes = data_encoding::BASE64.decode(sum.as_bytes()).ok()?;
            Some(("SHA-512", data_encoding::HEXLOWER.encode(&bytes)))
        });
        parts.push(Part {
            kind: Kind::Npm,
            name: name.to_owned(),
            version: text("version"),
            licence: text("license"),
            home: text("resolved"),
            hash,
            dir: Some(modules.join(path.trim_start_matches("node_modules/"))),
        });
    }
    Ok(parts)
}

/// One list from several: a release is built for more than one kind of
/// machine, and a part used on any of them is in it once.
#[must_use]
pub fn merged(lists: impl IntoIterator<Item = Vec<Part>>) -> Vec<Part> {
    let mut by_key: BTreeMap<(Kind, String, String), Part> = BTreeMap::new();
    for part in lists.into_iter().flatten() {
        by_key
            .entry((part.kind, part.name.clone(), part.version.clone()))
            .or_insert(part);
    }
    by_key.into_values().collect()
}

/// The bill of materials: CycloneDX 1.5, as JSON. The same parts give the
/// same document, byte for byte.
#[must_use]
pub fn cyclonedx(product: &str, version: &str, parts: &[Part]) -> Value {
    let components: Vec<Value> = parts
        .iter()
        .map(|part| {
            let mut component = json!({
                "type": "library",
                "bom-ref": part.purl(),
                "name": part.name,
                "version": part.version,
                "purl": part.purl(),
            });
            if !part.licence.is_empty() {
                component["licenses"] = json!([{ "expression": part.licence }]);
            }
            if let Some((algorithm, content)) = &part.hash {
                component["hashes"] = json!([{ "alg": algorithm, "content": content }]);
            }
            if !part.home.is_empty() {
                let kind = if part.kind == Kind::Npm {
                    "distribution"
                } else {
                    "vcs"
                };
                component["externalReferences"] = json!([{ "type": kind, "url": part.home }]);
            }
            component
        })
        .collect();
    // An identifier that is this list's and no other's.
    let digest = Sha256::digest(
        format!("{product} {version} {}", Value::Array(components.clone())).as_bytes(),
    );
    let hex = data_encoding::HEXLOWER.encode(&digest[..16]);
    let serial = format!(
        "urn:uuid:{}-{}-4{}-8{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    );
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": format!("pkg:generic/{}@{version}", product.to_lowercase()),
                "name": product,
                "version": version,
                "licenses": [{ "license": { "id": "MIT" } }],
            },
        },
        "components": components,
    })
}

/// The files of a package that state its licence or ask to be passed on.
fn licence_files(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let upper = name.to_uppercase();
        let wanted = [
            "LICENSE",
            "LICENCE",
            "COPYING",
            "NOTICE",
            "UNLICENSE",
            "COPYRIGHT",
        ]
        .iter()
        .any(|start| upper.starts_with(start));
        if !wanted || !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path()) {
            let text = String::from_utf8_lossy(&bytes);
            // The same text is the same text however its lines end.
            let text: Vec<&str> = text.lines().map(str::trim_end).collect();
            let text = text.join("\n").trim().to_owned();
            if !text.is_empty() {
                found.push((name, text));
            }
        }
    }
    found.sort();
    found
}

/// The notices that go with a release: every part, the licence it states,
/// and each licence text once, under the parts that carry it.
#[must_use]
pub fn notices(product: &str, version: &str, parts: &[Part]) -> String {
    let mut out = format!(
        "{product} {version} — what it is made of\n\n\
         {product} itself is under the MIT licence. Its programs and its console\n\
         contain the works listed here, each under the licence its authors chose;\n\
         the texts those licences ask to be passed on follow the list. The images\n\
         also contain a Debian system, whose own notices are in each image under\n\
         /usr/share/doc/*/copyright.\n"
    );
    // Each distinct text, and which parts carry it.
    let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (kind, title) in [
        (Kind::Crate, "In the programs (Rust crates)"),
        (Kind::Npm, "In the console (npm packages)"),
    ] {
        let of_kind: Vec<&Part> = parts.iter().filter(|part| part.kind == kind).collect();
        out.push_str(&format!("\n{title}: {}\n\n", of_kind.len()));
        for part in of_kind {
            let label = format!("{} {}", part.name, part.version);
            let licence = if part.licence.is_empty() {
                "see its licence file below"
            } else {
                &part.licence
            };
            out.push_str(&format!("  {label} — {licence}"));
            if !part.home.is_empty() {
                out.push_str(&format!(" — {}", part.home));
            }
            let files = part.dir.as_deref().map(licence_files).unwrap_or_default();
            if files.is_empty() {
                out.push_str(" (no licence file in the package)");
            }
            out.push('\n');
            for (_, text) in files {
                texts.entry(text).or_default().push(label.clone());
            }
        }
    }
    out.push_str("\nThe texts\n");
    // The ones most parts share first.
    let mut texts: Vec<(String, Vec<String>)> = texts.into_iter().collect();
    texts.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    for (text, carriers) in texts {
        out.push_str(&format!(
            "\n{}\nWith: {}\n{}\n\n{text}\n",
            "=".repeat(72),
            carriers.join(", "),
            "=".repeat(72)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Value {
        let package = |name: &str, version: &str, licence: Value, source: bool| {
            json!({
                "name": name, "version": version,
                "id": format!("{name}@{version}"),
                "license": licence,
                "repository": if source { Value::from(format!("https://example.org/{name}")) } else { Value::Null },
                "manifest_path": format!("/registry/{name}-{version}/Cargo.toml"),
            })
        };
        let dep = |pkg: &str, kinds: &[Value]| {
            let kinds: Vec<Value> = kinds.iter().map(|kind| json!({ "kind": kind })).collect();
            json!({ "pkg": pkg, "dep_kinds": kinds })
        };
        json!({
            "packages": [
                package("pilottree-server", "0.0.0", json!("MIT"), false),
                package("pilottree-proto", "0.0.0", json!("MIT"), false),
                package("pilottree-agent", "0.0.0", json!("MIT"), false),
                package("runs", "1.0.0", json!("MIT/Apache-2.0"), true),
                package("builds", "2.0.0", json!("BSD-3-Clause"), true),
                package("below", "0.3.0", Value::Null, false),
                package("tests-only", "9.9.9", json!("MIT"), true),
                package("both-ways", "1.1.0", json!("ISC"), true),
                package("of-the-agent", "4.0.0", json!("Zlib"), true),
            ],
            "workspace_members": ["pilottree-server@0.0.0", "pilottree-proto@0.0.0", "pilottree-agent@0.0.0"],
            "resolve": { "nodes": [
                { "id": "pilottree-server@0.0.0", "deps": [
                    dep("pilottree-proto@0.0.0", &[Value::Null]),
                    dep("runs@1.0.0", &[Value::Null]),
                    dep("builds@2.0.0", &[json!("build")]),
                    dep("tests-only@9.9.9", &[json!("dev")]),
                    dep("both-ways@1.1.0", &[json!("dev"), Value::Null]),
                ] },
                { "id": "pilottree-proto@0.0.0", "deps": [] },
                { "id": "pilottree-agent@0.0.0", "deps": [dep("of-the-agent@4.0.0", &[Value::Null])] },
                { "id": "runs@1.0.0", "deps": [dep("below@0.3.0", &[Value::Null])] },
                { "id": "builds@2.0.0", "deps": [] },
                { "id": "below@0.3.0", "deps": [] },
                { "id": "tests-only@9.9.9", "deps": [] },
                { "id": "both-ways@1.1.0", "deps": [] },
                { "id": "of-the-agent@4.0.0", "deps": [] },
            ] },
        })
    }

    const LOCK: &str = "version = 4\n\n[[package]]\nname = \"runs\"\nversion = \"1.0.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
        checksum = \"aa11\"\ndependencies = [\n \"below\",\n]\n\n[[package]]\nname = \"pilottree-proto\"\n\
        version = \"0.0.0\"\n\n[[package]]\nname = \"below\"\nversion = \"0.3.0\"\nchecksum = \"bb22\"\n";

    #[test]
    fn the_lock_file_says_what_each_crate_is_pinned_to() {
        let sums = lock_checksums(LOCK);
        assert_eq!(sums.len(), 2);
        assert_eq!(sums[&("runs".to_owned(), "1.0.0".to_owned())], "aa11");
        assert_eq!(sums[&("below".to_owned(), "0.3.0".to_owned())], "bb22");
    }

    #[test]
    fn the_crates_of_a_program_are_what_it_is_built_from_and_not_what_tests_it() {
        let sums = lock_checksums(LOCK);
        let names = |roots: &[&str]| -> Vec<String> {
            crates(&metadata(), roots, &sums)
                .unwrap()
                .into_iter()
                .map(|part| part.name)
                .collect()
        };
        // What it runs with, what builds it, what those need — and nothing
        // of the workspace's own, nor what only a test uses.
        assert_eq!(
            names(&["pilottree-server"]),
            ["below", "both-ways", "builds", "runs"]
        );
        assert_eq!(names(&["pilottree-agent"]), ["of-the-agent"]);
        assert_eq!(names(&["pilottree-server", "pilottree-agent"]).len(), 5);
        assert!(crates(&metadata(), &["nothing-of-ours"], &sums).is_err());
        // A crate outside the workspace is not a place to start from.
        assert!(crates(&metadata(), &["runs"], &sums).is_err());
        assert!(crates(&json!({}), &["pilottree-server"], &sums).is_err());

        let parts = crates(&metadata(), &["pilottree-server"], &sums).unwrap();
        let runs = parts.iter().find(|part| part.name == "runs").unwrap();
        assert_eq!(runs.licence, "MIT OR Apache-2.0");
        assert_eq!(runs.home, "https://example.org/runs");
        assert_eq!(runs.hash, Some(("SHA-256", "aa11".to_owned())));
        assert_eq!(runs.dir.as_deref(), Some(Path::new("/registry/runs-1.0.0")));
        assert_eq!(runs.purl(), "pkg:cargo/runs@1.0.0");
        let below = parts.iter().find(|part| part.name == "below").unwrap();
        assert_eq!((below.licence.as_str(), below.home.as_str()), ("", ""));
    }

    fn lock() -> Value {
        json!({ "lockfileVersion": 3, "packages": {
            "": { "name": "pilottree-web", "version": "0.0.0" },
            "node_modules/@scope/shown": {
                "version": "6.0.0", "license": "MIT",
                "resolved": "https://registry.npmjs.org/@scope/shown/-/shown-6.0.0.tgz",
                // sha512 of nothing in particular: 64 bytes of 0x01.
                "integrity": format!("sha512-{}", data_encoding::BASE64.encode(&[1u8; 64])),
            },
            "node_modules/builder": { "version": "8.0.0", "license": "MIT", "dev": true },
            "node_modules/outer/node_modules/inner": { "version": "1.2.3", "license": "ISC" },
        } })
    }

    #[test]
    fn the_packages_of_the_console_are_the_ones_it_is_shipped_with() {
        let parts = npm(&lock(), Path::new("/web/node_modules")).unwrap();
        let names: Vec<&str> = parts.iter().map(|part| part.name.as_str()).collect();
        assert_eq!(names, ["@scope/shown", "inner"]);
        let shown = &parts[0];
        assert_eq!(shown.purl(), "pkg:npm/%40scope/shown@6.0.0");
        assert_eq!(shown.hash, Some(("SHA-512", "01".repeat(64))));
        assert_eq!(
            shown.dir.as_deref(),
            Some(Path::new("/web/node_modules/@scope/shown"))
        );
        assert_eq!(
            parts[1].dir.as_deref(),
            Some(Path::new("/web/node_modules/outer/node_modules/inner"))
        );
        assert!(npm(&json!({ "dependencies": {} }), Path::new("/")).is_err());
    }

    #[test]
    fn a_part_used_on_several_kinds_of_machine_is_listed_once() {
        let sums = lock_checksums(LOCK);
        let one = crates(&metadata(), &["pilottree-server"], &sums).unwrap();
        let other = crates(&metadata(), &["pilottree-agent", "pilottree-server"], &sums).unwrap();
        let all = merged([one, other, npm(&lock(), Path::new("/m")).unwrap()]);
        let names: Vec<&str> = all.iter().map(|part| part.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "below",
                "both-ways",
                "builds",
                "of-the-agent",
                "runs",
                "@scope/shown",
                "inner"
            ]
        );
    }

    #[test]
    fn the_bill_of_materials_names_every_part_and_is_the_same_each_time() {
        let sums = lock_checksums(LOCK);
        let parts = merged([
            crates(&metadata(), &["pilottree-server"], &sums).unwrap(),
            npm(&lock(), Path::new("/m")).unwrap(),
        ]);
        let bom = cyclonedx("PilotTree", "1.2.0", &parts);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.5");
        assert_eq!(bom["metadata"]["component"]["version"], "1.2.0");
        let components = bom["components"].as_array().unwrap();
        assert_eq!(components.len(), parts.len());
        let runs = components.iter().find(|c| c["name"] == "runs").unwrap();
        assert_eq!(runs["purl"], "pkg:cargo/runs@1.0.0");
        assert_eq!(runs["licenses"][0]["expression"], "MIT OR Apache-2.0");
        assert_eq!(
            runs["hashes"][0],
            json!({ "alg": "SHA-256", "content": "aa11" })
        );
        // What states no licence and no hash claims none.
        let below = components.iter().find(|c| c["name"] == "below").unwrap();
        assert!(below.get("licenses").is_none());
        let builds = components.iter().find(|c| c["name"] == "builds").unwrap();
        assert!(builds.get("hashes").is_none());

        let serial = bom["serialNumber"].as_str().unwrap();
        assert_eq!(serial.len(), "urn:uuid:".len() + 36);
        assert_eq!(cyclonedx("PilotTree", "1.2.0", &parts), bom);
        assert_ne!(
            cyclonedx("PilotTree", "1.2.1", &parts)["serialNumber"],
            serial
        );
        assert_ne!(
            cyclonedx("PilotTree", "1.2.0", &parts[1..])["serialNumber"],
            serial
        );
    }

    #[test]
    fn the_notices_carry_each_licence_text_once_under_the_parts_it_comes_with() {
        let dir = std::env::temp_dir().join(format!("pt-release-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (name, files) in [
            (
                "one",
                vec![
                    ("LICENSE-MIT", "Permission is hereby granted\r\n"),
                    ("README.md", "not a licence"),
                ],
            ),
            (
                "two",
                vec![
                    ("license.txt", "Permission is hereby granted  \n\n"),
                    ("NOTICE", "Portions by someone"),
                ],
            ),
            ("three", vec![]),
        ] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            for (file, text) in files {
                std::fs::write(dir.join(name).join(file), text).unwrap();
            }
        }
        let part = |kind, name: &str, licence: &str| Part {
            kind,
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            licence: licence.to_owned(),
            home: String::new(),
            hash: None,
            dir: Some(dir.join(name)),
        };
        let text = notices(
            "PilotTree",
            "1.2.0",
            &[
                part(Kind::Crate, "one", "MIT"),
                part(Kind::Crate, "three", ""),
                part(Kind::Npm, "two", "MIT"),
            ],
        );
        assert!(text.starts_with("PilotTree 1.2.0"));
        assert!(text.contains("In the programs (Rust crates): 2"));
        assert!(text.contains("In the console (npm packages): 1"));
        assert!(text.contains("  one 1.0.0 — MIT\n"));
        assert!(text.contains(
            "  three 1.0.0 — see its licence file below (no licence file in the package)\n"
        ));
        // The same words, whatever the line endings: once, under both.
        assert_eq!(text.matches("Permission is hereby granted").count(), 1);
        assert!(text.contains("With: one 1.0.0, two 1.0.0\n"));
        assert!(text.contains("With: two 1.0.0\n"));
        assert!(text.contains("Portions by someone"));
        assert!(!text.contains("not a licence"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

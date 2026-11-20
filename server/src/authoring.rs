//! Making an extension module: the `pt ext` commands. They need no
//! server and no database — a module's author runs them on their own
//! computer: start one, try it as a machine would run it, make its
//! package, sign it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pilottree_proto::extension::{
    self, API, Asker, MANIFEST_FILE, Manifest, Package, Request, Target,
};
use serde_json::{Map, Value, json};

use crate::extensions;

pub const USAGE: &str = "\
  pt ext new DIR [ID]      start an extension module in DIR: a description and a program to fill in
  pt ext test DIR OPERATION [--type KIND] [--name NAME] [--attrs JSON] [--params JSON]
  pt ext test DIR --discover
                           start the module in DIR as a machine would and show what it answers
  pt ext pack DIR [-o FILE]
                           check the module in DIR and make its package
  pt ext keygen FILE       make a key to sign packages with (FILE) and print its public half
  pt ext sign PACKAGE --key FILE
                           sign a package: writes PACKAGE.sig
  pt ext verify PACKAGE [SIGNATURE]
                           read a package: what it is, what it adds, and who signed it";

/// Where a module tried here keeps what it writes: a home of its own, as
/// it has on a machine.
const TEST_HOME: &str = ".pt-test-home";

type Failure = Box<dyn std::error::Error + Send + Sync>;

fn manifest_in(dir: &Path) -> Result<Manifest, Failure> {
    let file = dir.join(MANIFEST_FILE);
    let text =
        std::fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))?;
    let manifest: Manifest = toml::from_str(&text)
        .map_err(|error| format!("{}: {}", file.display(), error.message()))?;
    let problems = manifest.problems();
    if !problems.is_empty() {
        return Err(format!("{}:\n  {}", file.display(), problems.join("\n  ")).into());
    }
    Ok(manifest)
}

fn files_in(dir: &Path, below: &Path, found: &mut Vec<PathBuf>) -> Result<(), Failure> {
    let mut entries: Vec<_> = std::fs::read_dir(dir.join(below))?.collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        if below.as_os_str().is_empty() && (name == ".git" || name == TEST_HOME) {
            continue;
        }
        let path = below.join(&name);
        let kind = entry.file_type()?;
        if kind.is_dir() {
            files_in(dir, &path, found)?;
        } else if kind.is_file() {
            found.push(path);
        } else {
            return Err(format!(
                "{} is neither a file nor a directory: a package holds nothing else",
                path.display()
            )
            .into());
        }
    }
    Ok(())
}

/// Makes the package of the module in a directory: the same bytes each
/// time for the same files, so that two people who pack it can compare.
pub fn pack(dir: &Path) -> Result<(Manifest, Vec<u8>), Failure> {
    use std::os::unix::fs::PermissionsExt;

    let manifest = manifest_in(dir)?;
    let mut files = Vec::new();
    files_in(dir, Path::new(""), &mut files)?;
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for file in &files {
        let content = std::fs::read(dir.join(file))?;
        let runs = std::fs::metadata(dir.join(file))?.permissions().mode() & 0o111 != 0;
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(if runs { 0o755 } else { 0o644 });
        header.set_mtime(0);
        builder.append_data(&mut header, file, content.as_slice())?;
    }
    let bytes = builder.into_inner()?.finish()?;
    // As a server would read it.
    extensions::read(&bytes)?;
    Ok((manifest, bytes))
}

const NEW_MANIFEST: &str = r#"# What this module is, what it adds and how it is started.
# `pt ext test` tries it; `pt ext pack` checks this file and makes the package.

[extension]
id = "ID"
name = "NAME"
version = "0.1.0"
description = ""
author = ""
license = ""
format = 1
api = 1

[run]
# A list of arguments, never a line for a shell. What begins with ./ is a
# file of this package. Any language: the module only reads a line of
# JSON and writes lines of JSON.
command = ["/bin/sh", "./module.sh"]

# What the module needs of a machine. Shown to whoever installs it.
[resources]
network = []
paths = []
devices = []
programs = ["sh"]

# 0: the module is never asked what it finds.
[discovery]
every_minutes = 0

# A kind of node of its own. Everything a module names begins with ext.ID.
[[node_types]]
key = "ext.ID.thing"
icon = "box"
parents = ["server"]

# Something it does to a node. The capability that allows it is
# ext.ID.hello, granted like any other.
[[operations]]
key = "hello"
name = "Say hello"
description = ""
# read: it only looks. change: anything else.
class = "read"
# Whether an AI may be let do it at all.
ai = true
node_types = ["ext.ID.thing"]
timeout_seconds = 30
[[operations.params]]
key = "to"
label = "Whom to greet"
kind = "text"
default = "world"
"#;

const NEW_PROGRAM: &str = r#"#!/bin/sh
# The module: started for each thing asked of it. It reads one line of
# JSON, and writes lines of JSON:
#   {"log":"…"}       something to show while it works
#   {"result":{…}}    the end: "summary" in one line, "output" to read
#   {"error":"…"}     the end: what went wrong
read -r asked
say() { printf '%s\n' "$1"; }
case "$asked" in
  *'"method":"discover"'*)
    say '{"result":{"items":[]}}' ;;
  *'"operation":"hello"'*)
    say '{"log":"thinking"}'
    say '{"result":{"summary":"hello","output":"hello from the module\n"}}' ;;
  *)
    say '{"error":"this module does not know that"}' ;;
esac
"#;

fn new(dir: &Path, id: Option<&str>) -> Result<i32, Failure> {
    let id = match id {
        Some(id) => id.to_owned(),
        None => dir
            .file_name()
            .map(|name| name.to_string_lossy().to_lowercase())
            .unwrap_or_default(),
    };
    if !extension::valid_id(&id) {
        return Err(format!(
            "`{id}` cannot be a module's id: 1 to 24 lower-case letters, digits and hyphens, beginning with a letter"
        )
        .into());
    }
    if dir.join(MANIFEST_FILE).exists() {
        return Err(format!("{} holds a module already", dir.display()).into());
    }
    std::fs::create_dir_all(dir)?;
    let manifest = NEW_MANIFEST.replace("ID", &id).replace("NAME", &id);
    std::fs::write(dir.join(MANIFEST_FILE), manifest)?;
    std::fs::write(dir.join("module.sh"), NEW_PROGRAM)?;
    println!("A module to fill in is in {}:", dir.display());
    println!("  {MANIFEST_FILE}   what it is, what it adds, how it is started");
    println!("  module.sh        the program");
    println!("Try it:  pt ext test {} hello", dir.display());
    Ok(0)
}

fn option<'a>(options: &'a [&'a str], name: &str) -> Result<Option<&'a str>, Failure> {
    match options.iter().position(|option| *option == name) {
        None => Ok(None),
        Some(at) => options
            .get(at + 1)
            .copied()
            .map(Some)
            .ok_or_else(|| format!("{name} needs a value").into()),
    }
}

fn object(text: Option<&str>, what: &str) -> Result<Map<String, Value>, Failure> {
    match text {
        None => Ok(Map::new()),
        Some(text) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.as_object().cloned())
            .ok_or_else(|| format!("{what} is a JSON object, like '{{\"key\":\"value\"}}'").into()),
    }
}

/// Starts the module in a directory as a machine would — one line in,
/// lines out — and shows what it answered.
fn test(dir: &Path, what: &str, options: &[&str]) -> Result<i32, Failure> {
    let manifest = manifest_in(dir)?;
    let dir = std::fs::canonicalize(dir)?;
    let request = if what == "--discover" {
        Request::Discover { pilottree: API }
    } else {
        let operation = manifest
            .operation(what)
            .ok_or_else(|| format!("the module has no operation `{what}`"))?;
        let kind = option(options, "--type")?
            .unwrap_or(&operation.node_types[0])
            .to_owned();
        if !operation.node_types.contains(&kind) {
            return Err(format!("`{what}` is not done to a node of the kind `{kind}`").into());
        }
        Request::Operate {
            pilottree: API,
            operation: what.to_owned(),
            node: Target {
                id: uuid::Uuid::nil(),
                name: option(options, "--name")?.unwrap_or("a-node").to_owned(),
                kind,
                attrs: Value::Object(object(option(options, "--attrs")?, "--attrs")?),
            },
            params: operation.told(&object(option(options, "--params")?, "--params")?)?,
            asker: Asker {
                kind: "person".to_owned(),
                name: "you".to_owned(),
            },
        }
    };
    let line = serde_json::to_string(&request)?;
    let home = dir.join(TEST_HOME);
    std::fs::create_dir_all(&home)?;
    let argv: Vec<String> = manifest
        .run
        .command
        .iter()
        .map(|arg| match arg.strip_prefix("./") {
            Some(file) => dir.join(file).to_string_lossy().into_owned(),
            None => arg.clone(),
        })
        .collect();
    println!("→ {line}");
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(&dir)
        .env("HOME", &home)
        .env("PILOTTREE_EXTENSION", &manifest.extension.id)
        .env("PILOTTREE_EXTENSION_VERSION", &manifest.extension.version)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{} could not be started: {error}", argv[0]))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A module that ends without reading is heard out all the same.
        let _ = writeln!(stdin, "{line}");
    }
    let output = child.wait_with_output()?;
    let written = String::from_utf8_lossy(&output.stdout);
    for line in written.lines() {
        println!("← {line}");
    }
    let (shown, end) = extension::heard(&written);
    println!();
    if !shown.is_empty() {
        println!("shown as it went:\n{}", shown.trim_end());
    }
    let prefix = manifest.prefix();
    match end {
        Ok(done) => {
            if what == "--discover" {
                println!("found: {}", done.items.len());
                for item in &done.items {
                    let heard = if item.kind.starts_with(&prefix) && !item.key.is_empty() {
                        ""
                    } else {
                        "   (not heard: not a kind of this module's, or without a key)"
                    };
                    println!("  {} — {} ({}){heard}", item.key, item.name, item.kind);
                }
            } else {
                println!("done: {}", done.summary);
                if !done.output.is_empty() {
                    println!("{}", done.output.trim_end());
                }
            }
            Ok(0)
        }
        Err(reason) => {
            println!(
                "failed: {reason} (exit status {})",
                output.status.code().unwrap_or(-1)
            );
            Ok(1)
        }
    }
}

fn describe(manifest: &Manifest, package: &Package, files: &[(String, u64)]) {
    let about = &manifest.extension;
    println!("{} {} — {}", about.id, about.version, about.name);
    println!("  size {} bytes, sha256 {}", package.size, package.sha256);
    println!("  started with: {}", manifest.run.command.join(" "));
    let resources = &manifest.resources;
    for (what, list) in [
        ("network", &resources.network),
        ("paths", &resources.paths),
        ("devices", &resources.devices),
        ("programs", &resources.programs),
    ] {
        if !list.is_empty() {
            println!("  asks for {what}: {}", list.join(", "));
        }
    }
    for kind in &manifest.node_types {
        println!("  adds the kind of node {}", kind.key);
    }
    for operation in &manifest.operations {
        println!(
            "  adds the operation {} ({}{}) — {}",
            manifest.capability(&operation.key),
            operation.class,
            if operation.ai {
                ", may be let to an AI"
            } else {
                ""
            },
            operation.name
        );
    }
    println!("  {} files", files.len());
}

fn sig_file(package: &Path) -> PathBuf {
    let mut name = package.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

/// Runs `pt ext …`. Returns the process's exit code.
pub fn run(args: &[&str]) -> Result<i32, Failure> {
    match args {
        ["new", dir] => new(Path::new(dir), None),
        ["new", dir, id] => new(Path::new(dir), Some(id)),
        ["test", dir, what, options @ ..] => test(Path::new(dir), what, options),
        ["pack", dir, options @ ..] => {
            let (manifest, bytes) = pack(Path::new(dir))?;
            let file = match option(options, "-o")? {
                Some(file) => PathBuf::from(file),
                None => PathBuf::from(format!(
                    "{}-{}.tar.gz",
                    manifest.extension.id, manifest.extension.version
                )),
            };
            std::fs::write(&file, &bytes)?;
            let read = extensions::read(&bytes)?;
            describe(&read.manifest, &read.package, &read.files);
            println!(
                "Written to {}. Sign it:  pt ext sign {} --key FILE",
                file.display(),
                file.display()
            );
            Ok(0)
        }
        ["keygen", file] => {
            use std::os::unix::fs::OpenOptionsExt;

            let mut secret = [0u8; 32];
            getrandom::fill(&mut secret).map_err(|error| error.to_string())?;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(file)
                .map_err(|error| format!("{file}: {error}"))?;
            writeln!(out, "{}", pilottree_proto::encode_key(&secret))?;
            println!(
                "The key is in {file}: whoever holds it signs as you. Keep it off the server."
            );
            println!("Its public half — what a machine lists under [extensions] signers:");
            println!();
            println!(
                "    {}",
                pilottree_proto::encode_key(&pilottree_proto::update::public_key(&secret))
            );
            println!();
            Ok(0)
        }
        ["sign", file, "--key", key] => {
            let bytes = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
            let read = extensions::read(&bytes)?;
            let secret = std::fs::read_to_string(key)
                .ok()
                .and_then(|text| pilottree_proto::decode_key(&text))
                .ok_or_else(|| format!("{key} does not hold a key made by `pt ext keygen`"))?;
            let signer = pilottree_proto::encode_key(&pilottree_proto::update::public_key(&secret));
            let signed =
                json!({ "signer": signer, "signature": extension::sign(&secret, &read.package) });
            let out = sig_file(Path::new(file));
            std::fs::write(&out, format!("{signed}\n"))?;
            println!(
                "Signed {} {} as {signer}",
                read.package.id, read.package.version
            );
            println!(
                "The signature is in {}: it goes wherever the package goes.",
                out.display()
            );
            Ok(0)
        }
        ["verify", file, rest @ ..] => {
            let bytes = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
            let read = extensions::read(&bytes)?;
            let problems = read.manifest.problems();
            describe(&read.manifest, &read.package, &read.files);
            let signature = match rest {
                [] => sig_file(Path::new(file)),
                [signature] => PathBuf::from(signature),
                _ => return Ok(2),
            };
            let signed = match std::fs::read_to_string(&signature) {
                Err(_) => {
                    println!("Not signed: there is no {}", signature.display());
                    None
                }
                Ok(text) => {
                    let said: Value = serde_json::from_str(&text).unwrap_or_default();
                    let signer = said["signer"].as_str().unwrap_or_default().to_owned();
                    let good = pilottree_proto::decode_key(&signer).is_some_and(|key| {
                        extension::verify(
                            &key,
                            &read.package,
                            said["signature"].as_str().unwrap_or_default(),
                        )
                    });
                    if good {
                        println!("Signed by {signer}");
                    } else {
                        println!(
                            "The signature in {} is NOT its signer's over this package.",
                            signature.display()
                        );
                    }
                    Some(good)
                }
            };
            for problem in &problems {
                println!("problem: {problem}");
            }
            Ok(i32::from(!problems.is_empty() || signed == Some(false)))
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pt-authoring-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_module_is_started_tried_packed_signed_and_read_back() {
        let dir = scratch();
        let module = dir.join("greeter");
        let at = module.to_str().unwrap();
        assert_eq!(run(&["new", at]).unwrap(), 0);
        assert!(run(&["new", at]).is_err(), "not over one that is there");
        assert!(run(&["new", dir.join("Bad Name").to_str().unwrap()]).is_err());

        // Tried as a machine would run it; what it writes while tried is
        // no part of its package.
        assert_eq!(
            run(&["test", at, "hello", "--params", "{\"to\":\"you\"}"]).unwrap(),
            0
        );
        assert_eq!(run(&["test", at, "--discover"]).unwrap(), 0);
        assert!(run(&["test", at, "goodbye"]).is_err());
        assert!(run(&["test", at, "hello", "--params", "{\"volume\":11}"]).is_err());
        assert!(run(&["test", at, "hello", "--type", "server"]).is_err());
        assert!(module.join(TEST_HOME).is_dir());

        // Packed: the same bytes each time, and what a server reads.
        let (manifest, bytes) = pack(&module).unwrap();
        assert_eq!(pack(&module).unwrap().1, bytes);
        assert_eq!(manifest.extension.id, "greeter");
        let read = extensions::read(&bytes).unwrap();
        let names: Vec<&str> = read.files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, [MANIFEST_FILE, "module.sh"]);
        let file = dir.join("greeter.tar.gz");
        let file = file.to_str().unwrap();
        assert_eq!(run(&["pack", at, "-o", file]).unwrap(), 0);
        assert_eq!(std::fs::read(file).unwrap(), bytes);

        // Signed, and read back with who signed it; a package changed
        // after it was signed is said to be so.
        let key = dir.join("publisher.key");
        let key = key.to_str().unwrap();
        assert_eq!(
            run(&["verify", file]).unwrap(),
            0,
            "unsigned is not a fault"
        );
        assert_eq!(run(&["keygen", key]).unwrap(), 0);
        assert!(run(&["keygen", key]).is_err(), "a key is not written over");
        assert_eq!(run(&["sign", file, "--key", key]).unwrap(), 0);
        assert_eq!(run(&["verify", file]).unwrap(), 0);
        let said: Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{file}.sig")).unwrap()).unwrap();
        let signer = pilottree_proto::decode_key(said["signer"].as_str().unwrap()).unwrap();
        assert!(extension::verify(
            &signer,
            &read.package,
            said["signature"].as_str().unwrap()
        ));
        std::fs::write(module.join("module.sh"), "#!/bin/sh\necho changed\n").unwrap();
        assert_eq!(run(&["pack", at, "-o", file]).unwrap(), 0);
        assert_eq!(run(&["verify", file]).unwrap(), 1);

        // A description with something wrong in it is not packed.
        let manifest = std::fs::read_to_string(module.join(MANIFEST_FILE)).unwrap();
        std::fs::write(
            module.join(MANIFEST_FILE),
            manifest.replace("ext.greeter.thing", "server"),
        )
        .unwrap();
        let error = pack(&module).unwrap_err().to_string();
        assert!(error.contains("node_types"), "{error}");
        // Nor a directory with a link in it.
        std::fs::write(module.join(MANIFEST_FILE), manifest).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", module.join("passwd")).unwrap();
        assert!(
            pack(&module)
                .unwrap_err()
                .to_string()
                .contains("neither a file nor a directory")
        );
    }

    #[test]
    fn the_example_module_in_the_repository_is_one() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/extensions/bench");
        let (manifest, bytes) = pack(&example).unwrap();
        assert_eq!(manifest.extension.id, "bench");
        assert!(
            extensions::read(&bytes)
                .unwrap()
                .files
                .iter()
                .any(|(name, _)| name == "main.py")
        );
    }
}

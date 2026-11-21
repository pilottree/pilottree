//! `pt-release`: what `deploy/release/build.sh` runs to make a release.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pilottree_release::{keys, parts};
use serde_json::Value;

const USAGE: &str = "\
pt-release — what making a release of PilotTree needs

  pt-release keygen FILE     make the release key (FILE) and print its public half
  pt-release public FILE     print the public half of the key in FILE
  pt-release pem PUBLIC      print a public half as openssl reads it
  pt-release sign-agent --key FILE --version VERSION --target TARGET [--public PUBLIC] PROGRAM
                             print the release's signature over an agent program
  pt-release sign --key FILE [--public PUBLIC] FILE
                             sign a file as it is: writes FILE.sig
  pt-release verify --public PUBLIC FILE
                             check FILE against FILE.sig
  pt-release parts --version VERSION --lock Cargo.lock --npm-lock FILE --npm-modules DIR
                   --bom FILE --notices FILE METADATA...
                             write the bill of materials and the notices, from what
                             `cargo metadata` printed for each kind of machine
";

type Failure = String;

/// The value after `--name`, taken out of the arguments.
fn option(args: &mut Vec<String>, name: &str) -> Option<String> {
    let position = args.iter().position(|arg| arg == name)?;
    if position + 1 >= args.len() {
        return None;
    }
    args.remove(position);
    Some(args.remove(position))
}

fn required(args: &mut Vec<String>, name: &str) -> Result<String, Failure> {
    option(args, name).ok_or_else(|| format!("{name} is needed"))
}

fn read(file: &str) -> Result<Vec<u8>, Failure> {
    std::fs::read(file).map_err(|error| format!("{file}: {error}"))
}

fn json(file: &str) -> Result<Value, Failure> {
    serde_json::from_slice(&read(file)?).map_err(|error| format!("{file}: {error}"))
}

/// The key in a file — and, when the public half a build was given is
/// named, only if it is that key's: a release signed with one key and
/// built to trust another would be refused by its own agents.
fn key(args: &mut Vec<String>) -> Result<[u8; 32], Failure> {
    let file = required(args, "--key")?;
    let secret = keys::read(Path::new(&file))?;
    if let Some(expected) = option(args, "--public")
        && !expected.is_empty()
        && expected.trim() != keys::public(&secret)
    {
        return Err(format!(
            "the key in {file} is not the one whose public half is {}",
            expected.trim()
        ));
    }
    Ok(secret)
}

fn public(text: &str) -> Result<[u8; 32], Failure> {
    pilottree_proto::decode_key(text).ok_or_else(|| format!("`{text}` is not a public key"))
}

fn run(mut args: Vec<String>) -> Result<u8, Failure> {
    let command = if args.is_empty() {
        String::new()
    } else {
        args.remove(0)
    };
    match command.as_str() {
        "keygen" if args.len() == 1 => {
            let secret = keys::generate(Path::new(&args[0]))?;
            let public = keys::public(&secret);
            println!("The release key is in {}.", args[0]);
            println!("Whoever holds it can sign a release, and an agent program that every");
            println!("machine trusting this key will run. Keep it off every server.");
            println!();
            println!("Its public half — what a build is given, and what machines trust:");
            println!();
            println!("    {public}");
            println!();
            println!("The same, as openssl reads it:");
            println!();
            print!(
                "{}",
                keys::pem(&pilottree_proto::update::public_key(&secret))
            );
            Ok(0)
        }
        "public" if args.len() == 1 => {
            println!("{}", keys::public(&keys::read(Path::new(&args[0]))?));
            Ok(0)
        }
        "pem" if args.len() == 1 => {
            print!("{}", keys::pem(&public(&args[0])?));
            Ok(0)
        }
        "sign-agent" => {
            let secret = key(&mut args)?;
            let version = required(&mut args, "--version")?;
            let target = required(&mut args, "--target")?;
            let [program] = args.as_slice() else {
                return Ok(2);
            };
            println!(
                "{}",
                keys::sign_program(&secret, &version, &target, &read(program)?)
            );
            Ok(0)
        }
        "sign" => {
            let secret = key(&mut args)?;
            let [file] = args.as_slice() else {
                return Ok(2);
            };
            let out = format!("{file}.sig");
            let signature = keys::sign_file(&secret, &read(file)?)
                .map_err(|reason| format!("{file}: {reason}"))?;
            std::fs::write(&out, signature).map_err(|error| format!("{out}: {error}"))?;
            println!("Signed {file} as {}: {out}", keys::public(&secret));
            Ok(0)
        }
        "verify" => {
            let key = public(&required(&mut args, "--public")?)?;
            let [file] = args.as_slice() else {
                return Ok(2);
            };
            let signature = String::from_utf8(read(&format!("{file}.sig"))?).unwrap_or_default();
            if keys::verify_file(&key, &read(file)?, &signature) {
                println!("{file}: signed by {}", pilottree_proto::encode_key(&key));
                Ok(0)
            } else {
                eprintln!(
                    "{file}: NOT signed by {}",
                    pilottree_proto::encode_key(&key)
                );
                Ok(1)
            }
        }
        "parts" => {
            let version = required(&mut args, "--version")?;
            let lock = String::from_utf8(read(&required(&mut args, "--lock")?)?)
                .map_err(|_| "the lock file is not text".to_owned())?;
            let npm_lock = json(&required(&mut args, "--npm-lock")?)?;
            let npm_modules = PathBuf::from(required(&mut args, "--npm-modules")?);
            let bom = required(&mut args, "--bom")?;
            let notices = required(&mut args, "--notices")?;
            if args.is_empty() {
                return Ok(2);
            }
            let checksums = parts::lock_checksums(&lock);
            let mut lists = Vec::new();
            for file in &args {
                lists.push(parts::crates(
                    &json(file)?,
                    &["pilottree-server", "pilottree-agent"],
                    &checksums,
                )?);
            }
            lists.push(parts::npm(&npm_lock, &npm_modules)?);
            let all = parts::merged(lists);
            let product = "PilotTree";
            let document = parts::cyclonedx(product, &version, &all);
            let pretty =
                serde_json::to_string_pretty(&document).map_err(|error| error.to_string())?;
            std::fs::write(&bom, format!("{pretty}\n"))
                .map_err(|error| format!("{bom}: {error}"))?;
            std::fs::write(&notices, parts::notices(product, &version, &all))
                .map_err(|error| format!("{notices}: {error}"))?;
            let unlicensed: Vec<String> = all
                .iter()
                .filter(|part| part.licence.is_empty())
                .map(|part| format!("{} {}", part.name, part.version))
                .collect();
            println!("{} parts: {bom}, {notices}", all.len());
            if !unlicensed.is_empty() {
                println!("stating no licence of their own: {}", unlicensed.join(", "));
            }
            Ok(0)
        }
        "" | "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(0)
        }
        _ => Ok(2),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(2) => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("pt-release: {message}");
            ExitCode::FAILURE
        }
    }
}

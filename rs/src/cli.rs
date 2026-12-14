//! `main()` of dede.ts: the flags every command shares, the switch on the
//! first argument, and what becomes of an error.
//!
//! `Err(HandBack)` leaves here only while nothing has been printed and
//! nothing on disk has changed. Commands that only read collect their output
//! and print it at the end. `enc` and `dec` first read everything they are
//! going to read (`precheck`), which is where anything this port does not
//! imitate would show, and only then start to write.

use std::io::IsTerminal;

use crate::dede::{self, die, Dede, Mode, Pair, Stop, R};
use crate::env::{Env, HandBack};
use crate::path::join;

/// Everywhere but on the platforms the parity cases run on, every invocation
/// stays with the JavaScript: Windows has its own path rules, mode bits and
/// symlinks, and no case has ever run there.
fn platform_is_proven() -> bool {
    cfg!(unix)
}

/// Answers one invocation: every command of dede.ts, switched on one by one
/// as its parity cases (rs/parity.json) passed, and the usage text for what
/// is no command. `Err(HandBack)` for what is not imitated; see
/// parity/dotenvdotenc.toml in rustify for the list.
pub fn run(argv: &[String]) -> Result<i32, HandBack> {
    if !platform_is_proven() {
        return Err(HandBack);
    }
    let env = Env::startup()?;
    let cwd = std::env::current_dir().map_err(|_| HandBack)?.into_os_string().into_string().map_err(|_| HandBack)?;
    let out = crate::out::Out::for_this_process();
    let mut dede = Dede::new(env, cwd, out);
    let code = match main(&mut dede, argv) {
        Ok(code) => code,
        Err(HandBack) if dede.out.is_live() => {
            // Meant not to happen: `precheck` and setup's pre-read look for
            // everything this port does not imitate before the first write.
            // What they cannot foresee is a disk that fails between two
            // writes. The files this run wrote are complete; say that it did
            // not finish rather than start over.
            dede.log("dede: stopped at something this build does not handle; run it again with DOTENVDOTENC_NO_NATIVE=1");
            1
        }
        Err(HandBack) => return Err(HandBack),
    };
    // What went to standard error is red or not by rules of bun's that are
    // not imitated here (see `out::error_colour`): the JavaScript answers.
    dede.out.finish()?;
    Ok(code)
}

/// The exit code, as `main(argv)` of dede.ts returns it.
fn main(dede: &mut Dede, argv: &[String]) -> Result<i32, HandBack> {
    let command = argv.first().map(String::as_str);
    let raw = argv.get(1..).unwrap_or(&[]);
    let mut rest: Vec<String> = Vec::new();
    dede.keys_override = dede.env.get("DOTENV_KEYS_FILE").filter(|file| !file.is_empty());
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        if arg == "-fk" || arg == "--env-keys-file" {
            let Some(path) = raw.get(i + 1) else {
                dede.log(&format!("dede: {arg} needs a path"));
                return Ok(4);
            };
            dede.keys_override = Some(path.clone());
            i += 1;
        } else if command == Some("enc") && arg == "--confirm-backup" {
            let value = raw.get(i + 1).map(String::as_str).unwrap_or("");
            if dede.skip_backup || dede.backup_location.is_some() || !dede::valid_hint(value) {
                dede.log("dede: provide one public backup location without secrets or use --skip-backup");
                return Ok(4);
            }
            dede.backup_location = Some(crate::js::trim(value).to_string());
            i += 1;
        } else if command == Some("enc") && arg == "--skip-backup" {
            if dede.backup_location.is_some() {
                dede.log("dede: choose either --confirm-backup or --skip-backup");
                return Ok(4);
            }
            dede.skip_backup = true;
        } else if arg == "--key" {
            let name = raw.get(i + 1).map(String::as_str).unwrap_or("");
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
                dede.log("dede: --key needs a NAME like TAKU (for DOTENV_PRIVATE_KEY_TAKU)");
                return Ok(4);
            }
            dede.key_choice = Some(name.to_string());
            i += 1;
        } else if let Some(path) = arg.strip_prefix("--env-keys-file=") {
            dede.keys_override = Some(path.to_string());
        } else {
            rest.push(arg.to_string());
        }
        i += 1;
    }
    // An empty path stays empty (and is then no file at all).
    if let Some(file) = dede.keys_override.clone().filter(|file| !file.is_empty()) {
        dede.keys_override = Some(dede.resolve(&file));
    }
    let has = |flag: &str| rest.iter().any(|arg| arg == flag);
    let force = has("--force");
    let yes = has("-y") || has("--yes");
    let all = has("--all");
    dede.quiet = has("--quiet");
    let args: Vec<String> = rest.iter().filter(|arg| !matches!(arg.as_str(), "--force" | "--all" | "--quiet" | "-y" | "--yes")).cloned().collect();

    let mut code = 0;
    let result: R<()> = (|| {
        match command {
            Some("enc") => {
                // TypeScript handles both terminal prompts. -y only answers the commit question.
                if (!yes || !dede.skip_backup) && std::io::stdin().is_terminal() {
                    return Err(Stop::HandBack);
                }
                let pairs = dede.pairs(&args, Mode::Enc)?;
                precheck(dede, &pairs, true, force)?;
                dede.out.go_live()?;
                each(dede, &pairs, &mut code, |dede, pair| dede.enc(pair, force))?;
                code = code.max(dede.commit_written(yes));
            }
            Some("dec") => {
                let pairs = dede.pairs(&args, Mode::Dec)?;
                precheck(dede, &pairs, false, force)?;
                dede.out.go_live()?;
                each(dede, &pairs, &mut code, |dede, pair| dede.dec(pair, force))?;
            }
            Some("status") => {
                let pairs = dede.pairs(&args, Mode::Any)?;
                let mut out_of_sync = false;
                each(dede, &pairs, &mut code, |dede, pair| {
                    if !dede.status(pair)? {
                        out_of_sync = true;
                    }
                    Ok(())
                })?;
                if out_of_sync {
                    code = code.max(1);
                }
                let top = dede.git_dir(&dede.cwd)?;
                for file in dede.unmanaged_env_files(&top)? {
                    let path = join(&top, &file);
                    if pairs.iter().any(|pair| pair.plain == path) {
                        continue;
                    }
                    dede.out.log(&format!("✗ {}: unmanaged plaintext env file (not committed, no .enc, not *.local): `dede enc` it and commit the .enc, or rename it to *.local", dede.rel(&path)));
                    code = code.max(1);
                }
            }
            Some("get") => {
                let Some(name) = args.first().filter(|name| !name.is_empty()) else {
                    return die("usage: dede get NAME [file|glob…]".into(), 4);
                };
                let pairs = dede.pairs(&args[1..], Mode::Dec)?;
                dede.get(name, &pairs, std::io::stdout().is_terminal())?;
            }
            Some("diff") => {
                let pairs = dede.pairs(&args, Mode::Any)?;
                let mut differs = false;
                each(dede, &pairs, &mut code, |dede, pair| {
                    if !dede.diff(pair)? {
                        differs = true;
                    }
                    Ok(())
                })?;
                if differs {
                    code = code.max(1);
                }
            }
            Some("guard") => dede.guard(all)?,
            Some("setup") => dede.setup()?,
            Some("health") => {
                let pairs = dede.pairs(&args, Mode::Dec)?;
                if !dede.health(&pairs, all)? {
                    code = 1;
                }
            }
            Some("keys") => {
                if args.first().map(String::as_str) == Some("link") {
                    dede.keys_link(args.get(1).map(String::as_str))?;
                } else {
                    let pairs = dede.pairs(&args, Mode::Dec)?;
                    if !dede.keys_status(&pairs)? {
                        code = 1;
                    }
                }
            }
            None | Some("help" | "--help" | "-h") => dede.out.log(dede::USAGE),
            Some(_) => {
                dede.log(dede::USAGE);
                code = 4;
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(code),
        Err(Stop::Die(message, code)) => {
            let line = if message.starts_with("dede") { message } else { format!("dede: {message}") };
            dede.log(&line);
            Ok(code)
        }
        // Any other error ends the TypeScript in bun's report of an uncaught
        // exception, source excerpt and stack included.
        Err(Stop::Thrown(_)) | Err(Stop::HandBack) => Err(HandBack),
    }
}

/// Runs `step` for each pair. A failure fails that file only: a `DedeError`
/// with its message, anything else by its name, without the library's text.
fn each(dede: &mut Dede, pairs: &[Pair], code: &mut i32, mut step: impl FnMut(&mut Dede, &Pair) -> R<()>) -> R<()> {
    for pair in pairs {
        let (message, failure) = match step(dede, pair) {
            Ok(()) => continue,
            Err(Stop::Die(message, code)) => (message, code),
            Err(Stop::Thrown(name)) => (format!("{}: {name} (invalid key or file?)", dede.rel(&pair.enc)), 3),
            Err(Stop::HandBack) => return Err(Stop::HandBack),
        };
        dede.log(&format!("dede: {message}"));
        *code = (*code).max(failure);
    }
    Ok(())
}

/// Reads, without changing or printing anything, what `enc` or `dec` is
/// about to read for these pairs: both files, the keys, the key tree, and the
/// sync record, and foresees the size of what it will write. Whatever this
/// port does not imitate (see `Stop::HandBack`) shows here, while the
/// invocation can still be handed back. Failures the TypeScript reports are
/// not this function's business; the real run reports them.
fn precheck(dede: &mut Dede, pairs: &[Pair], encrypting: bool, force: bool) -> R<()> {
    let only_hand_back = |result: R<()>| match result {
        Err(Stop::HandBack) => Err(Stop::HandBack),
        _ => Ok(()),
    };
    // `\n# <name>\nDOTENV_PRIVATE_KEY_<NAME>=<64 digits>\n` for each new key.
    let appended = pairs.iter().map(|pair| 2 * pair.name.len() + 128).sum();
    for pair in pairs {
        only_hand_back(dede.foresee(pair, encrypting, force, appended))?;
        only_hand_back(dede.tree_for(crate::path::dirname(&pair.plain)).map(|_| ()))?;
        only_hand_back(dede.check_sync_record(pair))?;
    }
    Ok(())
}

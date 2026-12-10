//! dotenvdotenc — Rust entry point.
//!
//! Installed from npm, this binary is the command users run. A command runs
//! here once it has been ported and a parity test shows it behaves like the
//! TypeScript; until then it is handed back to the JavaScript the package
//! still ships, so nothing changes for users.

mod cli;
mod dede;
mod env;
mod health;
mod js;
mod js_fallback;
mod out;
mod path;
mod primitives;
mod repo;
mod setup;
// `poll` and `TEMPLATE` go unused: dede has no long-running process.
#[allow(dead_code)]
mod update_check;

use std::path::{Path, PathBuf};

/// The package's JavaScript entry, relative to the package root.
const JS_ENTRY: &str = "dede.ts";

/// `DOTENVDOTENC_NO_NATIVE=1` hands every command back to the JavaScript: the way
/// out for a user if a ported command misbehaves.
fn native() -> bool {
    std::env::var_os("DOTENVDOTENC_NO_NATIVE").is_none()
}

/// `<cache>/dede`, where the update check keeps its state: %LOCALAPPDATA% on
/// Windows, else $XDG_CACHE_HOME or ~/.cache, as updates.mjs has it.
fn cache_dir() -> Option<PathBuf> {
    let var = |key: &str| std::env::var_os(key).filter(|value| !value.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("LOCALAPPDATA").or_else(|| var("USERPROFILE").map(|home| home.join("AppData").join("Local")))
    } else {
        var("XDG_CACHE_HOME").or_else(|| var("HOME").map(|home| home.join(".cache")))
    };
    Some(base?.join("dede"))
}

/// Runs `step` from `dir`, then comes back. update_check.rs starts node or
/// bun in the directory this process is in, and bun loads the `.env` files of
/// the directory it starts in: a project's must never reach the update check.
fn run_from<T>(dir: Option<PathBuf>, step: impl FnOnce() -> T) -> T {
    let here = dir.and_then(|dir| {
        let here = std::env::current_dir().ok()?;
        std::env::set_current_dir(dir).ok().map(|()| here)
    });
    let result = step();
    if let Some(here) = here {
        if std::env::set_current_dir(&here).is_err() {
            // Nothing has been done yet: stop rather than go on elsewhere.
            let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("dede: cannot return to {}\n", here.display()).as_bytes());
            std::process::exit(1);
        }
    }
    result
}

fn main() {
    // At most once a day the registry is asked, in the background, for the
    // latest version; a notice comes after the command's output, on stderr
    // and only on a terminal (README, "Updates").
    let config = update_check::Config {
        tool: "dede",
        package: "dotenvdotenc",
        current: env!("CARGO_PKG_VERSION"),
        // Absolute, since the check is started from another directory.
        root: js_fallback::package_root().map(|root| std::path::absolute(&root).unwrap_or(root)),
        level: update_check::Level::Notify,
        interval: update_check::DAY,
    };
    // An installed copy checks, from the check's own directory (before the
    // first check, the directory the package is in).
    let installed = config.root.as_deref().filter(|root| root.components().any(|part| part.as_os_str() == "node_modules"));
    let check_dir = installed.and_then(|root| cache_dir().filter(|dir| dir.is_dir()).or_else(|| root.parent().map(Path::to_path_buf)));
    let updates = run_from(check_dir, || update_check::start(&config));
    // Arguments that are not valid UTF-8 are for the JavaScript to deal with.
    let args: Option<Vec<String>> = std::env::args_os().skip(1).map(|arg| arg.into_string().ok()).collect();
    if let Some(args) = args.filter(|_| native()) {
        if args.first().map(String::as_str) == Some("upgrade") {
            // node or bun, and the package manager it runs, start from the
            // cache directory too; dede does nothing after it.
            if let Some(dir) = cache_dir().filter(|dir| std::fs::create_dir_all(dir).is_ok()).or_else(|| config.root.clone()) {
                let _ = std::env::set_current_dir(dir);
            }
            std::process::exit(update_check::upgrade(&config, &args[1..]));
        }
        // `cli::run` answers what has been ported and proven, and says
        // `HandBack` for everything else: an invocation or a state of the
        // machine it does not imitate exactly. It says so before anything has
        // been printed or changed.
        //
        // A panic is a bug in this port. While nothing has been printed or
        // changed, the JavaScript can still answer in its place.
        std::panic::set_hook(Box::new(|_| {}));
        match std::panic::catch_unwind(|| cli::run(&args)) {
            Ok(Ok(code)) => {
                updates.finish();
                std::process::exit(code)
            }
            Ok(Err(env::HandBack)) => {}
            Err(_) if out::has_gone_live() => {
                eprintln!("dede: stopped at something this build does not handle; run it again with DOTENVDOTENC_NO_NATIVE=1");
                std::process::exit(1);
            }
            Err(_) => {}
        }
    }
    // Handed back, the notice (if any) is printed by dede.ts's onStart.
    js_fallback::run(JS_ENTRY)
}

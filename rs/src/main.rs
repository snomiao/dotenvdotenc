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

/// The package's JavaScript entry, relative to the package root.
const JS_ENTRY: &str = "dede.ts";

/// `DOTENVDOTENC_NO_NATIVE=1` hands every command back to the JavaScript: the way
/// out for a user if a ported command misbehaves.
fn native() -> bool {
    std::env::var_os("DOTENVDOTENC_NO_NATIVE").is_none()
}

fn main() {
    // At most once a day the registry is asked, in the background, for the
    // latest version; a notice comes after the command's output, on stderr
    // and only on a terminal (README, "Updates").
    let config = update_check::Config {
        tool: "dede",
        package: "dotenvdotenc",
        current: env!("CARGO_PKG_VERSION"),
        // Absolute, since the check starts in the cache directory.
        root: js_fallback::package_root().map(|root| std::path::absolute(&root).unwrap_or(root)),
        level: update_check::Level::Notify,
        interval: update_check::DAY,
    };
    // Arguments that are not valid UTF-8 are for the JavaScript to deal with.
    let args: Option<Vec<String>> = std::env::args_os().skip(1).map(|arg| arg.into_string().ok()).collect();
    // `upgrade` (after a leading `--`, as bun reads it) checks for itself, and
    // starts no background check beside its install; handed back, neither
    // does dede.ts.
    let upgrading = args.as_deref().is_some_and(update_check::is_upgrade);
    if let Some(args) = args.as_deref().filter(|_| upgrading && native()) {
        let rest = if args[0] == "--" { &args[2..] } else { &args[1..] };
        std::process::exit(update_check::upgrade(&config, rest));
    }
    let updates = (!upgrading).then(|| update_check::start(&config));
    if let Some(args) = args.filter(|_| native()) {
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
                if let Some(updates) = updates {
                    updates.finish();
                }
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

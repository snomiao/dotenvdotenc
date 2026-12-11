//! The update check (src/update_check.rs, README "Updates") through the binary, against a registry
//! on 127.0.0.1. The binary starts `updates.mjs` with node or bun from PATH; with neither there,
//! these tests have nothing to run and pass. dede.ts's side is updates.test.ts.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_dotenvdotenc");
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// A secret in the project's .env, and a private key in the environment: the check must never
/// send, store or print either.
const CANARY: &str = "canary-value-from-the-project-env-file";

fn key_canary() -> String {
    "c".repeat(64)
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// A registry answering `/dotenvdotenc/latest` with 9.9.9 and `/dotenvdotenc/<v>` with v; it
/// keeps the head of each request it is sent.
struct Registry {
    base: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Registry {
    fn start() -> Registry {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(head);
                let (status, body) = match path.strip_prefix("/dotenvdotenc/") {
                    Some("latest") => ("200 OK", r#"{"version":"9.9.9"}"#.to_string()),
                    Some(v) if !v.is_empty() && !v.contains('/') => ("200 OK", format!(r#"{{"version":"{v}"}}"#)),
                    _ => ("404 Not Found", "{}".to_string()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Registry { base, seen }
    }

    /// `GET /dotenvdotenc/latest`, … : the request lines it was sent.
    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().map(|head| head.lines().next().unwrap_or("").trim_end_matches(" HTTP/1.1").to_string()).collect()
    }

    fn everything(&self) -> String {
        self.seen.lock().unwrap().concat()
    }
}

/// node, else bun, from PATH, as the binary looks for them.
fn find(name: &str) -> Option<PathBuf> {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(format!("{name}{ext}"))).find(|p| p.is_file())
}

struct Home {
    dir: PathBuf,
}

impl Home {
    fn new(name: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("dede-updates-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The real path, as the check and pwd report it (macOS's /var is
        // /private/var); on Windows that would be a \\?\ path, which is not.
        let dir = if cfg!(unix) { std::fs::canonicalize(&dir).unwrap() } else { dir };
        Home { dir }
    }

    fn cache(&self) -> PathBuf {
        self.dir.join("cache").join("dede")
    }

    /// The records in the cache directory, one per copy (`update-check-<id>.txt`).
    fn records(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(self.cache()) else { return Vec::new() };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("update-check")))
            .collect();
        found.sort();
        found
    }

    /// The record of the one copy these tests check, if there is one.
    fn state(&self) -> String {
        self.records().iter().map(|path| std::fs::read_to_string(path).unwrap_or_default()).collect()
    }

    /// dede as `bun add -g dotenvdotenc` lays it out, as far as the check looks at it.
    fn global_install(&self) -> PathBuf {
        let root = self.dir.join(".bun").join("install").join("global").join("node_modules").join("dotenvdotenc");
        std::fs::create_dir_all(&root).unwrap();
        for file in ["package.json", "updates.mjs"] {
            std::fs::copy(repo().join(file), root.join(file)).unwrap();
        }
        root
    }

    /// A project of the user's. Its .env holds a secret, and a registry that bun, started there,
    /// would take over the one the environment names (npm_config_registry before
    /// NPM_CONFIG_REGISTRY).
    fn project(&self, trap: &Registry) -> PathBuf {
        let dir = self.dir.join("project");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), format!("CANARY_API_KEY={CANARY}\nnpm_config_registry={}\n", trap.base)).unwrap();
        dir
    }

    /// A user's shell: no CI, no test runner, no update switches; this home and cache.
    fn command(&self, registry: &Registry, root: &Path, cwd: &Path) -> Command {
        let mut cmd = Command::new(BIN);
        for (key, _) in std::env::vars_os() {
            let key = key.to_string_lossy().to_string();
            let drop = ["CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "TF_BUILD", "JENKINS_URL", "NODE_ENV", "NO_UPDATE_NOTIFIER", "SUDO_USER"];
            if drop.contains(&key.as_str()) || key.starts_with("DEDE_") || key.starts_with("DOTENV") || key.eq_ignore_ascii_case("npm_config_registry") {
                cmd.env_remove(&key);
            }
        }
        cmd.current_dir(cwd)
            .env("HOME", &self.dir)
            .env("USERPROFILE", &self.dir)
            .env("XDG_CACHE_HOME", self.dir.join("cache"))
            .env("LOCALAPPDATA", self.dir.join("cache"))
            .env("NPM_CONFIG_REGISTRY", &registry.base)
            .env("DOTENVDOTENC_PACKAGE_ROOT", root);
        cmd
    }

    /// Puts `bin/node` in front of PATH: it notes the directory it was started in, then runs the
    /// real runtime, bun when there is one, since bun is what would load a project's .env.
    #[cfg(unix)]
    fn noting_runtime(&self, cmd: &mut Command) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let real = find("bun").or_else(|| find("node")).unwrap();
        let bin = self.dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let log = self.dir.join("runtime-ran");
        let script = bin.join("node");
        std::fs::write(&script, format!("#!/bin/sh\npwd >> '{}'\nexec '{}' \"$@\"\n", log.display(), real.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap()))).unwrap();
        cmd.env("PATH", path);
        log
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn text(output: &Output) -> (String, String) {
    (String::from_utf8_lossy(&output.stdout).to_string(), String::from_utf8_lossy(&output.stderr).to_string())
}

fn until(what: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if what() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    what()
}

fn runtime_on_path() -> bool {
    let found = find("node").or_else(|| find("bun")).is_some();
    if !found {
        eprintln!("no node or bun on PATH: nothing to start updates.mjs with");
    }
    found
}

#[test]
fn upgrade_check_says_that_9_9_9_is_available() {
    if !runtime_on_path() {
        return;
    }
    let home = Home::new("check");
    let registry = Registry::start();
    let output = home.command(&registry, &repo(), &home.dir).args(["upgrade", "--check"]).output().unwrap();
    let (out, err) = text(&output);
    assert_eq!(err, "");
    assert_eq!(out, format!("dede 9.9.9 is available (this is {VERSION}).\nUpdate it where it was installed (a checkout).\n"));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(registry.requests(), ["GET /dotenvdotenc/latest".to_string(), format!("GET /dotenvdotenc/{VERSION}")]);
}

const USAGE: &str = "usage: dede upgrade [--check] [--to <version or dist-tag>]
  Installs the latest dede (or --to that one) with the package manager that installed this copy.
  --check only says whether there is a newer version.
";

#[test]
fn upgrade_help_prints_the_usage_and_asks_and_installs_nothing() {
    if !runtime_on_path() {
        return;
    }
    let home = Home::new("help");
    let registry = Registry::start();
    let root = home.global_install();
    let output = home.command(&registry, &root, &home.dir).env("DEDE_UPDATES", "off").args(["upgrade", "--help"]).output().unwrap();
    assert_eq!(text(&output), (USAGE.to_string(), String::new()));
    assert_eq!(output.status.code(), Some(0));
    let output = home.command(&registry, &root, &home.dir).env("DEDE_UPDATES", "off").args(["upgrade", "--bogus"]).output().unwrap();
    assert_eq!(text(&output), (String::new(), format!("dede upgrade: unknown option --bogus\n{USAGE}")));
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(registry.requests(), Vec::<String>::new());
    assert!(!home.state().contains("installed="), "{}", home.state());
}

// The binary answers `dede --help` itself on Linux and macOS; on Windows it hands every command
// back to dede.ts.
#[cfg(unix)]
#[test]
fn the_check_starts_in_the_cache_directory_and_sends_only_the_name_and_version() {
    if !runtime_on_path() {
        return;
    }
    let home = Home::new("background");
    let registry = Registry::start();
    let trap = Registry::start();
    let root = home.global_install();
    let project = home.project(&trap);
    let mut cmd = home.command(&registry, &root, &project);
    let ran = home.noting_runtime(&mut cmd);
    let output = cmd.env("DOTENV_PRIVATE_KEY", key_canary()).arg("--help").output().unwrap();
    let (out, err) = text(&output);
    assert!(out.starts_with("dede — sync gitignored"), "{out}");
    assert!(out.contains("dede upgrade [--check] [--to <v>]"), "{out}");
    assert_eq!(err, "", "not a terminal: no notice, and nothing else");
    assert_eq!(output.status.code(), Some(0));

    assert!(until(|| home.state().contains("checked=")), "no check recorded: {}", home.state());
    let state = home.state();
    assert!(state.contains("latest=9.9.9\n"), "{state}");
    assert!(state.contains("command=bun add -g dotenvdotenc@latest\n"), "{state}");
    assert_eq!(registry.requests(), ["GET /dotenvdotenc/latest".to_string(), format!("GET /dotenvdotenc/{VERSION}")]);
    assert_eq!(trap.requests(), Vec::<String>::new(), "the project's .env was loaded");
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), format!("{}\n", home.cache().display()));
    assert_eq!(home.records().len(), 1, "one record, this copy's");
    let everything = registry.everything() + &state + &out + &err;
    assert!(!everything.contains(CANARY) && !everything.contains(&key_canary()), "{everything}");

    let output = home.command(&registry, &root, &project).args(["upgrade", "--check"]).output().unwrap();
    assert_eq!(text(&output).0, format!("dede 9.9.9 is available (this is {VERSION}).\nUpdate: bun add -g dotenvdotenc@latest\n"));
}

#[cfg(unix)]
#[test]
fn upgrade_runs_the_package_manager_in_the_cache_directory() {
    use std::os::unix::fs::PermissionsExt;
    if !runtime_on_path() {
        return;
    }
    let home = Home::new("upgrade");
    let registry = Registry::start();
    let trap = Registry::start();
    let root = home.global_install();
    let project = home.project(&trap);
    let mut cmd = home.command(&registry, &root, &project);
    let ran = home.noting_runtime(&mut cmd);
    // A stand-in for bun's `add -g`: it notes where it was started and what it was asked.
    let log = home.dir.join("bun-ran");
    let bun = home.dir.join("bin").join("bun");
    std::fs::write(&bun, format!("#!/bin/sh\n{{ pwd; echo \"$@\"; }} > '{}'\n", log.display())).unwrap();
    std::fs::set_permissions(&bun, std::fs::Permissions::from_mode(0o755)).unwrap();
    // `--` first, as a shell function might pass it: bun would drop it.
    let output = cmd.args(["--", "upgrade"]).output().unwrap();
    let (out, err) = text(&output);
    assert_eq!((out.as_str(), err.as_str()), ("", "Running: bun add -g dotenvdotenc@latest\n"));
    assert_eq!(output.status.code(), Some(0));
    // node or bun ran once, for `upgrade`: no background check was started beside it.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), format!("{}\n", home.cache().display()));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), format!("{}\nadd -g dotenvdotenc@latest\n", home.cache().display()));
    assert!(home.state().contains("installed=9.9.9\n"), "{}", home.state());
}

#[cfg(unix)]
#[test]
fn with_ci_set_or_under_sudo_nothing_is_asked_written_or_printed() {
    if !runtime_on_path() {
        return;
    }
    for (name, (key, value)) in [("ci", ("CI", "true")), ("sudo", ("SUDO_USER", "someone"))] {
        let home = Home::new(name);
        let registry = Registry::start();
        let trap = Registry::start();
        let root = home.global_install();
        let project = home.project(&trap);
        let mut cmd = home.command(&registry, &root, &project);
        let ran = home.noting_runtime(&mut cmd);
        let output = cmd.env(key, value).arg("--help").output().unwrap();
        assert_eq!(text(&output).1, "");
        assert_eq!(output.status.code(), Some(0));
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(home.records(), Vec::<PathBuf>::new(), "{key}");
        assert!(!ran.exists(), "{key}");
        assert_eq!(registry.requests(), Vec::<String>::new(), "{key}");
    }
}

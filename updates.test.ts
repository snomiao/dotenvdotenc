// The update check (updates.mjs, README "Updates") through dede.ts, against a registry on 127.0.0.1.
// The native binary's side is rs/tests/updates.rs.
import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stateFile } from "./updates.mjs";

const WIN = process.platform === "win32";
const HERE = import.meta.dir;
const VERSION: string = JSON.parse(readFileSync(join(HERE, "package.json"), "utf8")).version;
// Secrets the check must never send, store or print: one in the project's .env (bun loads it into
// dede's environment), one a private key in the environment.
const CANARY = "canary-value-from-the-project-env-file";
const KEY_CANARY = "c".repeat(64);

type Seen = { method?: string; url?: string; headers: Record<string, unknown>; body: string };
let registry: Server;
let base = "";
const seen: Seen[] = [];
beforeAll(async () => {
  registry = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.setHeader("content-type", "application/json");
      if (req.url === "/dotenvdotenc/latest") return res.end(JSON.stringify({ version: "9.9.9" }));
      const own = /^\/dotenvdotenc\/([^/]+)$/.exec(req.url ?? "");
      if (own) return res.end(JSON.stringify({ version: decodeURIComponent(own[1]) }));
      res.statusCode = 404;
      res.end("{}");
    });
  });
  await new Promise<void>((done) => registry.listen(0, "127.0.0.1", done));
  base = `http://127.0.0.1:${(registry.address() as { port: number }).port}/`;
});
afterAll(() => registry.close());

const dirs: string[] = [];
afterEach(() => {
  seen.length = 0;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
function tmp() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "dede-updates-")));
  dirs.push(dir);
  return dir;
}

/** The environment of a user's shell: no CI, no test runner, no update switches, its own home and cache. */
function userEnv(home: string, extra: Record<string, string> = {}) {
  const drop = /^(CI|CONTINUOUS_INTEGRATION|GITHUB_ACTIONS|GITLAB_CI|BUILDKITE|TF_BUILD|JENKINS_URL|NODE_ENV|NO_UPDATE_NOTIFIER|SUDO_USER|DEDE_\w+|DOTENV_\w+|npm_config_registry|NPM_CONFIG_REGISTRY)$/;
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !drop.test(k)) env[k] = v;
  const cache = join(home, "cache");
  return { ...env, HOME: home, USERPROFILE: home, XDG_CACHE_HOME: cache, LOCALAPPDATA: cache, npm_config_registry: base, ...extra };
}
/** The record of the copy at `root`: one per copy, `<cache>/dede/update-check-<id>.txt`. */
const stateOf = (home: string, root: string) => stateFile("dede", userEnv(home), process.platform, root);
const stateText = (home: string, root: string) => (existsSync(stateOf(home, root)) ? readFileSync(stateOf(home, root), "utf8") : "");
/** Every record of any copy in the cache directory. */
const records = (home: string) => {
  try {
    return readdirSync(join(home, "cache", "dede")).filter((name) => name.startsWith("update-check"));
  } catch {
    return [];
  }
};

/** Runs `bun <entry> …` without waiting synchronously, so that this process can answer as the registry. */
function run(entry: string, args: string[], cwd: string, env: Record<string, string>, bunArgs: string[] = []) {
  return new Promise<{ code: number | null; out: string; err: string }>((done) => {
    const child = spawn(process.execPath, [...bunArgs, entry, ...args], { cwd, env });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk) => (out += chunk));
    child.stderr.on("data", (chunk) => (err += chunk));
    child.on("close", (code) => done({ code, out, err }));
  });
}

/** dede as `bun add -g dotenvdotenc` lays it out: the package in <BUN_INSTALL>/install/global/node_modules. */
function globalInstall(home: string) {
  const modules = join(home, ".bun", "install", "global", "node_modules");
  const root = join(modules, "dotenvdotenc");
  mkdirSync(root, { recursive: true });
  for (const file of ["dede.ts", "updates.mjs", "package.json"]) cpSync(join(HERE, file), join(root, file));
  symlinkSync(join(HERE, "node_modules", "@dotenvx"), join(modules, "@dotenvx"), WIN ? "junction" : "dir");
  return root;
}

/** A project of the user's, whose .env holds a secret. */
function project(home: string) {
  const dir = join(home, "project");
  mkdirSync(dir);
  writeFileSync(join(dir, ".env"), `CANARY_API_KEY=${CANARY}\n`);
  return dir;
}

async function until(what: () => boolean, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await Bun.sleep(50)) if (what()) return true;
  return what();
}

test("upgrade --check asks the registry and says that 9.9.9 is available", async () => {
  const home = tmp();
  const r = await run(join(HERE, "dede.ts"), ["upgrade", "--check"], home, userEnv(home), ["--no-env-file"]);
  expect(r.err).toBe("");
  expect(r.out).toBe(`dede 9.9.9 is available (this is ${VERSION}).\nUpdate it where it was installed (a checkout).\n`);
  expect(r.code).toBe(0);
  expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(["GET /dotenvdotenc/latest", `GET /dotenvdotenc/${VERSION}`]);
});

test("a global install: upgrade --check names its command; the check sends only the name and the version", async () => {
  const home = tmp();
  const root = globalInstall(home);
  const dir = project(home);
  const env = userEnv(home, { DOTENV_PRIVATE_KEY: KEY_CANARY });

  // As the `dede` command starts it: bun loads the project's .env files first.
  const help = await run(join(root, "dede.ts"), ["--help"], dir, env);
  expect(help.code).toBe(0);
  expect(help.out).toStartWith("dede — sync gitignored");
  expect(help.out).toContain("dede upgrade [--check] [--to <v>]");
  expect(help.err).toBe(""); // not a terminal: no notice, and nothing else
  expect(await until(() => stateText(home, root).includes("checked="))).toBe(true);
  const state = stateText(home, root);
  expect(state).toContain("latest=9.9.9\n");
  expect(state).toContain("command=bun add -g dotenvdotenc@latest\n");
  expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(["GET /dotenvdotenc/latest", `GET /dotenvdotenc/${VERSION}`]);
  expect(seen.every((s) => s.body === "")).toBe(true);

  const check = await run(join(root, "dede.ts"), ["upgrade", "--check"], dir, env);
  expect(check.out).toBe(`dede 9.9.9 is available (this is ${VERSION}).\nUpdate: bun add -g dotenvdotenc@latest\n`);
  expect(check.code).toBe(0);

  const everything = JSON.stringify(seen) + state + stateText(home, root) + help.out + help.err + check.out + check.err;
  expect(everything).not.toContain(CANARY);
  expect(everything).not.toContain(KEY_CANARY);
});

/** A stand-in for `bun` first on PATH: it notes where it was started, its arguments and its environment. */
function standInBun(home: string) {
  const bin = join(home, "bin");
  mkdirSync(bin);
  const log = join(home, "bun-ran");
  writeFileSync(join(bin, "bun"), `#!/bin/sh\n{ pwd; echo "$@"; env; } > "${log}.part" && mv "${log}.part" "${log}"\n`);
  chmodSync(join(bin, "bun"), 0o755);
  return { path: `${bin}:${process.env.PATH}`, log };
}

/** What the stand-in noted: where, what, and the names of its environment's variables. */
function ran(log: string) {
  const [where, what, ...env] = readFileSync(log, "utf8").split("\n");
  return { where, what, names: env.map((line) => line.split("=")[0]).filter(Boolean), env: env.join("\n") };
}

test("the background check starts in dede's cache directory: a project's bunfig.toml and .env never act in it", async () => {
  const home = tmp();
  const root = globalInstall(home);
  const dir = project(home);
  // bun runs this preload, and loads .env, in whatever it starts in this directory.
  const log = join(home, "started-in-the-project");
  writeFileSync(join(dir, "probe.mjs"), `import { appendFileSync } from "node:fs";\nappendFileSync(${JSON.stringify(log)}, process.argv[1] + "\\n");\n`);
  writeFileSync(join(dir, "bunfig.toml"), 'preload = ["./probe.mjs"]\n');
  const r = await run(join(root, "dede.ts"), ["--help"], dir, userEnv(home));
  expect([r.code, r.err]).toEqual([0, ""]);
  expect(await until(() => stateText(home, root).includes("checked="))).toBe(true);
  // dede itself, started there, and nothing else.
  expect(readFileSync(log, "utf8")).toBe(`${join(root, "dede.ts")}\n`);
});

test("upgrade --help prints the usage and asks and installs nothing; an option it does not have is refused", async () => {
  if (WIN) return;
  const home = tmp();
  const root = globalInstall(home);
  const bun = standInBun(home);
  const env = userEnv(home, { PATH: bun.path, DEDE_UPDATES: "off" });
  const usage =
    "usage: dede upgrade [--check] [--to <version or dist-tag>]\n" +
    "  Installs the latest dede (or --to that one) with the package manager that installed this copy.\n" +
    "  --check only says whether there is a newer version.\n";
  const help = await run(join(root, "dede.ts"), ["upgrade", "--help"], project(home), env);
  expect([help.code, help.out, help.err]).toEqual([0, usage, ""]);
  const wrong = await run(join(root, "dede.ts"), ["upgrade", "--bogus"], join(home, "project"), env);
  expect([wrong.code, wrong.out, wrong.err]).toEqual([2, "", `dede upgrade: unknown option --bogus\n${usage}`]);
  expect(seen).toEqual([]);
  expect(existsSync(bun.log)).toBe(false);
  expect(records(home).map((name) => readFileSync(join(home, "cache", "dede", name), "utf8")).join("")).not.toContain("installed=");
});

test("upgrade runs the package manager that installed dede, in dede's cache directory, without the project's secrets", async () => {
  if (WIN) return; // a stand-in bun.cmd is not worth it
  const home = tmp();
  const root = globalInstall(home);
  const bun = standInBun(home);
  const env = userEnv(home, { PATH: bun.path, DOTENV_PRIVATE_KEY: KEY_CANARY });
  const r = await run(join(root, "dede.ts"), ["upgrade"], project(home), env);
  expect(r.err).toBe("Running: bun add -g dotenvdotenc@latest\n");
  expect(r.code).toBe(0);
  // Its own check, and no background check beside it.
  await Bun.sleep(1000);
  expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(["GET /dotenvdotenc/latest", `GET /dotenvdotenc/${VERSION}`]);
  const pm = ran(bun.log);
  expect([pm.where, pm.what]).toEqual([join(home, "cache", "dede"), "add -g dotenvdotenc@latest"]);
  expect(pm.names).toContain("PATH");
  expect(pm.names).toContain("HOME");
  expect(pm.names).not.toContain("CANARY_API_KEY");
  expect(pm.names).not.toContain("DOTENV_PRIVATE_KEY");
  expect(pm.env).not.toContain(CANARY);
  expect(stateText(home, root)).toContain("installed=9.9.9\n");
});

test("DEDE_UPDATES=auto: the background check installs, with the same few variables", async () => {
  if (WIN) return;
  const home = tmp();
  const root = globalInstall(home);
  const bun = standInBun(home);
  const env = userEnv(home, { PATH: bun.path, DEDE_UPDATES: "auto", DOTENV_PRIVATE_KEY: KEY_CANARY });
  const r = await run(join(root, "dede.ts"), ["--help"], project(home), env);
  expect([r.code, r.err]).toEqual([0, ""]);
  expect(await until(() => existsSync(bun.log))).toBe(true);
  const pm = ran(bun.log);
  expect([pm.where, pm.what]).toEqual([join(home, "cache", "dede"), "add -g dotenvdotenc@9.9.9"]);
  expect(pm.names).not.toContain("CANARY_API_KEY");
  expect(pm.names).not.toContain("DOTENV_PRIVATE_KEY");
  expect(pm.env).not.toContain(CANARY);
  expect(await until(() => stateText(home, root).includes("installed=9.9.9\n"))).toBe(true);
});

test("with CI=true, or under sudo, nothing is asked, written or printed", async () => {
  const offs: Record<string, string>[] = [{ CI: "true" }, { SUDO_USER: "someone" }];
  for (const off of offs) {
    const home = tmp();
    const root = globalInstall(home);
    const r = await run(join(root, "dede.ts"), ["--help"], project(home), userEnv(home, off));
    expect(r.code).toBe(0);
    expect(r.err).toBe("");
    await Bun.sleep(1000);
    expect(records(home)).toEqual([]);
    expect(seen).toEqual([]);
  }
});

test("dede in a checkout never checks, nor does importing an installed dede.ts", async () => {
  const home = tmp();
  const r = await run(join(HERE, "dede.ts"), ["--help"], home, userEnv(home), ["--no-env-file"]);
  expect(r.code).toBe(0);
  expect(r.err).toBe("");
  const entry = resolve(globalInstall(home), "dede.ts");
  const imported = await run("-e", [`await import(${JSON.stringify(entry)})`], home, userEnv(home));
  expect(imported).toEqual({ code: 0, out: "", err: "" });
  await Bun.sleep(1000);
  expect(records(home)).toEqual([]);
  expect(seen).toEqual([]);
});

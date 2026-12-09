# dotenvdotenc — `dede`

**dotenvx underneath, plus a dead-simple script for the two-file workflow.**

[dotenvx](https://dotenvx.com) encrypts a `.env` file in place, so the file you edit and the file you
commit are the same file. `dede` keeps them apart:

```
.env.local        plaintext, gitignored — you and your framework use this
.env.local.enc    dotenvx-encrypted twin — the only thing committed
.env.keys         private keys, gitignored (dotenvx convention)
```

```sh
dede enc          # .env* → .env*.enc   (after you edit), then asks to commit them
dede enc -y       # same, and commits without asking
dede dec          # .env*.enc → .env*   (after you pull)
```

Everything cryptographic and every parse/rewrite is [`@dotenvx/primitives`](https://www.npmjs.com/package/@dotenvx/primitives)
(dotenvx's own core). `.enc` files are ordinary dotenvx files, so `dotenvx run -f .env.local.enc -- …`
works too. dede adds only what dotenvx lacks for two files: keep them in sync, refuse to clobber.

## Install

```sh
bun add -d github:snomiao/dotenvdotenc#<commit>   # per repo (hooks use this)
bun add -g dotenvdotenc                           # optional: `dede` on your PATH
dede setup                                        # .gitignore rules + pre-commit hook
```

Requires Bun. Without a global install, use `bunx dede …` or `node_modules/.bin/dede …`.

Installed from npm (`bun add -g dotenvdotenc`, or `bun add -d dotenvdotenc` in a
repo), `dede` is a native binary: the install picks the build for Linux, macOS
or Windows, x64 or arm64. On Linux and macOS it answers every command but
`prune` itself, in about 9 ms instead of 180. On Windows, for `prune`, and in a
few cases elsewhere (`enc` asking its question on a terminal, glob arguments),
it runs the TypeScript as before, which is why Bun is still required. Installed from GitHub, `dede` is
the TypeScript.

## Commands

```
dede enc [--force] [file|glob…]   plaintext → .enc   (default: every .env* in this directory)
                                  then asks to commit the .enc files it wrote (-y/--yes: commit
                                  without asking; no terminal and no -y: never commits)
dede dec [--force] [file|glob…]   .enc → plaintext   (default: every .env*.enc in this directory)
dede prune [--dry-run] [file|glob…] delete plaintext files in sync with their committed .enc;
                                  all or nothing (see "Deleting plaintext" below)
dede status [--quiet] [file|glob…] one line per file (--quiet: problems only); exit 1 unless all in sync
dede diff [file|glob…]            which keys differ between plaintext and .enc (names only)
dede get NAME [file|glob…]        one value from the .enc files, raw (for `KEY=$(dede get KEY) cmd`)
dede guard [--all]                pre-commit check (installed by setup)
dede setup                        add `.env*` / `!.env*.enc` to .gitignore, install the hook
                                  (husky in a JS repo without a hook manager; lefthook/husky/plain git otherwise)
dede upgrade [--check] [--to <v>] update dede with the package manager that installed it (see Updates)
```

Files can be named either way — `.env.local` or `.env.local.enc` — and globs work quoted or
shell-expanded: `dede enc '.env.*'`, `dede dec .env*`. `.env.keys`, `.env.example`, `.env.sample`,
`.env.template`, `.env.vault`, `.env.me` and `.envrc` are never paired.

## How sync decides

dede compares the **content** of both files (after decrypting). Equal → nothing is written, so an
unchanged value keeps its exact ciphertext and a one-value edit is a one-line diff.

When they differ, dede checks which side changed since the last `enc`/`dec` in this worktree.
The record lives in `.git/dotenvdotenc/state.json`: file hashes plus salted per-key hashes, never
values.

| Changed since last sync | `dede enc` | `dede dec` |
|---|---|---|
| plaintext only | writes `.enc` | refuses, naming the edited keys: run `dede enc` |
| `.enc` only (you pulled) | refuses, naming the changed keys: run `dede dec` | writes plaintext |
| both, different keys | **merges per key**, writes both files | **merges per key** into the plaintext; then `dede enc` publishes your edits |
| both, the same key (or comments on both sides) | refuses, naming the keys | refuses, naming the keys |
| unknown (never synced here) | refuses, listing which keys differ | refuses, listing which keys differ |

A merge takes each key from the side that changed it, and keeps the comments and order of the side
whose comments changed. `--force` overrides a refusal and takes that command's source side. A
missing file on the target side is simply created. Messages name keys, never values.

`dede diff` shows, per file, which keys differ between the plaintext and its `.enc`.

`dede get NAME` decrypts one value straight from the `.enc` (no plaintext file needed) and writes it
raw to stdout: `$VAR` and `$(…)` are never expanded or run (unlike `dotenvx get`). The last
assignment wins. It prints a secret, so pipe it into a command rather than to a terminal or log.

## Deleting plaintext (`dede prune`)

`dede prune` deletes the plaintext side of each pair in this directory (or of the files and globs
named), but only a gitignored file that `dede dec` can restore exactly:

- it is gitignored, so deleting it changes nothing git tracks or shows as untracked;
- it is in sync with its `.enc`: the `.enc` decrypts, with a key you hold, to the same values and
  comments (what `dede status` shows as `✓ in sync`), and
- that `.enc` is the one committed at `HEAD` (not untracked, not only staged, not changed since), so
  getting the file back never depends on an uncommitted file.

All or nothing: every file is checked first, and if any is refused, none is deleted.

```sh
dede prune --dry-run   # ✓ what would be deleted, ✗ what is refused and why; same exit code, touches nothing
dede prune             # ✓ .env.local: in sync with the committed .env.local.enc
                       # removed .env.local; `dede dec` restores them
dede prune .env.prod   # only this pair (globs work too; naming .env.prod.enc means the same)
```

| Refused (✗; nothing is deleted) | exit |
|---|---|
| edits not encrypted yet, a pulled `.enc` not decrypted yet, both sides changed but mergeable | 1 |
| the `.enc` not committed, or different from `HEAD` (commit it first) | 1 |
| the plaintext not gitignored (e.g. a `!.env` rule; run `dede setup`) | 1 |
| a named file without an `.enc`, a named file that is not there, a file that cannot be read | 1 |
| the same key changed on both sides, or never synced here and different | 2 |
| no private key, a wrong key, or a value that does not decrypt | 3 |
| a malformed `.enc` or plaintext; a named keys file, symlink, or file outside this repository | 4 |

With several refusals the exit code is the highest. Never deleted: `.env.keys` and keys files
(`.env.keys.<name>`, skipped in default and glob runs), `.enc` files, plaintext without an `.enc`
twin (such as machine-local `*.local` files), committed plaintext, plaintext that is not gitignored,
and anything outside the repository the command runs in. A symlinked plaintext file is handled as by every other command:
skipped in default and glob runs, refused when named, so neither a link nor its target is ever
deleted. Apart from the deletions prune writes nothing, not even the sync record. `--dry-run` is
prune's alone: `enc`, `dec` and the other commands that take files refuse it as a file name rather
than run for real.

## Keys

dotenvx's convention, nothing new:

- `.env.local` ↔ `DOTENV_PUBLIC_KEY_LOCAL` (header of `.env.local.enc`) and `DOTENV_PRIVATE_KEY_LOCAL`
  (`.env` → no suffix, `.env.development.local` → `_DEVELOPMENT_LOCAL`).
- The private key is read from the environment, else from `.env.keys` next to the file, else from
  the [key tree](#key-tree) those keys open — nowhere else. The key that matches the `.enc` header is
  used, whatever its name.
- `-fk <path>` / `--env-keys-file <path>` (or `DOTENV_KEYS_FILE`) points one run at another keys file.
- `dede keys` lists every `.enc` here with the public key it needs and where that key was found
  (environment, `.env.keys`, a path through the key tree, or missing). It never prints a private key.
- The first `dede enc` of a file reuses an existing key by that name, or generates one and appends it
  to `.env.keys` (mode 0600). **Back it up in the password manager** — it is the only copy, and
  teammates need it to run `dede dec`.

### Several checkouts of one repo (worktrees, submodules)

Keep one real `.env.keys` and link the others to it, visibly:

```sh
cd ../feature-worktree
dede keys link ../main/.env.keys     # ./.env.keys -> ../main/.env.keys (a plain symlink)
dede dec
```

dotenvx follows the link too. New keys created from a linked checkout are written to the target file.

Submodules are separate checkouts, so link each one (from the superproject):

```sh
git submodule foreach 'dede keys link /path/to/.env.keys || true'
```

### Backing up keys files

Keys files are `.env.keys` or `.env.keys.<name>`. They may hold `DOTENV_PRIVATE_KEY_*`; any other env
file may not. So a keys file can itself be synced like any env file, encrypted with a key you
choose:

```sh
# in a private repo that holds your personal key ME in ./.env.keys
cp ~/src/myproj/.env.keys .env.keys.myproj
dede enc .env.keys.myproj --key ME       # commits as .env.keys.myproj.enc, encrypted with ME
cd ~/src/myproj && rm .env.keys && dede keys link ~/vault/.env.keys.myproj
```

On a new machine: restore `ME` from the password manager into the vault repo's `.env.keys`, run
`dede dec`, then `dede keys link` from each project. `ME` becomes the one key to protect.

### Key tree

A committed keys file `.env.keys.<name>.enc` is a branch: when a key dede already holds opens it, the
`DOTENV_PRIVATE_KEY_*` inside join the ring, and those may open further `.env.keys.<name>.enc` files,
until nothing new opens. So one root key in `.env.keys` (or the environment) decrypts everything below
it, without running `dede dec` on the keys files first:

```text
.env.keys                 DOTENV_PRIVATE_KEY_ME            (the one key you hold)
├─ .env.keys.team.enc     DOTENV_PRIVATE_KEY_TEAM          (encrypted with ME)
│  └─ .env.keys.ci.enc    DOTENV_PRIVATE_KEY_CI            (encrypted with TEAM)
└─ .env.keys.myproj.enc   DOTENV_PRIVATE_KEY_PRODUCTION …  (encrypted with ME)
```

```sh
dede enc .env.keys.team --key ME     # add a branch
dede keys                            # ✓ .env.ci.enc  02ab…  .env.keys.ci.enc ← .env.keys.team.enc ← .env.keys
```

Branches are read from the directory of the env file and from the directory a linked `.env.keys`
points into, so a project linked to a vault repo's keys file sees the vault's whole tree. Keys found
this way stay in memory; nothing is written. A new `.enc` whose named key is in the tree reuses it.

## Rotation (`dede health`)

Put rotation rules in `.dede.yaml` at the repo root, and `dede health` reports which secrets are overdue
(exit 1) or due soon. A value's age is the date its ciphertext line last changed in git: dede keeps the
ciphertext of unchanged values, so `git blame` on the `.enc` moves only when the value itself changes.
Rotating = edit the value, `dede enc`, commit; the clock restarts for that value only.

```yaml
# .dede.yaml — first matching rule wins; values no rule matches are counted, not checked
rotate:
  - keys: TAILSCALE_AUTHKEY        # glob(s) over value names (default: all)
    expires: 2027-01-26            # the credential's own expiry date
    note: "admin console → Keys"   # where to rotate it; printed in the report
  - keys: ["*_TOTP_SECRET", "*_ACCOUNT_ID"]
    every: never                   # exempt
  - keys: ["*_TOKEN*", "*_API_KEY", "*_SECRET*"]
    every: 90d                     # Nd, Nw, Nm (months), Ny
    warn: 14d                      # "due soon" window (default 30d)
  - files: ".env.prod"             # glob(s) over plaintext file names (default: all)
    every: 1y
```

```sh
dede health              # ✗ overdue / ! due soon, names and dates only (never values)
dede health --all        # also ✓ the ones in date
dede health .env.prod    # one file
```

It prints names and dates, never a value, so it can run in CI on a schedule (it needs the full git
history: `fetch-depth: 0`) without any private key.

## Guard (pre-commit)

`dede guard` blocks a commit that stages:

- a new plaintext env file (`.env`, `.env.local`, …) — commit its `.enc` instead (already-tracked
  plaintext env files are treated as public config and pass);
- `.env.keys`, or any file containing a `DOTENV_PRIVATE_KEY…=<64 hex>` assignment;
- while any `.env*` file in the repo is **unmanaged**: not committed, no `.enc` twin, and not named
  `*.local` (machine-local by convention). Encrypt it with `dede enc`, or rename it to `*.local`.
  `dede status` lists these files too;
- an `.enc` file with a value that is not `encrypted:` or a line that is neither assignment nor comment.
- while a plaintext file has **edits not yet encrypted** (it changed since its last sync with its
  `.enc`). The message names the keys; run `dede enc` and commit the `.enc`. A pull that only changed
  the `.enc` does not block commits.

`dede setup` also installs `post-merge` / `post-checkout` hooks that run `dede status --quiet`, so a
pull or branch switch tells you which files to `dede dec` (they never block).

`dede guard --all` checks every tracked file (use it in CI). The guard is a local safety net; a
plaintext secret that reaches a remote must be rotated.

## Things to know

- **Comments are committed in plaintext** (inline `# …` too). dede refuses comments that look like
  credentials — a commented-out assignment with a long value (`# OLD_TOKEN=…`) or a URL with
  userinfo (`https://user:pw@…`) — but it cannot recognise everything, so keep secrets out of comments.
- Values are taken literally as dotenvx parses them (quotes, `\n` in double quotes). dede never
  expands `$VAR` or runs `$(…)`; your loader (dotenvx, Next.js, Bun) may when it reads the plaintext.
- Formatting survives: quote style, `export`, inline comments, duplicates, multiline values.
  A line that is neither an assignment nor a comment is refused, because it would be committed as-is.
- **A plaintext env file that is already committed is public config on purpose** (e.g. Vite's
  `.env.production` with `VITE_*` values that ship in the bundle anyway): `enc`/`dec` skip it, and
  the guard lets edits to it through. Only *new* plaintext env files are blocked; a new public one
  can be committed with `--no-verify`. If a committed file does hold secrets, `git rm --cached` it
  and rotate them.
- dede refuses a plaintext file that is not gitignored, and warns when an `.enc` is gitignored.
- Plaintext files are kept at mode 0600 (`enc` tightens a group/world-readable one). Symlinked
  plaintext files (e.g. `.env.local -> .env.dev`) are skipped in default and glob runs and refused when
  named, by `prune` too: it never deletes a link or its target.
- Windows: CRLF from `core.autocrlf` or an editor is not drift; dede compares and writes LF. File modes
  do not apply (access is by ACL), and `dede keys link` needs Developer Mode for symlinks (or use `-fk`).
- Exit codes: 0 ok · 1 action needed / blocked · 2 conflict · 3 no key or cannot decrypt · 4 malformed input.

## Updates

Installed globally (`bun add -g`, `npm install -g` or `pnpm add -g`), dede asks the npm registry at
most once a day, in the background, whether there is a newer version. When there is, a later command
ends with a notice on stderr, after its own output and only on a terminal:

```
dede 0.4.0 is available (this is 0.3.0). Update: bun add -g dotenvdotenc@latest
(DEDE_UPDATES=off turns these notices off.)
```

The command it gives is for the package manager that installed this copy, and the notice also says
when the version you run has been deprecated. Nothing goes to stdout, so `KEY=$(dede get KEY)` and
other pipes get exactly what they got before.

```sh
dede upgrade                # install the latest version, with that package manager
dede upgrade --check        # only say whether there is a newer version
dede upgrade --to 0.3.1     # a version or a dist-tag
```

- `DEDE_UPDATES=off|notify|auto`: `notify` is the default; `off` stops the check and the notice;
  `auto` also installs the update in the background, and it runs from the next start (a
  `dede upgrade` meanwhile waits for that install). `DEDE_NO_UPDATE_NOTIFIER` or
  `NO_UPDATE_NOTIFIER`, set to anything, turn it off too.
- It is off in CI (`CI`, `GITHUB_ACTIONS` and the like), when `NODE_ENV=test`, and under sudo
  (`SUDO_USER` set), where root would write into your cache.
- A copy that is not a global install, such as a repo's own `node_modules/.bin/dede` or a bunx run,
  is never updated: its repo's lockfile decides its version. `dede upgrade` leaves it alone and
  says how to update it. A checkout of this repo never checks at all.
- The registry is told the package name and the version that runs, nothing else; it is the one
  `npm_config_registry` names, else registry.npmjs.org. The check, and the package manager of an
  install, start in dede's cache directory (`~/.cache/dede`, or `%LOCALAPPDATA%\dede` on Windows),
  never in yours, and get only the variables they use: the switches above, where the cache and the
  installs are, npm, bun and pnpm settings, proxies, PATH and the like. So neither a project's
  `.env` files, which bun loads from the directory it starts in, nor keys such as
  `DOTENV_PRIVATE_KEY_*` reach them. (Where dede runs as TypeScript, bun has merged a project's
  `.env` into dede's own environment before dede starts; of it, only such settings pass, a
  registry or a proxy.) Each installed copy keeps its own record there, `update-check-<id>.txt`:
  times, versions and the update command.

The levels and rules are those of rustify's
[docs/updates.md](https://github.com/snomiao/rustify/blob/main/docs/updates.md) (U1 and U3).

## Agent skills

[`skills/`](skills/) holds agent skills (`skills/<name>/SKILL.md`) for workflows built on dede:

| skill | use |
|---|---|
| [`encrypted-env-repo`](skills/encrypted-env-repo/SKILL.md) | set up a private repo of `.env*.enc` files (allowlist `.gitignore`, `dede guard` hook, one key per file) |
| [`save-account-credentials`](skills/save-account-credentials/SKILL.md) | record every field of a new third-party account as `<SITE>_<FIELD>`, never printing values |
| [`agent-signup-via-browser`](skills/agent-signup-via-browser/SKILL.md) | sign up for a service via rechrome, handing identity/KYC, CAPTCHAs and attestations to the human |
| [`payment-provider-selection`](skills/payment-provider-selection/SKILL.md) | choose and wire a payment provider (solo developer in Japan, after a Stripe refusal) |

## Develop

```sh
bun install
bun run test        # real CLI against temporary git repos, dummy keys only
bun run typecheck
```

## License

MIT

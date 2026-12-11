# Editing values without opening the file

Status: proposed. Annotation syntax: [rotation.md](rotation.md).

Agents that hand-edit `.env*` files break blocks, misplace `# dede:` lines and print secrets. These commands make the edit and print a redacted diff of what changed.

```sh
dede set KEY [file]                      # value from stdin, never argv
dede set KEY --expires 2027-03-01 [file] # change only the annotation; the value is untouched
dede set KEY --note "github → tokens"
dede rm KEY [file]
dede ls [file]                           # KEY  expires  note   (never a value)
```

- The value is read from stdin, either from a pipe or a heredoc, or typed with no echo on a TTY. It never appears in argv, `ps` or shell history.
- `--expires` takes the forms in rotation.md: `90d`, `2027-03-01`, RFC 3339, or `never`.
- Each command writes both the plaintext and the `.enc`, exactly as `dede enc` would.
- If `KEY` shares a `# dede:` block with other keys, setting its expiry moves it into a block of its own. The diff shows the move.
- `[file]` defaults to `.env` when only one env file exists. Otherwise it is required.

Every command prints the diff to stdout, with values replaced by `<redacted>`:

```diff
 .env.production
-# dede: 90d
+# dede: 2027-03-01  github → tokens
 GITHUB_TOKEN=<redacted>
```

A value that changed shows `<redacted, changed>`, so the agent can see the right line moved without seeing the secret.

## Hint for agents

When dede runs under an agent (`CLAUDECODE`, `AGENT_YES_PID` or a similar variable is set) and a value has no `# dede:` line, `enc`, `set` and `status` print one line on stderr:

```text
hint: GITHUB_TOKEN has no expiry; record it: dede set GITHUB_TOKEN --expires <date|90d|never> --note "<where to rotate>"
```

When no agent is detected, dede prints nothing, so a person's output stays quiet. The `save-account-credentials` skill should switch from heredocs to `dede set`.

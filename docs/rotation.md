# Rotation

Status: proposed.

## One rule

A `# dede:` comment covers the block of assignments right below it, up to the next blank line.

```dotenv
# dede: 90d
STRIPE_SECRET_KEY=…
OPENAI_API_KEY=…

# dede: 2027-01-26
TAILSCALE_AUTHKEY=…

# dede: never
PARTNER_API_KEY=…
```

| Form | Meaning |
|---|---|
| `90d` `12h` `6m` `1y` | rotate when the value is older than this (age from git) |
| `2027-01-26` | expires at the end of that day, UTC |
| `2027-01-26T15:30:00+09:00` | expires at that instant (RFC 3339; a time without a zone is an error) |
| `never` | never expires; listed, never overdue |

That is the whole syntax. A value with no `# dede:` above it is counted, not checked.

- No config file: comments are committed unencrypted in the `.enc`, so `dede health` runs in CI without a key.
- Put the comment on its own line, never at the end of a value's line. Editing that would change the value's line and reset its age.
- Any other text in the comment is yours: `# dede: 90d  rotate at dashboard → API keys`.
- `.dede.yaml` keeps working until a later major release, and `health` prints a note to move off it.
- If a config file is ever needed again, it is `.dederc.yaml`, never `.dede.yaml`.

## Two tokens, no downtime

Keep the old value under `_PREVIOUS`, with the date it must be gone by:

```dotenv
# dede: 90d
WEBHOOK_SECRET=…

# dede: 2026-12-16
WEBHOOK_SECRET_PREVIOUS=…
```

Your app verifies with both and signs with `WEBHOOK_SECRET`. After the date `health` reports `_PREVIOUS` as overdue, so you delete it. For keys sent to a provider, the overlap lives at the provider: create the new key, deploy it, then revoke the old one.

## Tokens that never expire

`never` is the riskiest setting. Git keeps every old ciphertext, so anyone who ever held the private key can still decrypt them. When a key holder leaves, rotate every `never` value and re-key.

## Time

- `health` reports in hours below one day (`overdue 20h`), and in days otherwise.
- A value's age comes from git, which is only a hint because the committer's clock can be wrong. `health` uses the earlier of author time and committer time, and treats a commit dated in the future as overdue.

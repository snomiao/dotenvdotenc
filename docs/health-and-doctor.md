# Health and doctor

Status: proposed. Rotation syntax: [rotation.md](rotation.md).

## `dede health` bugs (today)

Each of these makes a secret look fresher than it is.

1. A shallow clone dates every value to HEAD, so nothing is ever overdue. Refuse to run on one (exit 4).
2. Renaming a key restarts its age, because git dates the line, not the value. Date the ciphertext instead.
3. A commit dated in the future hides an overdue value. Checked: 618 days overdue showed `✓ due in 1573d` after `git commit --amend --date=2031-01-01`.
4. Times are rounded to days and read in the machine's time zone. See rotation.md, "Time".

## `dede doctor`

Runs the existing checks in one pass and prints what to fix. It is read-only and never prints a value, and it exits with the worst code found.

```text
$ dede doctor
✗ pre-commit hook not installed           → dede setup
✗ .env.staging.enc: key missing            → dede keys link <path>
✗ .env.local: unmanaged                    → dede enc .env.local
✗ STRIPE_SECRET_KEY: overdue 12d           → rotate it
✗ shallow clone                            → git fetch --unshallow
```

It is made of `setup`, `keys`, `status`, `guard --all` and `health`. Without a key it skips `status`.

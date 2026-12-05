"""What the terminal proof (rs/tty-compat.py) and the pipe proof
(rs/pipe-compat.py) share, so that a proof fails for what the binary does and
not for when the machine got to it.

Both proofs failed by chance on CI's macOS, in three ways, with nothing but
the README changed (release run 47520811050 of 2026-12-05, two attempts):

1. A scene's output came back empty, once the TypeScript's standard error
   into a pipe, once the binary's on the terminal. rs/tty-compat.py looked
   whether the command had ended after a wait that had found nothing to
   read, and stopped reading if it had: what the command wrote between that
   wait and that look was never read. A command that prints one line and
   ends fits into that gap whenever the proof itself does not get to run for
   a moment. tty-compat.py now waits once more after it has seen the end
   (see on_a_terminal there).
2. Copying the template repository failed on .git/objects/maintenance.lock,
   which was there when the directory was listed and gone when the file was
   to be copied. After a commit git starts `git maintenance run --auto` and
   does not wait for it. CALM_GIT switches that off for a proof's HOME before
   anything is committed there, and copy_repository leaves out a file of
   git's own that is gone by the time it is copied.
3. Either of these, or bun itself (which loses output that is unwritten when
   it exits, rs/pipe-compat.py), makes a scene differ in one run and not in
   the next. A difference in what the binary does is there every time. So a
   scene that differs is played again REPEATS times (judge): if it differs
   again it fails, as before; if it does not, it is reported as differing
   once, with what differed, and does not fail the proof.

    python3 rs/parity/steady.py     checks judge and copy_repository
"""

import os
import shutil

# How often a scene that differed is played again.
REPEATS = 5

# Shell: no background work of git's in the repositories of this HOME.
# maintenance.auto is what git asks since 2.29 before it starts
# `git maintenance run --auto` after a commit; gc.auto is what the gc task in
# there, and `git gc --auto` before it, go by. As settings in the HOME's own
# .gitconfig and not as GIT_CONFIG_COUNT or GIT_CONFIG_PARAMETERS: those move
# what git reads, and the binary hands back when they are set
# (rs/src/repo.rs MOVING_VARIABLES).
CALM_GIT = "git config --global maintenance.auto false && git config --global gc.auto 0"


def copy_repository(base, cwd):
    """shutil.copytree(base, cwd, symlinks=True), for a directory that holds a
    git repository. A file inside a .git directory that is gone by the time
    it is copied was one of git's short-lived ones (a lock, a temporary
    object) and is left out; anything else that fails is raised as before."""

    def copy(source, target, **options):
        try:
            return shutil.copy2(source, target, **options)
        except FileNotFoundError:
            inside_git = ".git" in os.path.relpath(source, base).split(os.sep)[:-1]
            if inside_git and not os.path.lexists(source):
                return target
            raise

    shutil.copytree(base, cwd, symlinks=True, copy_function=copy)


def judge(play, differs, repeats=REPEATS):
    """Plays a scene and says whether it differs for good.

    `play(run)` plays the scene once and returns what was seen: run 0 is the
    first time, 1 to `repeats` the times after a difference. `differs(seen)`
    says whether that is a difference. Returns (verdict, first, again):
    "same" when the first time shows none; "differs" when the first time and
    `again` of the `repeats` more show one; "once" when only the first did.
    `first` is what the first time saw."""
    first = play(0)
    if not differs(first):
        return "same", first, 0
    again = sum(1 for run in range(1, repeats + 1) if differs(play(run)))
    return ("differs" if again else "once"), first, again


def _check():
    import tempfile

    # judge: the same; once; again once in five; every time.
    for seen, verdict, again, plays in [
        (["same"], "same", 0, 1),
        (["other", "same", "same", "same", "same", "same"], "once", 0, 6),
        (["other", "same", "same", "other", "same", "same"], "differs", 1, 6),
        (["other"] * 6, "differs", 5, 6),
    ]:
        runs = []

        def play(run):
            runs.append(run)
            return seen[run]

        got = judge(play, lambda what: what != "same")
        assert got == (verdict, seen[0], again), (seen, got)
        assert runs == list(range(plays)), (seen, runs)

    # copy_repository: a file of git's that vanishes is left out; a file of
    # the work tree that vanishes is still an error; the rest is copied.
    work = tempfile.mkdtemp(prefix="dede-steady-")
    try:
        base = os.path.join(work, "base")
        os.makedirs(os.path.join(base, ".git", "objects"))
        os.makedirs(os.path.join(base, "sub", ".git"))
        for name in (".env.prod", ".git/config", ".git/objects/maintenance.lock", "sub/.git/index.lock"):
            with open(os.path.join(base, name), "w") as file:
                file.write(name)
        os.symlink(".env.prod", os.path.join(base, "link"))

        real_copy2 = shutil.copy2

        def vanishing(names):
            def copy2(source, target, **options):
                if os.path.relpath(source, base) in names:
                    os.remove(source)
                return real_copy2(source, target, **options)

            return copy2

        shutil.copy2 = vanishing({".git/objects/maintenance.lock", "sub/.git/index.lock"})
        try:
            copy_repository(base, os.path.join(work, "copy"))
        finally:
            shutil.copy2 = real_copy2
        copied = sorted(os.path.relpath(os.path.join(root, name), os.path.join(work, "copy")) for root, _, names in os.walk(os.path.join(work, "copy")) for name in names)
        assert copied == [".env.prod", ".git/config", "link"], copied
        assert os.path.islink(os.path.join(work, "copy", "link"))

        shutil.copy2 = vanishing({".env.prod"})
        try:
            copy_repository(base, os.path.join(work, "copy-2"))
        except shutil.Error as error:
            assert ".env.prod" in str(error), error
        else:
            raise AssertionError("a vanished file of the work tree was passed over")
        finally:
            shutil.copy2 = real_copy2
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("steady: a difference that does not show again is told from one that does, and a copy passes over git's vanished files only")


if __name__ == "__main__":
    _check()

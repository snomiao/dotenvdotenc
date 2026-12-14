#!/usr/bin/env python3
"""Both implementations of dede on a terminal.

The parity runner gives a command pipes, so it cannot show what depends on a
terminal: `dede get` ends its value with a newline only there, `dede enc`
asks "commit …? [y/N]" only there, and only there do standard output and
standard error arrive in one stream, in the order they were written. Each
scene below runs once per implementation in a copy of the same directory, on
a pseudo-terminal, and the two must print the same bytes, exit the same way
and leave the same commits. A third run of the binary, with a stand-in
package whose JavaScript only says it was reached, shows whether the binary
answered the scene itself or handed it back, and that has to be what the
scene says.

Where standard output is a terminal and standard error is not, bun colours
errors by TERM, COLORTERM, CI and more, by a rule that is not imitated: the
binary hands back whatever would print to standard error there, unless
NO_COLOR or FORCE_COLOR decides. Scenes under several TERM values hold that.

    python3 rs/tty-compat.py [path/to/the/binary]     (after `bun install`)

Everything happens in a temp directory with its own HOME; the keys are made
on the spot by dede.ts and thrown away with it.

A scene that differs is played again five times, and fails the proof only if
it differs again: what the binary does differently, it does every time. A
scene that differed once and not again is reported as such, on lines that
start with "unstable:", with what differed (rs/parity/steady.py says why).
"""

import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "parity"))
from steady import CALM_GIT, REPEATS, copy_repository, judge  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(REPO, "rs/target/release/dotenvdotenc")
WORK = tempfile.mkdtemp(prefix="dede-tty-")

# What decides colours is left out too (CI sets some of these), so that each
# scene says it.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_") and k not in ("NODE_ENV", "BUN_ENV", "BUN_OPTIONS", "NODE_OPTIONS", "NO_COLOR", "FORCE_COLOR", "DOTENVDOTENC_NO_NATIVE", "COLORTERM", "CI", "GITHUB_ACTIONS", "TMUX", "TERM_PROGRAM", "NODE_DISABLE_COLORS")}
ENV.update(HOME=os.path.join(WORK, "home"), XDG_CONFIG_HOME=os.path.join(WORK, "home/.config"), XDG_CACHE_HOME=os.path.join(WORK, "cache"), GIT_CONFIG_NOSYSTEM="1", TZ="UTC", TERM="xterm-256color")
os.makedirs(ENV["HOME"])

IMPLEMENTATIONS = {
    "TypeScript": ["bun", os.path.join(REPO, "dede.ts")],
    # The package root lets the binary hand back what it does not answer (the question of `enc`).
    "Rust": ["env", "DOTENVDOTENC_PACKAGE_ROOT=" + REPO, BIN],
}
MARKER = b"__DEDE_HANDED_BACK__"
STAND_IN = os.path.join(WORK, "stand-in")
os.makedirs(STAND_IN)
open(os.path.join(STAND_IN, "package.json"), "w").write('{"name": "stand-in", "version": "0.0.0"}\n')
open(os.path.join(STAND_IN, "dede.ts"), "w").write(f"process.stdout.write({MARKER.decode()!r});\n")
STAND_IN_RUN = ["env", "DOTENVDOTENC_PACKAGE_ROOT=" + STAND_IN, BIN]


def sh(line, cwd):
    subprocess.run(line, shell=True, cwd=cwd, env=ENV, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def on_a_terminal(command, cwd, answer=None, terminals=("in", "out", "err"), env=None):
    """Runs the command with a pseudo-terminal as the named streams (the others
    are pipes, standard input an empty one). `answer` is typed once the
    question has been printed. Returns the exit code and what each of the
    terminal and the pipes received."""
    master, slave = pty.openpty()
    stream = lambda name: slave if name in terminals else (subprocess.DEVNULL if name == "in" else subprocess.PIPE)
    env = {name: value for name, value in (env or ENV).items() if value is not None}
    process = subprocess.Popen(command, cwd=cwd, env=env, stdin=stream("in"), stdout=stream("out"), stderr=stream("err"), start_new_session=True)
    # This process keeps its own handle on the terminal until the command has
    # ended and the terminal has been read. The terminal is not the
    # command's controlling terminal, and on macOS such a terminal that
    # nothing else holds open drops what is still unread when the command
    # exits: a command that printed a line and exited, read 0.3 s later, gave
    # nothing in 20 of 20 tries on macOS 27. With the handle held (or as a
    # controlling terminal), its exit waits until the line has been read.
    # Linux keeps the line either way. CI on macOS lost scenes' output so.
    #
    # Holding it keeps what was written; it still has to be read. Only a wait
    # that began after the command was seen to have ended, and found nothing,
    # shows that all of it has been: the look at the command comes before
    # that wait. It used to come after a wait, and the loop ended there: what
    # the command wrote between the two, on the terminal or into a pipe, was
    # never read. A command that prints a line and ends fits into that gap
    # whenever this process does not get to run for a moment (on Linux, for
    # a command that prints 0.12 s after its start: with the gap stretched
    # to 50 ms, 20 of 20 runs came back empty; on a busy machine with
    # nothing stretched, 1 of 20). CI on macOS lost a scene's output so in
    # both attempts of one release run, once the TypeScript's into a pipe
    # and once the binary's on the terminal (rs/parity/steady.py).
    readers = {master: b""}
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            readers[pipe.fileno()] = b""
    typed = answer is None
    open_fds = set(readers)
    deadline = time.time() + 120
    ended = False
    while open_fds and time.time() < deadline:
        ready, _, _ = select.select(list(open_fds), [], [], 0.1)
        if not ready:
            if ended:
                break
            ended = process.poll() is not None
            continue
        for fd in ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                open_fds.discard(fd)
                continue
            readers[fd] += data
            if not typed and b"[y/N] " in readers[master]:
                os.write(master, answer)
                typed = True
    if process.poll() is None and time.time() >= deadline:
        # Still running after two minutes: it is in a session of its own, so
        # this ends it and what it started. Its exit code then says so.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            process.kill()
    code = process.wait()
    os.close(slave)
    os.close(master)
    clean = lambda data: data.replace(cwd.encode(), b"<DIR>")
    return code, tuple(clean(readers[fd]) for fd in sorted(readers, key=lambda fd: fd != master))


def template():
    """A repository with files in several states, made with dede.ts."""
    base = os.path.join(WORK, "template")
    os.makedirs(base)
    sh(CALM_GIT + " && git init -q -b main && git config --global user.name Tty && git config --global user.email tty@example.com", base)
    open(os.path.join(base, ".gitignore"), "w").write(".env*\n!.env*.enc\n")
    open(os.path.join(base, ".env.prod"), "w").write("API_KEY=dummy-1\nNAME=\"hello world\"\n")
    open(os.path.join(base, ".env.stage"), "w").write("A=1\n")
    dede = "bun --no-env-file " + os.path.join(REPO, "dede.ts")
    sh(dede + " enc .env.prod .env.stage", base)
    sh("git add .gitignore .env.prod.enc .env.stage.enc && git commit -q -m init", base)
    # .env.prod edited since; .env.stage's .enc damaged; .env.new not encrypted yet; .env.shared committed in plaintext.
    open(os.path.join(base, ".env.prod"), "a").write("NEW=1\n")
    stage = os.path.join(base, ".env.stage.enc")
    damaged = re.sub(r"^(A=encrypted:.{40}).", r"\1x", open(stage).read(), count=1, flags=re.M)
    open(stage, "w").write(damaged)
    open(os.path.join(base, ".env.new"), "w").write("FRESH=1\n")
    open(os.path.join(base, ".env.shared"), "w").write("PUBLIC=1\n")
    sh("git add -f .env.shared && git commit -q -m public", base)
    return base


ALL = ("in", "out", "err")
NATIVE, BACK = False, True
SCENES = [
    # (what, arguments, what is typed at the question, which streams are a terminal, variables, handed back?)
    ("get ends the value with a newline", ["get", "API_KEY", ".env.prod"], None, ALL, {}, NATIVE),
    ("get into a pipe, errors to the terminal", ["get", "API_KEY", ".env.prod"], None, ("in", "err"), {}, NATIVE),
    ("get of a name that is not there", ["get", "MISSING", ".env.prod"], None, ALL, {}, NATIVE),
    ("get of a name that is not there, into a pipe", ["get", "MISSING", ".env.prod"], None, ("in", "err"), {}, NATIVE),
    ("status: both streams in the order they were written", ["status"], None, ALL, {}, NATIVE),
    ("status: errors to a file, the rest to the terminal", ["status"], None, ("in", "out"), {}, BACK),
    ("status: only standard input is a terminal", ["status"], None, ("in",), {}, NATIVE),
    ("status with NO_COLOR=1", ["status"], None, ALL, {"NO_COLOR": "1"}, NATIVE),
    ("status with FORCE_COLOR=0, errors to the terminal", ["status"], None, ("err",), {"FORCE_COLOR": "0"}, NATIVE),
    ("status with FORCE_COLOR=0, errors to a file", ["status"], None, ("in", "out"), {"FORCE_COLOR": "0"}, NATIVE),
    ("diff", ["diff"], None, ALL, {}, NATIVE),
    ("keys", ["keys"], None, ALL, {}, NATIVE),
    ("the usage", ["help"], None, ALL, {}, NATIVE),
    ("an unknown command", ["frobnicate"], None, ALL, {}, NATIVE),
    ("enc asks about key backup before commit", ["enc", ".env.new"], b"n\n", ALL, {}, BACK),
    ("enc asks before it commits; no", ["enc", "--skip-backup", ".env.prod", ".env.new"], b"n\n", ALL, {}, BACK),
    ("enc asks before it commits; yes", ["enc", "--skip-backup", ".env.prod", ".env.new"], b"y\n", ALL, {}, BACK),
    ("enc asks before it commits; YES with spaces around", ["enc", "--skip-backup", ".env.new"], b"  YES \n", ALL, {}, BACK),
    ("enc asks before it commits; just the return key", ["enc", "--skip-backup", ".env.new"], b"\n", ALL, {}, BACK),
    ("enc -y does not ask", ["enc", "--skip-backup", "-y", ".env.prod", ".env.new"], None, ALL, {}, NATIVE),
    ("enc with nothing to write does not ask", ["enc", "--skip-backup", ".env.shared"], None, ALL, {}, BACK),
    ("enc without a terminal on standard input does not ask", ["enc", "--skip-backup", ".env.new"], None, ("out", "err"), {}, NATIVE),
    ("dec --force", ["dec", "--force", ".env.prod"], None, ALL, {}, NATIVE),
    ("guard", ["guard"], None, ALL, {}, NATIVE),
    ("setup", ["setup"], None, ALL, {}, NATIVE),
]
# Standard output a terminal, standard error a pipe: bun's colour depends on
# the terminal's name and more, so what prints an error goes back; NO_COLOR
# and FORCE_COLOR decide, and what prints no error stays.
OUT_ONLY = ("in", "out")
for label, variables in [
    ("TERM unset", {"TERM": None}),
    ("TERM empty", {"TERM": ""}),
    ("TERM=dumb", {"TERM": "dumb"}),
    ("TERM=xterm", {"TERM": "xterm"}),
    ("TERM=alacritty", {"TERM": "alacritty"}),
    ("TERM=unknown", {"TERM": "unknown"}),
    ("TERM unset, COLORTERM=truecolor", {"TERM": None, "COLORTERM": "truecolor"}),
    ("TERM=dumb, COLORTERM=truecolor", {"TERM": "dumb", "COLORTERM": "truecolor"}),
    ("TERM unset, CI=true", {"TERM": None, "CI": "true"}),
    ("TERM=dumb, CI=true", {"TERM": "dumb", "CI": "true"}),
    ("TERM unset, GITHUB_ACTIONS=true", {"TERM": None, "GITHUB_ACTIONS": "true"}),
    ("TERM unset, TMUX set", {"TERM": None, "TMUX": "/tmp/tmux-0/default,1,0"}),
    ("TERM=dumb, NO_COLOR empty", {"TERM": "dumb", "NO_COLOR": ""}),
    ("TERM=dumb, NO_COLOR=0", {"TERM": "dumb", "NO_COLOR": "0"}),
]:
    SCENES.append((f"an error, standard error a pipe, {label}", ["get"], None, OUT_ONLY, variables, BACK))
for label, variables in [
    ("TERM=dumb, FORCE_COLOR=1", {"TERM": "dumb", "FORCE_COLOR": "1"}),
    ("TERM unset, FORCE_COLOR=true", {"TERM": None, "FORCE_COLOR": "true"}),
    ("TERM=xterm, FORCE_COLOR=0", {"TERM": "xterm", "FORCE_COLOR": "0"}),
    ("TERM=xterm, NO_COLOR=1", {"TERM": "xterm", "NO_COLOR": "1"}),
    ("TERM unset, NO_COLOR=1, FORCE_COLOR=0", {"TERM": None, "NO_COLOR": "1", "FORCE_COLOR": "0"}),
]:
    SCENES.append((f"an error, standard error a pipe, {label}", ["get"], None, OUT_ONLY, variables, NATIVE))
SCENES += [
    ("get prints its value, standard error a pipe, TERM=dumb", ["get", "API_KEY", ".env.prod"], None, OUT_ONLY, {"TERM": "dumb"}, NATIVE),
    ("get of a name that is not there, standard error a pipe, TERM=dumb", ["get", "MISSING", ".env.prod"], None, OUT_ONLY, {"TERM": "dumb"}, BACK),
    ("the usage, standard error a pipe, TERM unset", ["help"], None, OUT_ONLY, {"TERM": None}, NATIVE),
    ("enc -y, standard error a pipe, TERM unset", ["enc", "--skip-backup", "-y", ".env.new"], None, OUT_ONLY, {"TERM": None}, BACK),
    ("enc -y, standard error a pipe, TERM unset, FORCE_COLOR=1", ["enc", "--skip-backup", "-y", ".env.new"], None, OUT_ONLY, {"TERM": None, "FORCE_COLOR": "1"}, NATIVE),
    ("dec --force, standard error a pipe, TERM=xterm", ["dec", "--force", ".env.prod"], None, OUT_ONLY, {"TERM": "xterm"}, BACK),
    ("setup, standard error a pipe, TERM=dumb", ["setup"], None, OUT_ONLY, {"TERM": "dumb"}, BACK),
    ("guard, standard error a pipe, TERM unset", ["guard"], None, OUT_ONLY, {"TERM": None}, BACK),
    ("keys, standard error a pipe, TERM unset: a notice on standard error", ["keys"], None, OUT_ONLY, {"TERM": None}, BACK),
    ("keys of one file, standard error a pipe, TERM unset: nothing on standard error", ["keys", ".env.prod"], None, OUT_ONLY, {"TERM": None}, NATIVE),
]


# On macOS the binary hands back a get that prints into a pipe: it asks
# Linux alone how much room a pipe has (rs/src/out.rs stdout_takes).
BACK_ON_MACOS = {"get into a pipe, errors to the terminal"}


def play(base, number, scene, run):
    """One scene, once: each implementation and the stand-in in a copy of the
    template of its own (`run` 0 is the first time, the others the times
    after a difference). Returns what each implementation did, and whether
    the binary handed the scene back."""
    what, arguments, answer, terminals, variables, _ = scene
    place = lambda name: os.path.join(WORK, f"{number}-{name}" if run == 0 else f"{number}.{run}-{name}")
    seen = {}
    env = {**ENV, **variables}
    for name, command in IMPLEMENTATIONS.items():
        cwd = place(name)
        copy_repository(base, cwd)
        code, output = on_a_terminal(command + arguments, cwd, answer, terminals, env)
        log = subprocess.run("git log --format=%s && git status --porcelain", shell=True, cwd=cwd, env=ENV, capture_output=True).stdout
        seen[name] = (code, output, log)
    cwd = place("stand-in")
    copy_repository(base, cwd)
    reached = any(MARKER in part for part in on_a_terminal(STAND_IN_RUN + arguments, cwd, answer, terminals, env)[1])
    return seen, reached


def main():
    base = template()
    failed = 0
    once = 0
    for number, scene in enumerate(SCENES, 1):
        what, handed_back = scene[0], scene[5]
        if sys.platform == "darwin" and what in BACK_ON_MACOS:
            handed_back = BACK
        differs = lambda result: result[0]["TypeScript"] != result[0]["Rust"] or result[1] != handed_back
        verdict, (seen, reached), again = judge(lambda run: play(base, number, scene, run), differs)
        if verdict == "same":
            code, output, _ = seen["Rust"]
            print(f"ok {number} - {what}: exit {code}, {sum(map(len, output))} bytes, {'red' if any(b'[31m' in part for part in output) else 'plain'} errors, {'handed back' if reached else 'answered by the binary'}")
            continue
        lines = []
        if reached != handed_back:
            lines.append(f"    the binary {'handed it back' if reached else 'answered it'}; the scene says it {'goes back' if handed_back else 'is answered by the binary'}")
        for name, (code, output, log) in seen.items():
            lines += [f"    {name}: exit {code}", f"      {output!r}", f"      {log!r}"]
        if verdict == "differs":
            failed += 1
            print(f"DIFFER {number} - {what} (the first time, and {again} of the {REPEATS} times it was played again; the first time:)")
            print("\n".join(lines))
        else:
            once += 1
            for line in [f"{number} - {what}: differed the first time and none of the {REPEATS} times it was played again; the first time:"] + lines:
                print("unstable: " + line)
    shutil.rmtree(WORK, ignore_errors=True)
    if failed:
        sys.exit(f"{failed} of {len(SCENES)} scenes differ")
    print(f"all {len(SCENES)} scenes are the same on a terminal, and handed back where they say so" + (f"; {once} differed once and not again when played {REPEATS} more times" if once else ""))


main()

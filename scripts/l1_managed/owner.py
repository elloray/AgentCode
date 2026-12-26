"""Trusted launcher. The only post-launch input on the owner's control pipe
is the selected PID. No Python component supplies the owner with proposals,
decisions, receipts, commit bytes or guest replies.
"""
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

from . import codex, desktop, observed
from .common import BASE_ENV, HERE, Wire, child, confined, encode, ensure, measure, parse
from .storage import absolute, bounded, disjoint, fingerprint, fresh

CLIENTS = {"owner-vim": "vim", "owner-sublime": "sublime", "owner-codex": "adapter"}


def command(settings, args):
    volume, witness = absolute(args.volume), absolute(args.witness)
    disjoint(volume, witness, settings.release, settings.directory, HERE.parent.parent)
    op = args.operation
    cmd = [settings.release / "agents-lean", "l1", "owner-serve" if op in CLIENTS else op,
           "--installation", settings.directory, "--expect-install", settings.install,
           "--expect-build", settings.build, "--domain", args.domain, "--volume", volume, "--witness", witness]
    measured = list(settings.observed_pins)
    measured[11] = measure(HERE / "owner-layout.json")
    cmd.extend(["--measurements", encode(measured).decode("ascii")])
    if op == "owner-init":
        return [*cmd, "--workspace", absolute(args.source), "--config", absolute(args.definition)]
    cmd.extend(["--expect-head", fingerprint(args.expect_head)])
    if op == "owner-export":
        dest = absolute(args.dest)
        disjoint(dest, HERE.parent.parent, settings.directory, volume, witness, settings.release)
        cmd.extend(["--dest", dest])
    if op in ("owner-prepare", "owner-publish", "owner-reconcile"):
        receiver = absolute(args.receiver)
        disjoint(receiver, HERE.parent.parent, settings.directory, volume, witness, settings.release)
        cmd.extend(["--receiver", receiver])
        cmd.extend(["--ttl", str(args.ttl)] if op == "owner-prepare" else ["--candidate", fingerprint(args.candidate)])
    return cmd


def copy_measured(settings, dest, key):
    root = HERE.parent.parent if key.startswith("sdk/") else HERE.parent
    fresh(dest, bounded(root / key, 1024 * 1024))
    ensure(measure(dest) == settings.expected["source"][key], "adapter changed at launch")


@contextmanager
def editor(settings, args, base, endpoint, exercise, errors):
    work = base / "editor"
    work.mkdir(mode=0o700)
    env = dict(BASE_ENV, HOME=str(work), TMPDIR=str(work))
    opts = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors or subprocess.DEVNULL)
    if args.operation == "owner-vim":
        env.update(LC_ALL="en_US.UTF-8", TERM="xterm-256color", L1_SOCKET=endpoint, L1_START=args.open or "")
        copy_measured(settings, work / "managed.vim", "l1_managed/managed.vim")
        exe = [settings.vim, "-Nu", "NONE", "-i", "NONE", "-n", "--noplugin", "-X"]
        if args.script:
            script = absolute(args.script)
            ensure(script.suffix == ".vim", "expected Vim batch file")
            disjoint(script, absolute(args.volume), absolute(args.witness), settings.directory, settings.release)
            fresh(work / "actions.vim", bounded(script, 65536))
            exe.extend(["--not-a-term", "-es", "-S", "managed.vim", "-S", "actions.vim"])
            if errors:
                exe.append("-V1")
        else:
            ensure(sys.stdin.isatty() and sys.stdout.isatty(), "Vim needs a terminal or a script")
            exe.extend(["-S", "managed.vim"])
            opts = dict(stdin=None, stdout=None, stderr=None, start_new_session=False)
        cmd = confined("vim.sb", dict(SCRATCH=work, SOCKET=endpoint), exe)
    else:
        ensure(settings.sublime and args.open, "missing editor enrollment")
        existing = subprocess.run(["/usr/bin/pgrep", "-x", "sublime_text"], cwd="/", env=BASE_ENV,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        ensure(existing.returncode == 1, "an existing editor must stay separate")
        home = work / "home"
        package = home / "Library/Application Support/Sublime Text/Packages/User"
        package.mkdir(parents=True, mode=0o700)
        for name in desktop.PLUGIN:
            dest = package / ("Default (OSX).sublime-keymap" if name.endswith(".sublime-keymap") else name)
            copy_measured(settings, dest, "sdk/sublime-managed/" + name)
        fresh(package / ".python-version", b"3.8")
        fresh(package / "Preferences.sublime-settings", encode(desktop.OPTIONS))
        fresh(package / "channel.json", encode(dict(endpoint=endpoint, key=args.open)))
        if exercise:
            fresh(package / "Exercise.py", bounded(HERE.parent.parent / "examples/l1-managed/sublime_exercise.py", 8192))
        env.update(HOME=str(home), CFFIXED_USER_HOME=str(home))
        cmd = desktop.arguments(settings, work, endpoint, exercise)
    with child(cmd, cwd=work, env=env, **opts) as process:
        yield process
        ensure(process.wait(timeout=20) == 0, "editor failed")


@contextmanager
def adapter(settings, args, base, endpoint, controls, errors):
    ensure(settings.codex and 0 < len(args.task.encode()) <= 8192, "missing Codex or invalid task")
    code = base / "adapter"
    package = code / "isolated"
    package.mkdir(mode=0o700, parents=True)
    fresh(package / "__init__.py", b"")
    for name in ("common.py", "observed.py", "model.py", "codex.py"):
        copy_measured(settings, package / name, "l1_managed/" + name)
    copy_measured(settings, code / "relay.py", "l1_managed/owner_relay.py")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-app-") as tmp:
        with launch_adapter(settings, args, code, endpoint, Path(tmp), controls, errors) as process:
            yield process


@contextmanager
def launch_adapter(settings, args, code, endpoint, temp, controls, errors):
    for name in ("tmp", "work", "profile", "home"):
        (temp / name).mkdir(mode=0o700, parents=True)
    work = temp / "work"
    token = secrets.token_hex(32)
    runner = [settings.runner, settings.weights]
    if args.file_operations:
        runner.append("--file-operations")
    launch = confined("inference.sb", dict(RUNNER=settings.runner, FRAMEWORK=settings.framework,
                                             WEIGHTS=settings.weights), runner)
    err = errors or subprocess.DEVNULL
    with child(launch, env=dict(BASE_ENV, GGML_METAL_DISABLE="1"), stderr=err) as model, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        url = f"http://127.0.0.1:{port}/{token}/v1"
        params = dict(AGENT=settings.codex, SCRATCH=temp, MODEL=f"localhost:{port}",
                      USER_PREFS=f"apple.cfprefs.{os.getuid()}v1")
        cmd = confined("codex.sb", params, [settings.codex, *codex.arguments(url)])
        env = dict(BASE_ENV, HOME=str(temp / "home"), CODEX_HOME=str(temp / "profile"),
                   TMPDIR=str(temp / "tmp"), CI="1")
        with child(cmd, cwd=work, env=env, stderr=err) as app:
            observed.verify(model, settings.runner, controls)
            observed.verify(app, settings.codex, controls)
            python = settings.paths["python_process"]
            params = dict(PYTHON=python, RUNTIME=settings.python.parents[3], MODEL=f"localhost:{port}",
                          CODE=code, SOCKET=endpoint)
            args_relay = [python, "-I", "-B", "-S", "-X", "utf8", code / "relay.py"]
            fds = (model.stdin.fileno(), model.stdout.fileno(), app.stdin.fileno(), app.stdout.fileno(),
                   listener.fileno())
            with child(confined("owner-adapter.sb", params, args_relay), pass_fds=fds, stderr=err) as process:
                observed.verify(process, python, controls)
                msg = dict(fds=fds, task=args.task, limit=args.max_calls, extended=args.file_operations,
                           socket=endpoint, port=port, token=token, work=str(work))
                process.additional = (app.pid, model.pid)
                process.scratch = temp
                process.telemetry = Wire(process)
                process.telemetry.send(msg)
                process.stdin.close()
                # No second copy of the adapter's input/output channels or
                # listener survives in the privileged launching process.
                for stream in (model.stdin, model.stdout, app.stdin, app.stdout, listener):
                    stream.close()
                yield process
                ensure(process.wait(timeout=120) == 0, "isolated Codex adapter failed")


def surrender(settings, base, extra, controls):
    """Irreversible for this single-use CLI process. The Rust owner checks
    parentage, executable identity and OS observations before client data."""
    policy = bounded(HERE / "owner-bootstrap.sb", 8192)
    from .common import sha
    ensure(sha(policy) == settings.expected["source"]["l1_managed/owner-bootstrap.sb"],
           "bootstrap profile changed")
    lib = ctypes.CDLL(None)
    error = ctypes.c_char_p()
    params = (ctypes.c_char_p * 7)(b"BOOT", os.fsencode(settings.paths["host_process"]),
                                    b"SCRATCH", os.fsencode(base), b"APP", os.fsencode(extra), None)
    if lib.sandbox_init_with_parameters(policy, ctypes.c_uint64(0), params, ctypes.byref(error)):
        lib.sandbox_free_error(error)
        raise ValueError("bootstrap could not surrender privileges")
    for item in controls:
        try:
            fd = os.open(item, os.O_RDONLY)
        except PermissionError:
            continue
        else:
            os.close(fd)
            raise ValueError("bootstrap retained owner authority")


def summary(settings, report):
    ensure(report.get("schema") == "agentcode/l1-owner/1" and report.get("build") == settings.build and
           report.get("install") == settings.install, "unexpected resource owner")
    fingerprint(report["head"])
    return report


def proposal_count(stream):
    # The relay never decides whether a request was committed. It may
    # trigger failure or supply a bounded count for operator diagnostics.
    try:
        diag = stream.receive(120)
    except (TimeoutError, EOFError, OSError):
        raise ValueError("Codex relay disconnected. Check owner-recover before continuing") from None
    if diag == {"fault": "deadline"}:
        raise ValueError("Codex relay reported a deadline. Check owner-recover before continuing")
    ensure(type(diag) is dict and diag.get("transport") == "codex-app-server"
           and type(diag.get("events")) is list and len(diag["events"]) <= 32,
           "Codex relay incomplete. Check owner-recover before continuing")
    return len(diag["events"])


def execute(settings, args, *, exercise=False, errors=None):
    cmd = command(settings, args)
    settings.recheck()
    if args.operation not in CLIENTS:
        run = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=errors or subprocess.DEVNULL, timeout=900, cwd="/", env=BASE_ENV)
        ensure(run.returncode == 0, "owner refused " + args.operation)
        return summary(settings, parse(run.stdout))
    role = CLIENTS[args.operation]
    controls = (absolute(args.volume) / "origin", absolute(args.volume) / args.expect_head,
                absolute(args.witness) / "slot-0000", settings.certificate,
                settings.release / "manifest.json", settings.release / "agents-lean")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-peer-") as tmp:
        base = Path(tmp)
        addr = str(base / "private.sock")
        cmd.extend(["--socket", addr, "--role", role, "--timeout-secs", "300"])
        with child(cmd, stderr=errors or subprocess.DEVNULL) as owner:
            control = Wire(owner)
            ensure(control.receive(600) == {"event": "listening"}, "owner not listening")
            client = (adapter(settings, args, base, addr, controls, errors) if role == "adapter"
                      else editor(settings, args, base, addr, exercise, errors))
            with client as process:
                handoff = [process.pid, *getattr(process, "additional", ())]
                surrender(settings, base, getattr(process, "scratch", base), controls)
                control.send(handoff)
                owner.stdin.close()
                try:
                    report = summary(settings, control.receive(86400))
                except (TimeoutError, EOFError, OSError):
                    raise ValueError("No owner confirmation. Check owner-recover before continuing") from None
                ensure(owner.wait(timeout=5) == 0, "unconfirmed owner outcome")
                if role == "adapter":
                    report["client"]["proposals"] = proposal_count(process.telemetry)
                    report["client"]["transport"] = "codex-app-server"
    return report

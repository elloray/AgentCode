"""Sublime Text 4200 in a separate disposable profile.

The editor and plugin see a virtual buffer. Document actions go over a
private Unix socket. Neither process inherits the owner's terminal or pipes.
"""
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from . import editor, observed
from .common import BASE_ENV, HERE, child, confined, digest, encode, ensure, measure, regular
from .storage import bounded, fresh

SDK = HERE.parent.parent / "sdk/sublime-managed"
PLUGIN = ("AgentCode.py", "AgentCode.sublime-commands", "Main.sublime-menu", "Save.sublime-keymap")
BUNDLE = Path("/Applications/Sublime Text.app")
OPTIONS = {"update_check": False, "hot_exit": False, "remember_open_files": False, "index_files": False,
           "hardware_acceleration": "none", "save_on_focus_lost": False, "disable_plugin_host_3.3": True,
           "detect_indentation": False, "auto_complete": False, "show_encoding": True}


def verify_app(bundle):
    ensure(bundle == BUNDLE, "unreviewed editor location")
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", bundle], env=BASE_ENV, cwd="/",
                   check=True, timeout=30, stdin=subprocess.DEVNULL, capture_output=True)
    plist = bundle / "Contents/Info.plist"
    for field, value in (("CFBundleIdentifier", b"com.sublimetext.4"), ("CFBundleVersion", b"4200")):
        actual = subprocess.check_output(["/usr/bin/plutil", "-extract", field, "raw", "-o", "-", plist],
                                         cwd="/", env=BASE_ENV, stdin=subprocess.DEVNULL, timeout=15)
        ensure(actual.strip() == value, "unsupported Sublime Text build")
    lib = bundle / "Contents/MacOS/Lib"
    return digest([measure(plist), measure(lib / "python3.8.zip"), measure(Path("/bin/sh"))])


def arguments(settings, work, endpoint, exercise):
    flags = dict(APP=settings.sublime, HELPER=settings.plugin_host, BUNDLE=BUNDLE, SCRATCH=work, SOCKET=endpoint)
    app = [settings.sublime, "--new-window"]
    if exercise:
        app.append("--background")
    cmd = confined("sublime.sb", flags, app)
    # The short-lived trusted shell expands only its own pid, then execs
    # sandbox-exec in place. All external strings are separate argv values.
    options = []
    channels = [k + "-" + v for k in ("send", "recv", "arecv", "asend") for v in ("3.3", "3.8")]
    for var, key in zip("ABCDEFGH", channels, strict=True):
        options.append(f'-D "{var}=/$$:subl_{key}"')
        options.extend(f'-D "{var}{rw}=$$:subl_{key}:{rw}"' for rw in "rw")
    script = 'exec /usr/bin/sandbox-exec ' + " ".join(options) + ' "$@"'
    return ["/bin/sh", "-c", script, "managed-sublime", *cmd[1:]]


class Peer:
    """An OS-authenticated child of exactly the enrolled editor instance."""
    def __init__(self, process, conn):
        self.editor = process
        self.pid = conn.getsockopt(0, 2)

    def poll(self):
        if self.editor.poll() is not None or not observed.direct_child(self.pid, self.editor.pid):
            return 1
        return None


def run(settings, controls, connection, first, *, exercise=False, errors=None):
    ensure(settings.sublime and first in connection.keys, "unknown editor or document")
    running = subprocess.run(["/usr/bin/pgrep", "-x", "sublime_text"], cwd="/", env=BASE_ENV,
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    ensure(running.returncode == 1, "an existing Sublime Text instance must stay separate")
    settings.recheck()
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-gui-") as tmp, \
            socket.socket(socket.AF_UNIX) as server, socket.socket() as canary:
        base = Path(tmp)
        work = base / "scratch"
        home = work / "home"
        package = home / "Library/Application Support/Sublime Text/Packages/User"
        package.mkdir(parents=True, mode=0o700)
        endpoint = str(base / "managed.sock")
        server.bind(endpoint)
        os.chmod(endpoint, 0o600)
        server.listen(1)
        server.settimeout(20)
        canary.bind(("127.0.0.1", 0))
        canary.listen(1)
        canary.setblocking(False)
        for name in PLUGIN:
            dest = package / ("Default (OSX).sublime-keymap" if name.endswith(".sublime-keymap") else name)
            fresh(dest, regular(SDK / name).read_bytes())
            ensure(measure(dest) == settings.expected["source"]["sdk/sublime-managed/" + name],
                   "editor adapter changed")
        fresh(package / ".python-version", b"3.8")
        fresh(package / "Preferences.sublime-settings", encode(OPTIONS))
        fresh(package / "channel.json", encode(dict(endpoint=endpoint, key=first)))
        if exercise:
            # Only the acceptance driver selects this synthetic UI exercise.
            sample = HERE.parent.parent / "examples/l1-managed/sublime_exercise.py"
            fresh(package / "Exercise.py", bounded(sample, 8192))
        args = arguments(settings, work, endpoint, exercise)
        env = dict(BASE_ENV, HOME=str(home), CFFIXED_USER_HOME=str(home), TMPDIR=str(work))
        with child(args, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=errors or subprocess.DEVNULL) as process:
            observed.verify(process, settings.sublime, controls.values(), gui=True)
            conn, _ = server.accept()
            with conn:
                server.close()
                peer = Peer(process, conn)
                result = editor.handle(settings, peer, conn, canary, controls, connection, gui=True)
            ensure(process.wait(timeout=15) == 0, "Sublime Text exited unsuccessfully")
            if exercise and (package / "failure.json").exists():
                info = bounded(package / "failure.json", 128).decode("ascii")
                raise ValueError(f"Sublime exercise failed {info}")
            return dict(result, build=4200, helper="plugin_host-3.8")

"""Local installation certificate. The independent pin is an operator input."""
from pathlib import Path
import os
import platform
import subprocess
import sys
import tempfile

import l1_deploy

from .checking import interpreter
from .desktop import verify_app
from .common import BASE_ENV, HERE, SANDBOX, digest, encode, ensure, measure, parse, regular
from .engine import decision
from .storage import POLICY, absolute, bounded, disjoint, fingerprint, fresh, newdir, private

WEIGHTS = "aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223"
FRAMEWORK = "e5bf3a4dd3f6bd98c06f2da9c2b34d9aa4ff2b90b0f1b07e08b935394463a099"
HEADERS = "2aec9850e61631206c7fa7806dec8603b2835a811f1604f41d2ccde7825f33be"
PERMISSIONS = HERE / "permissions.json"
EGRESS = "local-responses-only/v1/no-cloud/no-credentials/no-remote-publish"
FORMAT = "AgentCode/L1.16/managed/1"


def system(*args):
    return subprocess.check_output(args, cwd="/", env=BASE_ENV, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=30, text=True).strip()


def validate_framework(framework):
    version = framework / "Versions/A"
    ensure((framework / "Versions/Current").resolve(strict=True) == version
           and (framework / "llama").resolve(strict=True) == version / "llama"
           and measure(version / "llama") == FRAMEWORK, "inference library changed")
    headers = {p.name: measure(p) for p in (version / "Headers").iterdir()}
    ensure(digest(headers) == HEADERS, "inference headers changed")


def compiler(directory, framework):
    output = directory / "inference"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-cc-") as tmp:
        args = ["/usr/bin/clang++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", framework / "Versions/A/Headers", "-F", framework.parent, "-framework", "llama",
                "-Wl,-rpath," + str(framework.parent), HERE / "inference.cpp", "-o", output]
        subprocess.run(args, cwd=tmp, env=dict(BASE_ENV, TMPDIR=tmp, HOME=tmp),
                       stdin=subprocess.DEVNULL, timeout=120, check=True)
    regular(output).chmod(0o500)
    libraries = system("/usr/bin/otool", "-L", str(output)).splitlines()[1:]
    ensure([line.strip().split()[0] for line in libraries] == [
        "@rpath/llama.framework/Versions/Current/llama", "/usr/lib/libc++.1.dylib",
        "/usr/lib/libSystem.B.dylib"], "unexpected inference linkage")


def tools(options, directory):
    manifest = parse(bounded(Path(options["release"]) / "manifest.json"))
    python = Path(manifest["python"])
    paths = dict(python=python, python_process=interpreter(python), git=Path(manifest["git"]),
                 vim=Path("/usr/bin/vim"), sandbox=Path(SANDBOX),
                 clangd=Path(system("/usr/bin/xcrun", "--find", "clangd")).resolve(),
                 host_python=Path(sys.executable).resolve())
    # A framework installation can exec a different program from bin/python.
    # Measure that live image as well as the launcher.
    import ctypes
    buf = ctypes.create_string_buffer(4096)
    ensure(ctypes.CDLL(None).proc_pidpath(os.getpid(), buf, len(buf)) > 0, "missing bootstrap image")
    paths["host_process"] = Path(os.fsdecode(buf.value))
    if options["sublime"]:
        base = Path(options["sublime"]) / "Contents/MacOS"
        paths.update(sublime=base / "sublime_text", plugin_host=base / "plugin_host-3.8")
    if options["codex"]:
        paths.update(codex=Path(options["codex"]), runner=directory / "inference",
                     weights=Path(options["weights"]), framework=Path(options["framework"]) / "Versions/A/llama")
    return paths


def components(paths, *, model=True):
    return {key: measure(path) for key, path in paths.items() if model or key != "weights"}


def inventory(options, directory, source, paths):
    files = components(paths)
    if options["codex"]:
        validate_framework(Path(options["framework"]))
        ensure(files["weights"] == WEIGHTS and files["framework"] == FRAMEWORK, "unapproved inference inputs")
    gui = verify_app(Path(options["sublime"])) if options["sublime"] else None
    editors = digest([files["vim"], files.get("sublime"), files.get("plugin_host"), gui])
    system_info = [platform.machine(), system("/usr/bin/sw_vers", "-buildVersion"), sys.version]
    tools_pin = digest({n: files[n] for n in ("python", "python_process", "git", "host_python", "clangd")})
    dependencies = digest([system_info, "isolated-stdlib-only", "clangd-fallback-no-includes", tools_pin])
    manifest = parse(bounded(Path(options["release"]) / "manifest.json"))
    pins = [POLICY, options["build"], digest(source),
            manifest["files"]["agents-lean"], manifest["files"]["agent-guard-kernel"],
            editors, files["clangd"], digest([files.get("framework"), files.get("weights")]),
            digest([files.get("runner"), files.get("codex")]),
            digest([files["sandbox"], {k: v for k, v in source.items() if k.endswith(".sb")}]),
            digest([source["l1_managed/case.py"], source["l1_managed/checking.py"]]),
            measure(PERMISSIONS), tools_pin, digest(system_info), digest(EGRESS)]
    return dict(schema=FORMAT, root=private(directory), paths={n: str(p) for n, p in paths.items()},
                options=options, source=source, components=files, platform=system_info, pins=pins,
                toolchain=tools_pin, dependencies=dependencies)


def enroll(args, source):
    ensure(sys.platform == "darwin", "managed mode requires macOS")
    directory, release = absolute(args.installation), absolute(args.release)
    disjoint(directory, release, HERE.parent.parent)
    build = fingerprint(args.expect_build)
    l1_deploy.verify(release, build)
    options = dict(release=str(release), build=build, codex=None, framework=None, weights=None, sublime=None)
    if args.sublime:
        bundle = absolute(args.sublime)
        disjoint(directory, bundle)
        verify_app(bundle)
        options.update(sublime=str(bundle))
    if args.codex or args.framework or args.weights:
        ensure(args.codex and args.framework and args.weights, "Codex needs a local model and framework")
        binary, framework, weights = map(absolute, (args.codex, args.framework, args.weights))
        disjoint(directory, framework, weights, binary)
        validate_framework(framework)
        ensure(measure(weights) == WEIGHTS, "unapproved shared model")
        system("/usr/bin/codesign", "--verify", "--strict", regular(binary))
        options.update(codex=str(binary), framework=str(framework), weights=str(weights))
    newdir(directory)
    if options["codex"]:
        compiler(directory, framework)
    paths = tools(options, directory)
    certificate = inventory(options, directory, source, paths)
    fresh(directory / "installation.json", encode(certificate))
    pin = digest(certificate)
    settings = Settings(directory, pin, source)
    return dict(install=pin, build=settings.build, codex=bool(settings.codex),
                sublime=bool(settings.sublime), mode="private-local")


class Settings:
    def __init__(self, directory, pin, source):
        self.directory = absolute(directory)
        self.install = fingerprint(pin)
        private(self.directory)
        self.certificate = self.directory / "installation.json"
        ensure(measure(self.certificate) == pin, "independent installation pin mismatch")
        expected = parse(bounded(self.certificate))
        ensure(expected["schema"] == FORMAT and source == expected["source"], "unreviewed host changes")
        options = expected["options"]
        self.policy = POLICY
        self.build = options["build"]
        self.release = absolute(options["release"])
        l1_deploy.verify(self.release, self.build)
        paths = tools(options, self.directory)
        seen = inventory(options, self.directory, source, paths)
        ensure(expected == seen, "component measurement mismatch")
        self.vim, self.python, self.clangd, self.git = (paths[k] for k in ("vim", "python", "clangd", "git"))
        self.toolchain, self.dependencies = seen["toolchain"], seen["dependencies"]
        self.sublime, self.plugin_host = paths.get("sublime"), paths.get("plugin_host")
        self.codex = paths.get("codex")
        if self.codex:
            self.framework = Path(options["framework"])
            self.runner, self.weights = paths["runner"], paths["weights"]
        self.expected, self.paths = expected, paths
        self.observed_pins = tuple(seen["pins"])
        self.check_permissions(seen["pins"])

    def check_permissions(self, observed):
        topology = parse(bounded(PERMISSIONS))
        cmd = [self.release / "agents-lean", "l1", "check-topology", "--expect-build", self.build,
               "--manifest", PERMISSIONS]
        result = parse(subprocess.check_output(cmd, cwd="/", env=BASE_ENV, stdin=subprocess.DEVNULL,
                                               stderr=subprocess.DEVNULL, timeout=30))
        ensure(result["confined"] is True and not result["violations"], "Rust authority check failed")
        ensure(decision(self, "mount", [self.expected["pins"], observed, topology]) is True,
               "Lean authority check failed")

    def recheck(self):
        # Weights are loaded once, before the client starts. Only the local
        # model process can read them. It is an untrusted proposer.
        expected = self.expected
        ensure(measure(self.certificate) == self.install and private(self.directory) == expected["root"],
               "installation changed")
        for path, pin in expected["source"].items():
            base = HERE.parent.parent if path.startswith("sdk/") else HERE.parent
            ensure(measure(base / path) == pin, "host sources changed")
        if self.codex:
            validate_framework(self.framework)
        ensure(all(expected["components"][k] == pin for k, pin in components(self.paths, model=False).items()),
               "tool changed")
        ensure(measure(self.release / "manifest.json") == self.build
               and measure(self.release / "agents-lean") == expected["pins"][3]
               and measure(self.release / "agent-guard-kernel") == expected["pins"][4], "release changed")

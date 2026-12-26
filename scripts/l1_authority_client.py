#!/usr/bin/env python3
"""Use already measured managed clients as proposers over a private external-authority pipe."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python3 -I -S -B")
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import l1_workspace


class Connection:
    """A data-only adapter. No ability to ask the service for a role or publication."""
    def __init__(self, process, package):
        self.shared = package.common
        self.pipe = self.shared.Wire(process)
        ready = self.pipe.receive(60)
        self.shared.shape(ready, "event", "revision", "files")
        self.shared.ensure(ready["event"] == "ready" and self.shared.natural(ready["revision"], 1024),
                           "not ready")
        package.storage.inventory(ready["files"])
        self.keys = ready["files"]
        self.revision = ready["revision"]
        self.transcript = []

    def exchange(self, raw):
        packet = self.shared.parse(raw)
        self.pipe.write(raw.encode() + b"\n")
        answer = self.pipe.line(180)
        reply = self.shared.parse(answer)
        self.shared.shape(reply, "id", "ok", "revision", "stopped", "result")
        self.shared.ensure(packet["id"] == reply["id"] and self.shared.natural(reply["revision"], 1024)
                           and reply["revision"] >= self.revision, "unexpected response")
        self.transcript.append(dict(request=self.shared.sha(raw.encode()), reply=self.shared.sha(answer)))
        self.revision = reply["revision"]
        return reply


@contextmanager
def connect(args, package):
    shared = package.common
    package.storage.fingerprint(args.expect_build)
    package.storage.fingerprint(args.expect_origin)
    shared.ensure(args.grade == "authority-local", "unsupported profile")
    cmd = [sys.executable, "-I", "-S", "-B", SCRIPTS / "l1_authority.py", "serve",
           "--grade", args.grade, "--release", package.storage.absolute(args.release),
           "--expect-build", args.expect_build, "--home", package.storage.absolute(args.home),
           "--expect-origin", args.expect_origin, "--expect-epoch", str(args.expect_epoch)]
    if args.floor:
        cmd.extend(["--floor", package.storage.fingerprint(args.floor)])
    with shared.child(cmd) as proc:
        yield Connection(proc, package)
        proc.stdin.close()
        shared.ensure(proc.wait(timeout=30) == 0, "session unknown")


def control_paths(args, pkg):
    # Existing confined clients cannot open these protected control files.
    controls = {"release": pkg.storage.absolute(args.release) / "release.json",
                "registration": pkg.storage.absolute(args.home) / "origin"}
    registration = pkg.storage.pinned(controls["registration"], args.expect_origin)
    roots = [pkg.storage.absolute(p) for p, _ in registration["roots"]]
    pkg.common.ensure(len(roots) == 5 and roots[0] == controls["registration"].parent
                      and registration["build"] == args.expect_build, "wrong authority")
    # serve commits the opening event before the editor or model starts.
    for role, directory in zip(("voteA", "voteB", "registry"), roots[1:4], strict=True):
        controls[role] = directory / ("0000.admin" if (directory / "0000.admin").exists() else "0000.row")
    controls["receiver"] = roots[4] / "refs/heads/main"
    return controls, roots


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("operation", choices=("codex", "vim", "sublime"))
    parser.add_argument("--grade", required=True, choices=["authority-local"])
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--expect-install", required=True)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--expect-build", required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--expect-origin", required=True)
    parser.add_argument("--expect-epoch", type=int, required=True)
    parser.add_argument("--floor")
    parser.add_argument("--open")
    parser.add_argument("--script", type=Path)
    parser.add_argument("--task")
    parser.add_argument("--max-calls", type=int, choices=range(1, 33), default=8)
    parser.add_argument("--file-operations", action="store_true")
    args = parser.parse_args()
    sources, pkg = l1_workspace.load(args)
    settings = pkg.installation.Settings(args.installation, args.expect_install, sources)
    settings.recheck()
    controls, roots = control_paths(args, pkg)
    if args.script:
        pkg.common.ensure(args.operation == "vim" and args.script.suffix == ".vim", "expected Vim script")
        script = pkg.storage.absolute(args.script)
        for directory in (args.release, args.installation, *roots):
            pkg.storage.disjoint(script, pkg.storage.absolute(directory))
        pkg.common.ensure(pkg.common.regular(script).stat().st_size <= 65536, "oversized batch")
    with connect(args, pkg) as conn:
        if args.operation == "codex":
            pkg.common.ensure(settings.codex and args.task, "missing enrolled model or task")
            result = pkg.codex.run(settings, args.task, args.max_calls, controls, conn,
                                   file_operations=args.file_operations)
        elif args.operation == "vim":
            result = pkg.editor.run(settings, controls, conn, args.open, args.script)
        else:
            result = pkg.desktop.run(settings, controls, conn, args.open)
    settings.recheck()
    print(pkg.common.compact(dict(grade=args.grade, client=result, authoritative=False,
                                  transcript=conn.transcript)))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except Exception:
        print("Client disconnected. Check the operator's read-only inspect command.", file=sys.stderr)
        raise SystemExit(3) from None

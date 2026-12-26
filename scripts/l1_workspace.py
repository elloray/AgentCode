#!/usr/bin/env python3
"""Operator entry point for the macOS L1 managed workspace.

Run with python3 -I -S -B. The operator owns this bootstrap, Python, the
independently retained pins and the deployment directories. No guest
supplies a manifest, an authority path or a role on its data channel.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types

SCRIPTS = Path(__file__).resolve().parent
MODULES = ("common", "storage", "observed", "language", "model", "codex", "editor", "desktop",
           "checking", "engine",
           "publication", "vault", "installation", "owner")


def read(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.resolve(strict=True) != path:
        raise ValueError("untrusted source path")
    data = path.read_bytes()
    if len(data) > 1024 * 1024:
        raise ValueError("oversized host input")
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    base = SCRIPTS / "l1_managed"
    paths = [SCRIPTS / "l1_deploy.py", SCRIPTS / "l1_workspace.py"]
    paths.extend(sorted(p for p in base.rglob("*") if not p.is_dir() and "__pycache__" not in p.parts))
    files = {p.relative_to(SCRIPTS).as_posix(): read(p) for p in paths}
    for key in ("sdk/vscode-managed/package.json", "sdk/vscode-managed/extension.cjs",
                "sdk/sublime-managed/AgentCode.py", "sdk/sublime-managed/AgentCode.sublime-commands",
                "sdk/sublime-managed/Save.sublime-keymap", "sdk/sublime-managed/Main.sublime-menu"):
        files[key] = read(SCRIPTS.parent / key)
    return files


def load(args):
    # Execute only the exact bytes that were measured. Never import cached
    # bytecode or resolve a package from a client working directory.
    files = sources()
    pins = {k: sha(data) for k, data in files.items()}
    if args.operation != "enroll":
        raw = read(args.installation.absolute() / "installation.json")
        if sha(raw) != args.expect_install or json.loads(raw)["source"] != pins:
            raise ValueError("installation or host source changed")
    package = types.ModuleType("l1_managed")
    package.__path__ = []
    package.__package__ = package.__name__
    sys.modules[package.__name__] = package
    for name in ("l1_deploy", *MODULES):
        path = "l1_deploy.py" if name == "l1_deploy" else f"l1_managed/{name}.py"
        dotted = path[:-3].replace("/", ".")
        module = types.ModuleType(dotted)
        module.__file__ = str(SCRIPTS / path)
        module.__package__ = dotted.rpartition(".")[0]
        sys.modules[dotted] = module
        if "." in dotted:
            setattr(package, name, module)
        exec(compile(files[path], module.__file__, "exec"), module.__dict__)
    return pins, package


OWNER_COMMANDS = ("owner-init", "owner-status", "owner-audit", "owner-attest", "owner-recover", "owner-vim",
                  "owner-sublime", "owner-codex", "owner-export", "owner-prepare", "owner-publish",
                  "owner-reconcile")


def owner_arguments(sub, name):
    sub.add_argument("--volume", type=Path, required=True)
    sub.add_argument("--witness", type=Path, required=True)
    sub.add_argument("--domain", required=True, choices=("local", "split-volume"),
                     help="Explicit deployment class. Same-UID macOS with a separate witness directory or volume.")
    if name == "owner-init":
        sub.add_argument("--source", type=Path, required=True)
        sub.add_argument("--definition", type=Path, required=True)
        return
    sub.add_argument("--expect-head", required=True)
    if name == "owner-vim":
        sub.add_argument("--open")
        sub.add_argument("--script", type=Path)
    elif name == "owner-sublime":
        sub.add_argument("--open", required=True)
    elif name == "owner-codex":
        sub.add_argument("--task", required=True)
        sub.add_argument("--max-calls", type=int, default=8, choices=range(1, 33))
        sub.add_argument("--file-operations", action="store_true")
    elif name == "owner-export":
        sub.add_argument("--dest", type=Path, required=True)
    elif name in ("owner-prepare", "owner-publish", "owner-reconcile"):
        sub.add_argument("--receiver", type=Path, required=True)
        if name == "owner-prepare":
            sub.add_argument("--ttl", type=int, default=300)
        else:
            sub.add_argument("--candidate", required=True, help="Independent operator approval digest")


def parser():
    top = argparse.ArgumentParser(description=__doc__)
    modes = top.add_subparsers(dest="operation", required=True)
    for name in ("enroll", "verify-install", "init", "status", "codex", "vim", "sublime", "recover",
                 "prepare-local", "publish-local", "audit", "export", *OWNER_COMMANDS):
        sub = modes.add_parser(name)
        sub.add_argument("--installation", type=Path, required=True)
        if name == "enroll":
            sub.add_argument("--release", required=True, type=Path)
            sub.add_argument("--expect-build", required=True)
            for flag in ("codex", "weights", "framework", "sublime"):
                sub.add_argument("--" + flag, type=Path)
            continue
        sub.add_argument("--expect-install", required=True)
        if name in OWNER_COMMANDS:
            owner_arguments(sub, name)
            continue
        if name == "verify-install":
            continue
        sub.add_argument("--volume", type=Path, required=True)
        sub.add_argument("--control", type=Path, required=True)
        if name == "init":
            sub.add_argument("--source", type=Path, required=True)
            sub.add_argument("--definition", type=Path, required=True)
            continue
        sub.add_argument("--expect-head", required=True)
        if name in ("vim", "sublime", "codex"):
            sub.add_argument("--checkpoints", type=Path,
                             help="New independent operator file for each committed head")
        if name == "vim":
            sub.add_argument("--open", metavar="KEY")
            sub.add_argument("--script", type=Path, help="Local batch input for the isolated editor")
        elif name == "sublime":
            sub.add_argument("--open", required=True, metavar="KEY")
        elif name == "codex":
            sub.add_argument("--task", required=True)
            sub.add_argument("--max-calls", type=int, default=8, choices=range(1, 33))
            sub.add_argument("--file-operations", action="store_true",
                             help="Enable proposals for create, delete, rename and atomic batches")
        elif name == "prepare-local":
            sub.add_argument("--ttl", type=int, default=300)
        elif name == "publish-local":
            sub.add_argument("--approve", required=True, help="Independently reviewed candidate digest")
        elif name == "export":
            sub.add_argument("--dest", type=Path, required=True)
    return top


def execute(args):
    source, host = load(args)
    op = args.operation
    if op == "enroll":
        return host.installation.enroll(args, source)
    settings = host.installation.Settings(args.installation, args.expect_install, source)
    if op in OWNER_COMMANDS:
        return host.owner.execute(settings, args)
    if op == "verify-install":
        return dict(install=settings.install, build=settings.build, authority="checked",
                    codex=bool(settings.codex), sublime=bool(settings.sublime))
    vault = host.vault.Vault(settings, args.volume, args.control)
    if op == "init":
        return vault.initialize(args.source, args.definition)
    with host.storage.locked(vault.volume, vault.control):
        if op == "recover":
            return vault.recover(args.expect_head)
        vault.load(args.expect_head)
        if op == "status":
            return vault.summary()
        if op == "prepare-local":
            return host.publication.prepare(vault, args.ttl)
        if op == "publish-local":
            return host.publication.publish(vault, args.approve)
        if op == "audit":
            return vault.audit()
        if op == "export":
            host.common.ensure(vault.state["stopped"], "export requires a tested seal")
            dest = host.storage.absolute(args.dest)
            host.storage.disjoint(dest, vault.volume, vault.control, settings.directory, settings.release)
            host.storage.build_tree(dest, vault.objects)
            return vault.summary()
        if op == "codex":
            host.common.ensure(settings.codex, "no enrolled Codex installation")
        if op == "sublime":
            host.common.ensure(settings.sublime, "no enrolled Sublime Text")
        if args.checkpoints:
            path = host.storage.absolute(args.checkpoints)
            host.storage.disjoint(path, vault.volume, vault.control, settings.directory, settings.release)
            host.storage.fresh(path, b"", mode=0o600)

            def record(head):
                with host.common.regular(path).open("ab") as stream:
                    stream.write(head.encode("ascii") + b"\n")
                    stream.flush()
                    os.fsync(stream.fileno())

            vault.report = record
        with vault.connection() as conn:
            if op == "codex":
                evidence = host.codex.run(settings, args.task, args.max_calls, vault.controls(), conn,
                                          file_operations=args.file_operations)
            elif op == "sublime":
                evidence = host.desktop.run(settings, vault.controls(), conn, args.open)
            else:
                script = None if not args.script else host.storage.absolute(args.script)
                if script is not None:
                    host.common.ensure(script.suffix == ".vim", "expected Vim batch file")
                    host.storage.disjoint(script, vault.volume, vault.control, settings.directory, settings.release)
                evidence = host.editor.run(settings, vault.controls(), conn, args.open, script)
        return dict(**vault.summary(), client=evidence)


def main():
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise SystemExit("use python3 -I -S -B scripts/l1_workspace.py")
    os.umask(0o077)
    args = parser().parse_args()
    try:
        result = execute(args)
    except (ValueError, KeyError, TypeError, RecursionError, EOFError, OSError, subprocess.SubprocessError) as error:
        # Never echo task contents, child stderr, credentials or arbitrary paths.
        why = str(error) if type(error) is ValueError else type(error).__name__
        print("L1 refused " + json.dumps(why[:180], ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

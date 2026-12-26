#!/usr/bin/env python3
"""Trusted operator launcher. Only serve's stdin and stdout are client-facing."""
import argparse
import hashlib
import json
import os
import stat
import types
from pathlib import Path
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python3 -I -S -B")
GRADE = "authority-local"
MODULES = ("l1_managed.common", "l1_managed.storage", "l1_external.channel", "l1_external.selector",
           "l1_external.bundle", "l1_external.proposal", "l1_external.journal",
           "l1_external.receiver", "l1_external.guard", "l1_external.service")


def read(path, expected=None):
    info = path.lstat()
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path
            and info.st_size <= 1024 * 1024):
        raise ValueError("unrecognized bootstrap file")
    data = path.read_bytes()
    if expected is not None and hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("unexpected bootstrap digest")
    return data


def load(args):
    # This file and Python are the operator's initial trust roots. Do not
    # import from the working directory, adjacent pyc files or a guest path.
    launcher = Path(__file__).resolve()
    pins = None
    if args.op == "build":
        base = launcher.parent
    else:
        directory = args.release.absolute()
        manifest = json.loads(read(directory / "release.json", args.expect_build))
        if manifest["grade"] != GRADE or args.grade != GRADE:
            raise ValueError("wrong grade")
        pins = manifest["files"]
        read(launcher, pins["driver/l1_authority.py"])
        base = directory / "driver"
    files = {}
    modules = (*MODULES, "verify_l1") if pins is None else MODULES
    for name in modules:
        key = name.replace(".", "/") + ".py"
        blob = read(base / key, None if pins is None else pins["driver/" + key])
        files[name] = (base / key, blob)
    for name in ("l1_managed", "l1_external"):
        package = types.ModuleType(name)
        package.__path__ = []
        package.__package__ = name
        sys.modules[name] = package
    for name, (path, blob) in files.items():
        module = types.ModuleType(name)
        module.__file__ = str(path)
        module.__package__ = name.rpartition(".")[0]
        sys.modules[name] = module
        if module.__package__:
            setattr(sys.modules[module.__package__], name.split(".")[-1], module)
        exec(compile(blob, str(path), "exec"), module.__dict__)


def command():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="op", required=True)
    for name in ("build", "preflight", "enroll", "inspect", "serve", "rotate", "review", "approve", "publish"):
        p = sub.add_parser(name, allow_abbrev=False)
        p.add_argument("--grade", required=True, choices=[GRADE])
        if name == "build":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--proof-dir", type=Path, required=True)
            continue
        p.add_argument("--release", type=Path, required=True)
        p.add_argument("--expect-build", required=True)
        if name == "preflight":
            continue
        p.add_argument("--home", type=Path, required=True)
        if name == "enroll":
            p.add_argument("--project", type=Path, required=True)
            p.add_argument("--spec", type=Path, required=True)
            p.add_argument("--expect-spec", required=True)
            for dst in ("left", "right", "receiver"):
                p.add_argument("--" + dst, type=Path)
            continue
        p.add_argument("--expect-origin", required=True)
        p.add_argument("--floor", help="previously retained journal head")
        if name in ("rotate", "serve", "review"):
            p.add_argument("--expect-epoch", type=int, required=True)
        if name == "rotate":
            p.add_argument("--state", choices=["enabled", "revoked"], required=True)
        if name == "inspect":
            p.add_argument("--challenge", required=True)
        if name == "review":
            p.add_argument("--ttl", type=int, required=True)
        if name == "approve":
            p.add_argument("--expect-review", required=True)
        if name == "publish":
            p.add_argument("--expect-approval", required=True)
    return parser.parse_args()


def run(args):
    from l1_external.bundle import Release, build, check_grade
    from l1_external.journal import Registry, enroll
    from l1_external.receiver import Receiver
    from l1_external.service import inspect, serve
    from l1_managed.common import ensure
    from l1_managed.storage import absolute, pinned

    check_grade(args.grade)
    if args.op == "build":
        return build(args.out, args.proof_dir)
    release = Release(args.release, args.expect_build, args.grade)
    if args.op == "preflight":
        return release.status()
    if args.op == "enroll":
        spec = pinned(absolute(args.spec), args.expect_spec)
        origin = enroll(release, args.home, args.project, spec, [args.left, args.right, args.receiver])
        return dict(origin=origin, epoch=0, floor=origin)
    log = Registry(release, args.home, args.expect_origin)
    if args.op == "serve":
        from l1_external.guard import handoff
        with handoff(log):
            return serve(log, args.expect_epoch, args.floor)
    with log.transaction(floor=args.floor):
        if args.op == "inspect":
            return inspect(log, args.challenge)
        if args.op == "rotate":
            log.append("rotate", [args.expect_epoch, args.state == "enabled"])
            result = dict(epoch=log.state.epoch, enabled=log.state.enabled)
        elif args.op == "review":
            ensure(log.state.epoch == args.expect_epoch, "stale review")
            result = Receiver(log).review(args.ttl)
        elif args.op == "approve":
            result = Receiver(log).approve(args.expect_review)
        elif args.op == "publish":
            result = Receiver(log).publish(args.expect_approval)
        else:
            raise ValueError("unrecognized operation")
        return dict(floor=log.state.tip, **result)


if __name__ == "__main__":
    os.umask(0o077)
    args = command()
    unknown = ()
    try:
        load(args)
        from l1_external.bundle import LIMITS
        from l1_external.journal import Unknown
        from l1_managed.common import compact

        unknown = (Unknown,)
        answer = run(args)
        if answer is not None:
            print(compact({**answer, "grade": GRADE, "guarantees": LIMITS}), flush=True)
    except Exception as error:
        # Never reflect raw input, paths, observations or diagnostics to the peer.
        uncertain = isinstance(error, unknown) or args.op in ("inspect", "serve")
        print(json.dumps(dict(result="unknown" if uncertain else "refused", grade=GRADE)),
              file=sys.stderr, flush=True)
        raise SystemExit(3 if uncertain else 2) from None

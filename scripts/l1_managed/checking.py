"""A test result is the host's comparison, never a guest's claim or stdout."""
import os
from pathlib import Path
import re
import subprocess
import time

from . import observed
from .common import HERE, Wire, child, confined, digest, encode, ensure, parse, shape
from .language import diagnostics
from .storage import VACANT, bounded, fingerprint


def suite(cases, keys):
    ensure(type(cases) is list and 1 <= len(cases) <= 64, "empty or oversized test suite")
    for item in cases:
        key, kind = item["key"], item["kind"]
        ensure(key in keys, "test outside the workspace")
        if kind == "python":
            shape(item, "kind", "key", "function", "args", "expected")
            ensure(key.endswith(".py") and re.fullmatch(r"[a-zA-Z][a-zA-Z_0-9]{0,80}", item["function"])
                   and type(item["args"]) is list and len(encode(item)) <= 8192, "invalid Python case")
        elif kind == "clangd":
            shape(item, "kind", "key")
            ensure(Path(key).suffix in (".c", ".cpp", ".h", ".hpp"), "invalid clangd case")
        elif kind == "text":
            shape(item, "kind", "key", "expected")
            ensure(item["expected"] is None or (type(item["expected"]) is str and item["expected"] != VACANT),
                   "invalid text case")
        else:
            raise ValueError("unapproved test kind")
    # Equivalent checks cannot fill a test count.
    ensure(len({digest(c) for c in cases}) == len(cases), "duplicate test case")


def interpreter(python):
    # The Xcode bin/python shim normally spawns the following binary. Pin
    # and execute the real interpreter directly without granting child spawn.
    return python.parent.parent / "Resources/Python.app/Contents/MacOS/Python"


def evaluate(python, text, function, args, errors=None):
    exe = interpreter(python)
    cmd = confined("test.sb", dict(PYTHON=exe, RUNTIME=python.parent.parent.parent.parent),
                   [exe, "-I", "-B", "-S", "-X", "utf8", "-c", bounded(HERE / "case.py").decode()])
    with child(cmd, **({"stderr": errors} if errors else {})) as process:
        wire = Wire(process)
        observed.verify(process, exe)
        wire.write(encode([text, function, args]), 3)
        process.stdin.close()
        return parse(observed.case_output(process, wire))


def run(settings, objects, cases):
    data = {item["key"]: item["text"] for item in objects}
    suite(cases, data)
    passed = []
    end = time.monotonic() + 40
    for index, item in enumerate(cases):
        if time.monotonic() > end:
            break
        text = data[item["key"]]
        try:
            if item["kind"] == "text":
                valid = (None if text == VACANT else text) == item["expected"]
            elif text == VACANT:
                valid = False
            elif item["kind"] == "python":
                value = evaluate(settings.python, text, item["function"], item["args"])
                valid = encode(value) == encode(item["expected"])
            else:
                issues = diagnostics(settings.clangd, Path(item["key"]).suffix, text)
                valid = not any(item["error"] for item in issues)
        except (ValueError, EOFError, OSError, subprocess.SubprocessError, RecursionError):
            valid = False
        if valid:
            passed.append(index)
    return passed


def challenge(settings, setup, objects, tests, run_id):
    return [setup["epoch"], settings.policy, settings.install, digest(tests), settings.toolchain,
            settings.dependencies, fingerprint(run_id), len(tests), objects]


def attest(settings, setup, objects, tests, receipt):
    if receipt is None:
        return None
    expected = challenge(settings, setup, objects, tests, receipt["run"])
    # The receipt retains a digest of the *prior* ticket. A changed object,
    # environment or plan cannot be matched by reconstructing a fresh ticket.
    ensure(receipt["scope"] == digest(expected), "stale test ticket")
    return [expected, [expected, receipt["indices"], receipt["status"]]]


def test(settings, setup, objects, tests, prior):
    run_id = digest([setup["epoch"], prior, os.urandom(32).hex()])
    expected = challenge(settings, setup, objects, tests, run_id)
    passed = run(settings, objects, tests)
    return dict(run=run_id, scope=digest(expected), indices=passed, status=int(len(passed) != len(tests)))

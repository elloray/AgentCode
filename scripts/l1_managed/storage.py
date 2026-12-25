"""Operator-owned storage. Readers pin one immutable generation by digest."""
from contextlib import contextmanager, ExitStack
import fcntl
import os
from pathlib import Path
import re
import secrets
import stat

from .common import LIMIT, digest, ensure, natural, parse, regular, sha, shape

POLICY_NAME = "AGENT-PROTOCOL.md"
POLICY = "7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a"
VACANT = "--AgentCode-L1-absent-slot:v1--"
SENSITIVE = (".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
             "credentials.json", ".pem", ".key", ".p12", ".pfx", ".lock.tmp")
MAX_TEXT = 32768
MAX_WIRE = 8 * 1024 * 1024


def fingerprint(value):
    ensure(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), "invalid digest")
    return value


def bounded(path, limit=MAX_WIRE):
    with regular(path).open("rb") as stream:
        data = stream.read(limit + 1)
    ensure(len(data) <= limit, "file too large")
    return data


def pinned(path, pin, limit=MAX_WIRE):
    data = bounded(path, limit)
    ensure(sha(data) == fingerprint(pin), "pinned object changed")
    return parse(data)


def absolute(path):
    p = Path(path).absolute()
    ensure(p.resolve(strict=False) == p, "path alias")
    return p


def private(path):
    info = absolute(path).lstat()
    ensure(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
           and (stat.S_IMODE(info.st_mode) & 0o077) == 0, "private directory required")
    return [info.st_dev, info.st_ino]


def disjoint(*paths):
    for i, current in enumerate(paths):
        for other in paths[:i]:
            ensure(not current.is_relative_to(other) and not other.is_relative_to(current), "overlapping domains")


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def newdir(path):
    absolute(path).mkdir(mode=0o700)
    sync(path.parent)


def fresh(path, data, mode=0o400):
    ensure(type(data) is bytes, "bytes required")
    with absolute(path).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    sync(path.parent)


def write_once(path, data):
    if path.exists():
        ensure(bounded(path, len(data)) == data, "immutable name collision")
    else:
        fresh(path, data)


def replace(path, old, new):
    # The owner holds both directory locks throughout the comparison and rename.
    ensure(bounded(path, len(old)) == old, "pointer changed")
    temporary = path.with_name("pending-" + secrets.token_hex(16))
    fresh(temporary, new)
    os.replace(temporary, path)
    sync(path.parent)
    ensure(bounded(path, len(new)) == new, "pointer update failed")


def retire(path, old):
    ensure(bounded(path, len(old)) == old, "pending operation changed")
    path.unlink()
    sync(path.parent)


@contextmanager
def locked(*paths):
    with ExitStack() as stack:
        for directory in paths:
            ident = private(directory)
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fd_info = os.fstat(fd)
            ensure([fd_info.st_dev, fd_info.st_ino] == ident == private(directory), "lock identity changed")
        yield


def key_name(key):
    ensure(type(key) is str and 0 < len(key) <= 192 and len(key.split("/")) <= 12, "invalid key")
    for bit in key.split("/"):
        ensure((bit == ".github" or re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}", bit))
               and not bit.endswith(".") and not bit.lower().endswith(SENSITIVE), "invalid or sensitive component")
    return key


def reserved(key):
    lower = key.lower()
    return (lower.startswith(("migrations", ".github/workflows")) or
            lower in ("agents.md", "agent-protocol.md", "proxy/cargo.lock"))


def inventory(keys):
    ensure(type(keys) is list and 1 <= len(keys) <= 64 and POLICY_NAME in keys, "invalid slot list")
    files, dirs = set(), {}
    for key in keys:
        pieces = key_name(key).split("/")
        for i in range(1, len(pieces)):
            parent = "/".join(pieces[:i])
            norm = parent.lower()
            ensure(norm not in files and dirs.setdefault(norm, parent) == parent, "ambiguous parent")
        norm = key.lower()
        ensure(norm not in dirs and norm not in files, "duplicate slot or alias")
        files.add(norm)


def validate_objects(objects):
    inventory([o["key"] for o in objects])
    total = 0
    for obj in objects:
        shape(obj, "key", "text", "version")
        key, text = obj["key"], obj["text"]
        ensure(natural(obj["version"]) and type(text) is str and "\0" not in text, "invalid object")
        data = text.encode("utf-8")
        ensure(len(data) <= MAX_TEXT, "oversized object")
        if key == POLICY_NAME:
            ensure(sha(data) == POLICY and obj["version"] == 0, "policy changed")
        if reserved(key):
            ensure(text != VACANT and obj["version"] == 0, "protected slot changed")
        total += len(data)
    ensure(total <= LIMIT, "oversized volume")


def import_files(source, definition):
    # No directory discovery or wildcard import, including during enrollment.
    shape(definition, "files", "vacant", "tests")
    listed, empty = definition["files"], definition["vacant"]
    ensure(type(listed) is list and type(empty) is list and POLICY_NAME in listed, "missing policy")
    inventory(listed + empty)
    objects = []
    for key in listed + empty:
        file = absolute(source / key)
        if key in empty:
            ensure(not reserved(key) and not os.path.lexists(file), "occupied or reserved slot")
            text = VACANT
        else:
            text = bounded(file, MAX_TEXT).decode("utf-8")
            ensure(text != VACANT, "reserved vacancy encoding")
        objects.append(dict(key=key, text=text, version=0))
    validate_objects(objects)
    return objects


def materialized(objects, internal=False):
    return {f["key"]: f["text"].encode() for f in objects if internal or f["text"] != VACANT}


def verify_tree(root, files):
    expected_dirs = {""}
    for key in files:
        expected_dirs.update(str(p) for p in Path(key).parents if str(p) != ".")
    observed_dirs, observed = set(), set()
    absolute(root)
    ensure(root.is_dir(), "missing generation")
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=raise_error):
        parent = Path(directory)
        rel = parent.relative_to(root)
        name = "" if rel == Path(".") else str(rel)
        ensure(name in expected_dirs and not parent.is_symlink(), "unexpected directory")
        observed_dirs.add(name)
        for sub in dirs:
            ensure(not (parent / sub).is_symlink(), "directory alias")
        for entry in names:
            key = str(rel / entry)
            ensure(key in files and bounded(parent / entry, MAX_TEXT) == files[key], "changed object")
            observed.add(key)
    ensure(observed_dirs == expected_dirs and observed == files.keys(), "incomplete generation")


def raise_error(error):
    raise error


def build_tree(root, objects, *, internal=False):
    files = materialized(objects, internal)
    newdir(root)
    for key, data in files.items():
        dest = root / key
        parent = root
        for name in Path(key).parts[:-1]:
            parent = parent / name
            if not parent.exists():
                newdir(parent)
        fresh(dest, data)
    verify_tree(root, files)


def snapshot(directory, objects):
    validate_objects(objects)
    name = digest(objects)
    target = directory / name
    if not target.exists():
        tmp = directory / ("building-" + secrets.token_hex(16))
        build_tree(tmp, objects)
        os.rename(tmp, target)
        sync(directory)
    verify_tree(target, materialized(objects))
    return name


def reconstruct(setup, frames):
    objects = {o["key"]: dict(o) for o in setup["files"]}
    for index, frame in enumerate(frames):
        ensure(frame["base"] == index and frame["epoch"] == setup["epoch"], "incorrect frame")
        shape(frame["source"], "agent")
        action = frame["source"]["agent"]
        ensure(action["op"] in ("read", "edit", "test", "stop"), "nonlocal frame")
        if action["op"] == "edit":
            data = objects[action["key"]]
            ensure(data["version"] == action["version"] and not reserved(data["key"]), "unexpected write")
            data.update(text=action["text"], version=data["version"] + 1)
    result = list(objects.values())
    validate_objects(result)
    return result

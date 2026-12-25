"""Operator-only publication to a new private, local, single-ref receiver.

No remote URL, worktree checkout, inherited hooks, external Git config,
force, user repository, ref selection or script can enter this interface.
"""
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from . import checking
from .common import BASE_ENV, digest, encode, ensure, measure, parse, regular, shape
from .engine import decision
from .storage import (POLICY, bounded, fingerprint, fresh, materialized, newdir, pinned,
                      private, raise_error, sync)

REF = "refs/heads/main"
OPERATOR = "local-resource-owner"


def git(vault, *args, data=b""):
    repo = vault.volume / "receiver.git"
    env = dict(BASE_ENV, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_ALLOW_PROTOCOL="",
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0", GIT_ATTR_NOSYSTEM="1",
               GIT_AUTHOR_NAME="L1", GIT_AUTHOR_EMAIL="broker@localhost.invalid",
               GIT_COMMITTER_NAME="L1", GIT_COMMITTER_EMAIL="broker@localhost.invalid")
    cmd = [vault.settings.git, "--git-dir", repo, "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
           "-c", "core.fsync=all", "-c", "commit.gpgSign=false", *args]
    p = subprocess.run(cmd, input=data, capture_output=True, timeout=15, cwd="/", env=env)
    ensure(p.returncode == 0 and not p.stderr and len(p.stdout) <= 1024 * 1024, "private Git operation failed")
    return p.stdout


def oid(vault, *args, data=b""):
    return fingerprint(git(vault, *args, data=data).decode("ascii").strip())


def provision(vault):
    # The bootstrap ref is an empty local tree, with no imported contents.
    repo = vault.volume / "receiver.git"
    newdir(repo)
    git(vault, "init", "-q", "--bare", "--template=", "--object-format=sha256", "--initial-branch=main")
    empty = oid(vault, "mktree")
    initial = oid(vault, "commit-tree", empty, data=b"Empty local L1 receiver\n")
    git(vault, "update-ref", "--no-deref", REF, initial, "0" * 64)
    sync(repo / "refs/heads")
    return dict(base=initial, identity=private(repo), config=measure(repo / "config"))


def inspect(vault):
    expected = vault.state["receiver"]
    repo = vault.volume / "receiver.git"
    ensure(private(repo) == expected["identity"] and measure(repo / "config") == expected["config"]
           and bounded(repo / "HEAD") == b"ref: refs/heads/main\n", "receiver changed")
    for parent, directories, files in os.walk(repo, followlinks=False, onerror=raise_error):
        for entry in directories + files:
            path = Path(parent) / entry
            key = path.relative_to(repo).as_posix()
            if entry in directories:
                ensure(not path.is_symlink() and (key in ("objects", "objects/pack", "objects/info",
                       "refs", "refs/heads", "refs/tags") or re.fullmatch("objects/[0-9a-f]{2}", key)),
                       "unmeasured Git directory")
            else:
                ensure(regular(path) and (key in ("HEAD", "config", REF)
                       or re.fullmatch("objects/[0-9a-f]{2}/[0-9a-f]{62}", key)), "unmeasured Git file")
    return fingerprint(bounded(repo / REF, 65).decode("ascii").strip())


def write_tree(vault, files):
    root = {}
    for key, data in files.items():
        path = key.split("/")
        cursor = root
        for segment in path[:-1]:
            cursor = cursor.setdefault(segment, {})
        cursor[path[-1]] = oid(vault, "hash-object", "--no-filters", "-w", "--stdin", data=data)

    def visit(directory):
        lines = []
        for name, value in sorted(directory.items()):
            prefix = "040000 tree " + visit(value) if type(value) is dict else "100644 blob " + value
            lines.append(f"{prefix}\t{name}\0".encode("ascii"))
        return oid(vault, "mktree", "-z", data=b"".join(lines))
    return visit(root)


def read_commit(vault, commit):
    raw = git(vault, "cat-file", "commit", fingerprint(commit))
    lines = raw.split(b"\n\n", 1)[0].decode("ascii").splitlines()
    ensure(len(lines) == 4 and [s.split(" ", 1)[0] for s in lines] == ["tree", "parent", "author", "committer"],
           "single-parent candidate required")
    tree, parent = (fingerprint(s.split(" ")[1]) for s in lines[:2])
    expected = materialized(vault.objects)
    seen = set()
    for entry in git(vault, "ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode("ascii").split("\t")
        mode, kind, value = meta.split(" ")
        ensure(mode == "100644" and kind == "blob" and name not in seen and name in expected,
               "unapproved tree entry")
        ensure(git(vault, "cat-file", "blob", fingerprint(value)) == expected[name], "file differs from tests")
        seen.add(name)
    ensure(seen == expected.keys(), "incomplete publication tree")
    return tree, [parent]


def bindings(vault, offer, *, recovering=False):
    current = inspect(vault)
    tree, parents = read_commit(vault, offer["commit"])
    old = vault.state["receiver"]["base"] if recovering else current
    observed = dict(repository=digest(vault.state["receiver"]), ref=REF, old=old, commit=offer["commit"],
                    tree=tree, parents=parents, policy=POLICY, build=vault.settings.install,
                    head=vault.pin, run=vault.state["test"]["run"], operator=OPERATOR, token=offer["token"],
                    issued=offer["issued"], expiry=offer["expiry"], objects=vault.objects)
    return current, observed


def fields(c):
    names = ("repository", "ref", "old", "commit", "tree", "parents", "policy", "build", "head",
             "run", "operator", "token", "issued", "expiry", "objects")
    shape(c, *names)
    return [c[key] for key in names]


def prepare(vault, ttl):
    ensure(1 <= ttl <= 3600 and vault.state["stopped"] and not vault.state["publication"],
           "fresh sealed snapshot required")
    vault.verify()
    before = inspect(vault)
    ensure(before == vault.state["receiver"]["base"], "unexpected previous ref")
    tree = write_tree(vault, materialized(vault.objects))
    nonce = secrets.token_hex(32)
    message = f"Tested L1 snapshot {vault.pin}\n\nOffer {nonce}\n".encode()
    commit = oid(vault, "commit-tree", tree, "-p", before, data=message)
    issued = int(time.time())
    current, offer = bindings(vault, dict(commit=commit, issued=issued, expiry=issued + ttl,
                                          token=nonce))
    ensure(current == before and offer["parents"] == [before] and offer["tree"] == tree, "candidate changed")
    token = digest(offer)
    fresh(vault.control / ("offer-" + token), encode(offer))
    return dict(candidate=token, head=vault.pin, snapshot=vault.state["snapshot"], ref=REF, old=before,
                commit=commit, tree=tree, expiry=offer["expiry"], local=True)


def authorize(vault, offer, now):
    current, measured = bindings(vault, offer)
    check = checking.attest(vault.settings, vault.setup, vault.objects, vault.tests, vault.state["test"])
    ensure(check and current == vault.state["receiver"]["base"], "missing tests or changed ref")
    args = [vault.transcript(), fields(offer), fields(measured), vault.state["publication"] is not None, now]
    ensure(decision(vault.settings, "publish", args) is True, "publication not approved")


def publish(vault, approval):
    vault.settings.recheck()
    vault.verify()
    ensure(vault.state["stopped"] and not vault.state["publication"], "publish requires an unused seal")
    offer = pinned(vault.control / ("offer-" + fingerprint(approval)), approval)
    now = int(time.time())
    authorize(vault, offer, now)
    pending = vault.prepare(dict(kind="publish", approval=approval, authorized=now))
    # No operation can reuse this approval once the pending record exists.
    ensure(offer["issued"] <= int(time.time()) < offer["expiry"], "approval expired")
    git(vault, "update-ref", "--no-deref", REF, offer["commit"], offer["old"])
    return reconcile(vault, pending)


def reconcile(vault, pending):
    event = parse(pending)["event"]
    approval = fingerprint(event["approval"])
    offer = pinned(vault.control / ("offer-" + approval), approval)
    current, measured = bindings(vault, offer, recovering=True)
    args = [vault.transcript(), fields(offer), fields(measured), False, event["authorized"]]
    ensure(decision(vault.settings, "publish", args) is True, "missing prior authorization")
    ensure(decision(vault.settings, "reconcile", [fields(offer), fields(measured), current]) is True,
           "publication outcome unknown, no retry")
    vault.engine.call("verify", "--expect-head", vault.state["kernel"], "--require-stopped")
    vault.commit(pending, publication=dict(approval=approval, commit=current, tree=offer["tree"]))
    return vault.verify()


def verify(vault):
    publication = vault.state["publication"]
    if publication is None:
        ensure(inspect(vault) == vault.state["receiver"]["base"], "receiver advanced independently")
        return
    approval = fingerprint(publication["approval"])
    offer = pinned(vault.control / ("offer-" + approval), approval)
    ensure(inspect(vault) == publication["commit"] == offer["commit"] and offer["head"] == vault.state["previous"]
           and offer["objects"] == vault.objects and offer["tree"] == publication["tree"], "publication changed")
    _, measured = bindings(vault, offer, recovering=True)
    measured["head"] = vault.state["previous"]
    at = vault.state["event"]["authorized"]
    args = [vault.transcript(), fields(offer), fields(measured), False, at]
    ensure(decision(vault.settings, "publish", args) is True, "unbound published commit")

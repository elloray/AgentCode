"""A new, private SHA-256 bare repository. No existing worktree, remote or user Git settings."""
import os
import re
import secrets
import stat
import time

from l1_managed.common import compact, digest, encode, ensure, natural, parse, sha
from l1_managed.storage import POLICY, bounded, fingerprint, materialized, private
from .channel import ask, confined
from .journal import Unknown
from .proposal import ZERO, test_results

REF = "refs/heads/main"
OPERATOR = "authority-local/operator/1"
GIT_ENV = dict(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", TZ="UTC")
DIRECTORIES = {"objects", "objects/info", "objects/pack", "refs", "refs/heads", "refs/tags"}


def now():
    return time.time_ns() // 1_000_000_000


def oid(kind, data):
    return sha(f"{kind} {len(data)}\0".encode() + data)


def commit_data(tree, parent, head, token, when):
    who = f"L1 receiver <receiver@local.invalid> {when} +0000"
    header = f"tree {tree}\n" + (f"parent {parent}\n" if parent else "")
    return (header + f"author {who}\ncommitter {who}\n\nL1 {head} {token}\n").encode()


class Repository:
    def __init__(self, release, root):
        self.release = release
        self.root = root

    def git(self, *args, data=b""):
        git = self.release.git
        profile = self.release.checked("git.sb")
        flags = ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "-c", "gc.auto=0",
                 "-c", "core.fsync=all", "--git-dir", self.root]
        return confined(profile, dict(REPO=self.root, GIT=git, LIBS=git.parents[1] / "lib"), git,
                        [*flags, *args], data, cwd=self.root, env=GIT_ENV, cap=1024 * 1024,
                        read_only=args[0] in ("cat-file", "ls-tree"))

    def check(self, expected):
        # No hooks, alternates, substitution refs, symbolic refs, templates, packs or config edits.
        todo = [self.root]
        while todo:
            directory = todo.pop()
            for item in directory.iterdir():
                key = str(item.relative_to(self.root))
                info = item.lstat()
                if stat.S_ISDIR(info.st_mode):
                    ensure(key in DIRECTORIES or re.fullmatch("objects/[0-9a-f]{2}", key), "unexpected directory")
                    todo.append(item)
                else:
                    ensure(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                           and info.st_size <= 1024 * 1024 and info.st_uid == os.geteuid()
                           and (key in ("HEAD", "config", REF) or
                                re.fullmatch("objects/[0-9a-f]{2}/[0-9a-f]{62}", key)), "unexpected Git state")
        ensure(self.identity() == expected and bounded(self.root / "HEAD", 64) == f"ref: {REF}\n".encode(),
               "receiver changed")
        return self.current()

    def identity(self):
        return digest([str(self.root), private(self.root), sha(bounded(self.root / "config", 8192))])

    def current(self):
        value = bounded(self.root / REF, 65)
        ensure(value.endswith(b"\n"), "invalid destination")
        return fingerprint(value[:-1].decode("ascii"))

    def put(self, kind, data):
        expected = oid(kind, data)
        ensure(self.git("hash-object", "--no-filters", "-t", kind, "-w", "--stdin",
                        data=data) == (expected + "\n").encode(), "unexpected Git object")
        return expected

    def tree(self, objects):
        nodes = {}
        for path, data in materialized(objects).items():
            parts = path.split("/")
            node = nodes
            for key in parts[:-1]:
                node = node.setdefault(key, {})
            node[parts[-1]] = self.put("blob", data)

        def create(folder):
            rows = []
            for name, child in folder.items():
                directory = isinstance(child, dict)
                obj = create(child) if directory else child
                entry = ("40000 " if directory else "100644 ") + name
                rows.append((name + ("/" if directory else ""), entry.encode() + b"\0" + bytes.fromhex(obj)))
            return self.put("tree", b"".join(row for _, row in sorted(rows)))
        return create(nodes)

    def verify(self, commit, tree, parent, head, token, when, objects):
        expected = commit_data(tree, parent, head, token, when)
        ensure(oid("commit", expected) == commit and self.git("cat-file", "commit", commit) == expected,
               "unrecognized commit")
        files = materialized(objects)
        dirs = {"/".join(key.split("/")[:i]) for key in files for i in range(1, len(key.split("/")))}
        seen = set()
        listing = self.git("ls-tree", "-r", "-t", "-z", tree)
        ensure(listing.endswith(b"\0"), "truncated tree")
        for entry in listing[:-1].split(b"\0"):
            header, key = entry.decode("ascii").split("\t")
            mode, kind, item = header.split(" ")
            fingerprint(item)
            ensure(key not in seen, "duplicate Git path")
            seen.add(key)
            if key in dirs:
                ensure((mode, kind) == ("040000", "tree")
                       and oid("tree", self.git("cat-file", "tree", item)) == item, "unexpected subtree")
            else:
                ensure((mode, kind) == ("100644", "blob") and key in files
                       and oid("blob", files[key]) == item
                       and self.git("cat-file", "blob", item) == files[key], "unexpected content")
        ensure(oid("tree", self.git("cat-file", "tree", tree)) == tree and seen == set(files) | dirs,
               "different tree")

    def cas(self, old, target):
        ensure(not self.git("update-ref", "--no-deref", REF, fingerprint(target), fingerprint(old))
               and self.current() == target, "update unconfirmed")


def initialize(release, root, files):
    git = Repository(release, root)
    ensure(not os.listdir(root), "receiver must be fresh")
    git.git("init", "-q", "--bare", "--template=", "--object-format=sha256", "--initial-branch=main")
    when = now()
    tree = git.tree(files)
    commit = git.put("commit", commit_data(tree, None, ZERO, ZERO, when))
    git.verify(commit, tree, None, ZERO, ZERO, when, files)
    git.cas(ZERO, commit)
    dest = git.identity()
    ensure(git.check(dest) == commit, "receiver enrollment failed")
    return dict(repository=dest, base=commit, tree=tree, created=when, operator=digest([OPERATOR, dest]))


class Receiver:
    """Only operator commands can construct this endpoint. Never decode a client role."""
    def __init__(self, ledger):
        ensure(ledger.busy, "must hold registry")
        self.log = ledger
        self.repo = ledger.reg["repository"]
        self.git = Repository(ledger.release, ledger.receiver)
        self.initial = parse(ledger.reg["genesis"])[2][3]
        self.release = ledger.release

    def current(self):
        return self.git.check(self.repo["repository"])

    def verify_parent(self):
        r = self.repo
        self.git.verify(r["base"], r["tree"], None, ZERO, ZERO, r["created"], self.initial)

    def base(self):
        ensure(self.current() == self.repo["base"], "base ref changed")
        self.verify_parent()
        return self.repo["base"]

    def measured(self, review):
        s = self.log.state
        h = s.history
        r = self.repo
        ensure(s.enabled and h[6] and h[4] and not s.pending and not s.peer and test_results(h[0], h[3]),
               "terminal tests required")
        ensure(encode(review[:4]) == encode([s.domain, s.epoch, s.position, s.head]), "stale review")
        candidate = parse(review[4])
        ensure(compact(candidate) == review[4] and len(candidate) == 15, "invalid record")
        new, tree, token = [fingerprint(candidate[i]) for i in (3, 4, 11)]
        start, end = candidate[12:14]
        ensure(natural(start) and natural(end) and start < end <= start + 3600, "bad validity window")
        self.git.verify(new, tree, r["base"], s.head, token, start, h[3])
        actual = [r["repository"], REF, r["base"], new, tree, [r["base"]], POLICY,
                  self.release.pin, s.head, h[4][0], r["operator"], token, start, end, h[3]]
        ensure(encode(actual) == encode(candidate), "review does not match receiver")
        return actual

    def check(self, review):
        s = self.log.state
        ensure(not s.claimed, "publication already claimed")
        old = self.base()
        measured = self.measured(review)
        instant = now()
        frozen = encode(["publish-1", s.domain, s.epoch, s.position, s.head, s.page,
                         self.repo["repository"], self.repo["operator"], old, instant, measured, review])
        a = ask(self.release, "A", "publish-vote", frozen)
        b = ask(self.release, "B", "vote", frozen)
        ensure(self.release.selector.decide((s.epoch, s.position, s.ordinal + 1),
                                            (review[1], review[2], s.ordinal + 1),
                                            a == b"A " + frozen, b == b"B " + frozen, s.enabled)
               and self.current() == old
               and measured[12] <= instant <= now() < measured[13], "publication refused")
        return instant, measured, frozen, (a, b)

    def review(self, ttl):
        s = self.log.state
        h = s.history
        ensure(s.enabled and not s.claimed and not s.pending and not s.peer and h[6] and h[4]
               and natural(ttl, 3600) and ttl > 0, "not ready for review")
        old = self.base()
        tree = self.git.tree(h[3])
        token, start = secrets.token_hex(32), now()
        commit = self.git.put("commit", commit_data(tree, old, s.head, token, start))
        candidate = [self.repo["repository"], REF, old, commit, tree, [old], POLICY, self.release.pin,
                     s.head, h[4][0], self.repo["operator"], token, start, start + ttl, h[3]]
        record = [s.domain, s.epoch, s.position, s.head, compact(candidate)]
        self.check(record)
        self.log.append("review", record)
        changes = [dict(key=b["key"], before=a["text"], after=b["text"], version=b["version"])
                   for a, b in zip(self.initial, h[3], strict=True) if a != b]
        return dict(review=digest(record), destination=candidate[0], ref=REF, old=old, commit=commit,
                    tree=tree, run=h[4][0], cases=parse(h[0][2]), expires=start + ttl, changes=changes)

    def approve(self, review_pin):
        s = self.log.state
        ensure(fingerprint(review_pin) == sha(s.review.encode()) and s.review and not s.approval,
               "unreviewed or duplicate")
        self.check(parse(s.review))
        self.log.append("approve", review_pin)
        return dict(approval=self.log.state.tip)

    def publish(self, approval_pin):
        s = self.log.state
        ensure(s.approval and not s.claimed and fingerprint(approval_pin) == s.tip,
               "not the current approval")
        try:
            for op in self.release.publish:
                if op == "V":
                    instant, candidate, frozen, votes = self.check(parse(s.review))
                elif op == "X":
                    self.log.claim(frozen, votes)
                elif op == "I":
                    self.release.check()
                    actual = self.current()
                    at_issue = now()
                    ensure(actual == candidate[2] and instant <= at_issue < candidate[13],
                           "claim no longer valid")
                    self.git.cas(actual, candidate[3])
                elif op == "Q":
                    ensure(self.inspect()["publication"] == "applied", "unconfirmed update")
                elif op == "H":
                    self.log.append("applied", [candidate[3], actual, at_issue])
                else:
                    raise Unknown("unrecognized receiver step")
            return dict(publication="applied", commit=candidate[3])
        except Exception as exc:
            if self.log.state.claimed:
                raise Unknown("inspect the claimed slot") from exc
            raise

    def inspect(self):
        s = self.log.state
        if not s.claimed:
            return dict(publication="unissued", current=self.base())
        actual = self.current()
        self.verify_parent()
        review = parse(s.review)
        measured = self.measured(review)
        if measured[3] != actual:
            return dict(publication="unknown", current=actual)
        query = [[s.history, parse(review[4]), measured, True, s.claimed], actual]
        ensure(ask(self.release, "A", "reconcile", encode(query)) == b"ok", "unconfirmed record")
        return dict(publication="applied", current=actual)

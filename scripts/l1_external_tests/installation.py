"""Installation and evidence controls. Mutations use disposable copies only."""
import copy
import shutil
import subprocess

from l1_external.bundle import CONTRACT, GRADE, LIMITS, MANIFEST, PROGRAMS, Release
from l1_external.journal import Registry, enroll
from l1_external_proof import bind
from l1_managed.common import BASE_ENV, digest, encode, measure, parse
from l1_managed.storage import fresh, newdir
from .observation import automatic_demo
from .support import READ, SPEC, Case


class Installation(Case):
    def test_artifacts(self):
        path = self.area / "copy"
        shutil.copytree(self.release.path, path)
        self.assertEqual(Release(path, self.release.pin, GRADE).status(), self.release.status())
        targets = (*PROGRAMS, CONTRACT, MANIFEST, "driver/l1_external/journal.py", "driver/l1_authority.py")
        for key in targets:
            p = path / key
            before = p.read_bytes()
            saved = self.area / "saved"
            p.rename(saved)
            with self.assertRaises((ValueError, OSError)):
                Release(path, self.release.pin, GRADE)
            fresh(p, before + b"!", 0o500 if key in ("A", "B") else 0o400)
            with self.assertRaises((ValueError, OSError)):
                Release(path, self.release.pin, GRADE)
            p.rename(self.area / ("changed-" + p.name))
            saved.rename(p)
        original = path / "A"
        original.chmod(0o700)
        with self.assertRaises(ValueError):
            Release(path, self.release.pin, GRADE)
        original.chmod(0o500)
        newdir(path / "driver/l1_external/__pycache__")
        with self.assertRaises(ValueError):
            Release(path, self.release.pin, GRADE)
        self.release.check()
        self.record(missing=len(targets), substituted=len(targets), mode=True, extraDirectory=True)

    def test_unavailable_grade(self):
        copy_path = self.area / "untrusted"
        shutil.copytree(self.release.path, copy_path)
        path = copy_path / MANIFEST
        original = parse(path.read_bytes())
        path.rename(self.area / "original")
        for i, change in enumerate([dict(grade="host-compromised"),
                                    *(dict(guarantees={**LIMITS, k: True}) for k in LIMITS)]):
            forged = dict(original, **change)
            fresh(path, encode(forged))
            # Even trusting a caller-chosen manifest digest cannot enable another grade.
            with self.assertRaises(ValueError):
                Release(copy_path, digest(forged), GRADE)
            path.rename(self.area / f"changed-{i}")
        self.record(denials=4)

    def test_admission(self):
        f = self.fixture(init=False)

        def run(cmd):
            p = subprocess.run(cmd, env=BASE_ENV, cwd="/", input=b"", capture_output=True, timeout=30)
            self.assertEqual((p.returncode, p.stdout), (2, b""))
            self.assertFalse(f.home.exists())

        with self.assertRaises(ValueError):
            Release(self.release.path, "9" * 64, GRADE)
        bad = f.command("preflight")
        bad[-1] = "f" * 64
        run(bad)
        path = f.base / "spec.json"
        request = f.command("enroll", "--project", f.src, "--spec", path, "--expect-spec", measure(path))
        run([*request[:-1], "0" * 64])
        run([*request, "--left", f.src / "left"])
        run([*request, "--left", f.home / "registry"])
        run([*request, "--left", f.base / "shared", "--right", f.base / "shared"])
        run([*request, "--grade", "host-compromised"])
        run([*request, "--receiver", self.release.path / "receiver"])
        f.origin = enroll(self.release, f.home, f.src, SPEC, (None,) * 3)
        with self.assertRaises(ValueError):
            Registry(self.release, f.home, "1" * 64)
        with self.assertRaises(ValueError):
            enroll(self.release, f.home, f.src, SPEC, (None,) * 3)
        self.assertEqual(f.inspect()["rows"], 0)

    def test_separate_locations(self):
        base = self.area / "outside"
        newdir(base)
        dirs = (base / "left", base / "right", base / "git")
        f = self.fixture(destinations=dirs).start()
        f.request(READ)
        self.assertEqual(f.inspect()["revision"], 1)
        self.assertEqual(f.log.dirs[:2], list(dirs[:2]))
        dirs[1].rename(base / "offline")
        f.cli("inspect", "--challenge", "a" * 64, status=3)
        f.cli("rotate", "--state", "revoked", "--expect-epoch", "0", status=2)
        (base / "offline").rename(dirs[1])
        self.assertEqual(f.inspect()["epoch"], 0)
        self.record(independentDevice=False)

    def test_evidence(self):
        self.count += 1
        data = automatic_demo(self.release, self.area / "synthetic", "pipe")
        inputs = bind(data)
        self.assertEqual(inputs["commit"].decode(), data["final"]["current"])
        paths = [("origin",), ("installation",), ("grade",), ("build",), ("guarantees", "hostCompromise"),
                 ("seen", "floor"), ("repository", "base"), ("release", "git"),
                 ("review", "commit"), ("review", "changes", 0, "after"), ("approval", "approval"),
                 ("issued", "commit"), ("final", "floor"), ("final", "current"),
                 ("client", "transcript", 0, "request"), ("client", "transcript", 3, "reply"),
                 ("client", "client", "events", 1, "packet"), ("client", "client", "events", 2, "reply")]
        paths.extend(("records", i, lane) for i in range(len(data["records"])) for lane in range(3))
        for keys in paths:
            changed = copy.deepcopy(data)
            node = changed
            for field in keys[:-1]:
                node = node[field]
            node[keys[-1]] = "e" * 64
            with self.assertRaises((ValueError, IndexError, TypeError)):
                bind(changed)
        fresh(self.area / "run.json", encode(data))
        self.record(rejected=len(paths), run=digest(data), issued=inputs["commit"].decode())


class Volumes(Case):
    other = None

    def test_split_volume(self):
        # A second local filesystem exercises loss and ordering. Same administrator.
        self.assertNotEqual(self.area.stat().st_dev, self.other.parent.stat().st_dev)
        newdir(self.other)
        target = self.other / "right"
        f = self.fixture(destinations=(None, target, self.other / "git")).seal()
        self.assertNotEqual(target.stat().st_dev, f.home.stat().st_dev)
        before = f.inspect()
        f.cli("preflight", grade="host-compromised", status=2)
        target.rename(self.other / "offline")
        f.cli("inspect", "--challenge", "a" * 64, status=3)
        f.cli("rotate", "--state", "revoked", "--expect-epoch", "0", status=2)
        (self.other / "offline").rename(target)
        self.assertEqual(f.inspect()["floor"], before["floor"])
        review = f.cli("review", "--expect-epoch", "0", "--ttl", "120")
        approval = f.cli("approve", "--expect-review", review["review"])
        issued = f.cli("publish", "--expect-approval", approval["approval"])
        self.assertEqual(issued["commit"], f.inspect()["current"])
        self.record(distinctFileSystems=True, independentDevice=False, offline="refused",
                    publication=issued["publication"])

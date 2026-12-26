"""Independent approval, measurement, uncertainty and conditional reference checks."""
import secrets
from unittest.mock import patch

from l1_external import receiver
from l1_external.channel import ask
from l1_external.journal import Unknown
from l1_external.receiver import REF, Receiver, Repository
from l1_managed.common import encode, parse
from l1_managed.storage import fresh
from .durability import crash, fingerprint, race
from .policy import replace
from .support import Case


class Publication(Case):
    def authorized(self):
        f = self.fixture().seal()
        with f.log.transaction():
            r = Receiver(f.log)
            review = r.review(150)
            token = r.approve(review["review"])["approval"]
        return f, token, review

    def test_operator(self):
        f = self.fixture()
        with self.assertRaises(ValueError), f.log.transaction():
            Receiver(f.log).review(120)
        f.seal()
        with f.log.transaction():
            r = Receiver(f.log)
            with self.assertRaises(ValueError):
                r.review(3601)
            with self.assertRaises(ValueError):
                r.review(0)
            review = r.review(300)
            self.assertEqual(review["changes"], [dict(key="x", version=1, before="b", after="c")])
            self.assertEqual(r.current(), review["old"])
            with self.assertRaises(ValueError):
                r.publish(review["review"])
            with self.assertRaises(ValueError):
                r.approve("f" * 64)
            token = r.approve(review["review"])["approval"]
            with self.assertRaises(ValueError):
                r.approve(review["review"])
            with self.assertRaises(ValueError):
                r.publish("e" * 64)
            self.assertEqual(r.current(), review["old"])
            self.assertEqual(r.publish(token)["commit"], review["commit"])
            with self.assertRaises(ValueError):
                r.publish(token)
            with self.assertRaises(ValueError):
                r.review(300)
        state = f.inspect()
        self.assertEqual(state["current"], review["commit"])
        self.assertEqual(state["publication"], "applied")
        self.assertEqual((f.src / "x").read_bytes(), b"b")

    def test_binding(self):
        f, token, prior = self.authorized()
        s = f.log.state
        approval = parse(s.review)
        candidate = parse(approval[4])
        expected = ["publish-1", s.domain, s.epoch, s.position, s.head, s.page, candidate[0], candidate[10],
                    candidate[2], candidate[12], candidate, approval]
        proposed = [replace(expected, i, v) for i, v in
                    [(1, "b" * 64), (2, 1), (3, 0), (4, "a" * 64), (5, "null"),
                     (6, "f" * 64), (7, "0" * 64), (8, "b" * 64),
                     (9, candidate[12] - 1), (9, candidate[13])]]
        for idx, wrong in enumerate(["d" * 64, 1, 0, "0" * 64, "null"]):
            proposed.append(replace(expected, 11, replace(approval, idx, wrong)))
        for i, wrong in enumerate(["r", "refs/heads/other", "old", "new", "tree", [], "policy", "build",
                                    "head", "run", "person", "t", 0, 0, []]):
            proposed.append(replace(expected, 10, replace(candidate, i, wrong)))
        for i, bad in enumerate([expected, *proposed]):
            body = encode(bad)
            self.assertEqual(ask(self.release, "A", "publish-vote", body), b"A " + body if i == 0 else b"deny")
            self.assertEqual(ask(self.release, "B", "vote", body), b"B " + body if i == 0 else b"deny")
        with f.log.transaction(), patch.object(receiver, "now", return_value=candidate[13]):
            with self.assertRaises(ValueError):
                Receiver(f.log).publish(token)
        self.assertFalse(f.log.state.claimed)
        f.rotate(False)
        f.rotate(True)
        with f.log.transaction():
            r = Receiver(f.log)
            with self.assertRaises(ValueError):
                r.publish(token)
            with self.assertRaises(ValueError):
                r.approve(prior["review"])
            with self.assertRaises(ValueError):
                r.check(approval)
            self.assertEqual(r.current(), prior["old"])
        self.record(rejectedByBoth=len(proposed), expired=True, rotated=True)

    def test_cross_registration(self):
        a, token, old = self.authorized()
        b = self.fixture().seal()
        with b.log.transaction():
            target = Receiver(b.log)
            with self.assertRaises(ValueError):
                target.approve(old["review"])
            with self.assertRaises(ValueError):
                target.publish(token)
            with self.assertRaises(ValueError):
                target.check(parse(a.log.state.review))
            self.assertNotEqual(target.repo["repository"], old["destination"])
        self.assertEqual(a.inspect()["publication"], "unissued")
        self.assertEqual(b.inspect()["publication"], "unissued")

    def test_receiver_race(self):
        f, token, review = self.authorized()
        attempts = race(f, "publish", "--expect-approval", token)
        self.assertEqual(attempts, [0, 2, 2, 2])
        self.assertEqual(f.inspect()["current"], review["commit"])
        self.assertEqual(f.inspect()["publication"], "applied")
        self.record(attempts=len(attempts), updates=1)

    def test_receiver_change(self):
        f, token, review = self.authorized()
        with f.log.transaction():
            r = Receiver(f.log)
            old, new = review["old"], review["commit"]
            # A different valid local ref wins the race just before issue.
            competitor = r.git.put("commit", receiver.commit_data(
                review["tree"], old, "e" * 64, "d" * 64, receiver.now()))
            real = Repository.cas

            def concurrent(git, expected, target):
                real(git, expected, competitor)
                real(git, expected, target)

            with patch.object(Repository, "cas", concurrent), self.assertRaises(Unknown):
                r.publish(token)
            self.assertNotEqual(r.current(), new)
            self.assertEqual(r.current(), competitor)
            self.assertEqual(r.inspect()["publication"], "unknown")
        f.cli("publish", "--expect-approval", token, status=2)
        self.assertEqual(f.inspect()["current"], competitor)

    def test_receiver_freezes(self):
        f, token, review = self.authorized()
        path = f.log.receiver / REF
        for parent in ("hooks", "objects/info/unmeasured"):
            target = f.log.receiver / parent
            fresh(target, b"unapproved")
            f.cli("publish", "--expect-approval", token, status=2)
            self.assertEqual(path.read_text().strip(), review["old"])
            target.rename(f.base / target.name)
        commit = review["commit"]
        obj = f.log.receiver / "objects" / commit[:2] / commit[2:]
        original = obj.read_bytes()
        obj.rename(f.base / "original")
        fresh(obj, original[:-2])
        f.cli("publish", "--expect-approval", token, status=2)
        self.assertEqual(path.read_text().strip(), review["old"])

    def test_receiver_exits(self):
        outcomes = {}
        for point, expected in (("before-cas", "unknown"), ("after-cas", "applied")):
            f, token, review = self.authorized()
            crash(f, point, token)
            baseline = fingerprint(f.log.dirs)
            for _ in range(2):
                info = f.inspect()
                self.assertEqual(info["publication"], expected)
                self.assertTrue(info["claimed"])
                self.assertEqual(info["current"], review["commit" if expected == "applied" else "old"])
            f.cli("publish", "--expect-approval", token, status=2)
            f.cli("review", "--expect-epoch", "0", "--ttl", "120", status=2)
            self.assertEqual(fingerprint(f.log.dirs), baseline)
            outcomes[point] = expected
        self.record(processExits=len(outcomes), outcomes=outcomes)

    def test_issue_clock(self):
        for late in (False, True):
            f, token, review = self.authorized()
            first = review["expires"] - 150
            last = review["expires"] if late else first - 1
            with f.log.transaction():
                r = Receiver(f.log)
                with patch.object(receiver, "now", side_effect=[first, first, last]), self.assertRaises(Unknown):
                    r.publish(token)
                self.assertEqual(r.current(), review["old"])
            view = f.inspect()
            self.assertTrue(view["claimed"])
            self.assertEqual(view["publication"], "unknown")
            f.cli("publish", "--expect-approval", token, status=2)
            self.assertEqual(f.inspect()["floor"], view["floor"])
        self.record(lateAndRegressed=2)

    def test_active_channel(self):
        from .support import CHECK, EDIT, READ, STOP
        f = self.fixture().start()
        for op in (READ, EDIT, CHECK, STOP):
            f.request(op)
        f.cli("review", "--expect-epoch", "0", "--ttl", "60", status=2)
        with f.log.transaction():
            f.log.append("close", f.peer)
            self.assertIn("review", Receiver(f.log).review(60))

    def test_faulty_receiver_vote(self):
        f, token, review = self.authorized()
        original = fingerprint(f.log.dirs)
        for tag in ("A", "B"):
            for wrong in (b"", b"deny", tag.encode() + b" old"):
                def faulty(release, lane, mode, body):
                    return wrong if lane == tag else ask(release, lane, mode, body)
                with f.log.transaction(), patch.object(receiver, "ask", faulty), self.assertRaises(ValueError):
                    Receiver(f.log).publish(token)
                self.assertEqual(original, fingerprint(f.log.dirs))
        self.assertEqual(f.inspect()["current"], review["old"])
        self.record(rejected=6)

    def test_claim_interruptions(self):
        outcomes = {}
        for point in (1, 2, 3, 4, 5, 6):
            f, token, review = self.authorized()
            crash(f, point, token)
            baseline = fingerprint(f.log.dirs)
            f.cli("publish", "--expect-approval", token, status=2)
            if point in (3, 6):
                view = f.inspect()
                outcomes[str(point)] = view["publication"]
                self.assertEqual(view["publication"], "unknown" if point == 3 else "applied")
                self.assertTrue(view["claimed"])
            else:
                f.cli("inspect", "--challenge", secrets.token_hex(32), status=3)
                outcomes[str(point)] = "frozen"
            self.assertEqual((f.log.receiver / REF).read_text().strip(),
                             review["old" if point <= 3 else "commit"])
            self.assertEqual(fingerprint(f.log.dirs), baseline)
        self.record(processExits=len(outcomes), outcomes=outcomes)

    def test_validate_receipt(self):
        f, _, review = self.authorized()
        with f.log.transaction():
            r = Receiver(f.log)
            seen = f.log.state
            when, candidate, body, _ = r.check(parse(seen.review))
            consumed = seen.advance("claim", body)
            for record in ([review["old"], candidate[2], when], [review["commit"], "f" * 64, when],
                           [review["commit"], candidate[2], when - 1],
                           [review["commit"], candidate[2], candidate[13]]):
                with self.assertRaises(ValueError):
                    consumed.advance("applied", encode(record))
            self.assertTrue(consumed.advance("applied", encode([candidate[3], candidate[2], when])).applied)
            self.assertFalse(f.log.state.claimed)
        self.record(refused=4)

    def test_missing_parent(self):
        f, token, review = self.authorized()
        f.cli("publish", "--expect-approval", token)
        self.assertEqual(f.inspect()["publication"], "applied")
        old = review["old"]
        obj = f.log.receiver / "objects" / old[:2] / old[2:]
        backup = f.base / "old-object"
        obj.rename(backup)
        f.cli("inspect", "--challenge", secrets.token_hex(32), status=3)
        f.cli("publish", "--expect-approval", token, status=2)
        backup.rename(obj)
        self.assertEqual(f.inspect()["publication"], "applied")
        self.record(missingParent="unknown", retry="refused")

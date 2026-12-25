"""Fixed unittest suite for a versioned L1 volume. Only JSON data on stdin.

This code runs from the measured release. Never import or execute a module
from the managed volume, the original workspace or a caller-provided path.
"""
import json
import sys
import unittest


class AuthorizedSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        payload = json.load(sys.stdin.buffer)
        cls.checks = payload["checks"]
        cls.files = payload["files"]
        cls.artifact = payload["artifact"]

    def test_inventory(self):
        names = [obj["key"] for obj in self.files]
        self.assertTrue(names)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(type(obj["version"]) is int and obj["version"] >= 0
                            and isinstance(obj["text"], str) for obj in self.files))
        self.assertIn(self.artifact, [check["key"] for check in self.checks])

    def test_operator_contract(self):
        actual = {obj["key"]: obj["text"] for obj in self.files}
        self.assertTrue(self.checks)
        for check in self.checks:
            self.assertTrue(actual[check["key"]] == check["expected"], "snapshot check failed")

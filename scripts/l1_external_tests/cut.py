"""Kill this test child at an actual durable boundary. No runtime injection interface."""
import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from l1_external import journal
from l1_external.bundle import Release
from l1_external.receiver import Receiver, Repository
from l1_external.service import exchange
from l1_managed.common import parse
from l1_managed.storage import fresh
from l1_external_tests.support import READ, packet

EXIT = 79


def main():
    os.umask(0o077)
    x = parse(sys.stdin.buffer.readline())
    release = Release(Path(x["release"]), x["build"], "authority-local")
    log = journal.Registry(release, Path(x["home"]), x["origin"])
    cut = x["cut"]
    count = 0
    write, update = journal.write_once, Repository.cas

    def append(path, body):
        nonlocal count
        if cut == "before":
            os._exit(EXIT)
        if cut == "short" and count == 2:
            fresh(path, body[:31])
            os._exit(EXIT)
        write(path, body)
        count += 1
        if count == cut:
            os._exit(EXIT)

    def publication(git, old, target):
        if cut == "before-cas":
            os._exit(EXIT)
        update(git, old, target)
        if cut == "after-cas":
            os._exit(EXIT)

    with patch.object(journal, "write_once", append), patch.object(Repository, "cas", publication):
        if x.get("approval"):
            with log.transaction():
                Receiver(log).publish(x["approval"])
        else:
            exchange(log, x["peer"], 0, packet(1, 0, READ), lambda _: os._exit(EXIT if cut == "send" else 71))
    raise RuntimeError("cut was not reached")


if __name__ == "__main__":
    main()

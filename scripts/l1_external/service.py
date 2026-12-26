"""The only interface exposed to a guest is a pair of pre-opened byte streams."""
import secrets
import sys
from types import SimpleNamespace

from l1_managed.common import LIMIT, Wire, encode, ensure, parse
from l1_managed.storage import fingerprint
from .channel import ask
from .journal import Unknown
from .proposal import packet, propose
from .receiver import Receiver


def inspect(log, challenge):
    s = log.state
    h = s.history
    return dict(challenge=fingerprint(challenge), origin=log.origin, floor=s.tip, rows=s.ordinal,
                epoch=s.epoch, enabled=s.enabled, head=s.head, position=s.position, revision=s.revision,
                spent=h[5], tested=h[4] is not None, stopped=h[6], pending=bool(s.pending),
                claimed=bool(s.claimed), **Receiver(log).inspect())


def projection(release, request, tag, expected):
    cmd = parse(ask(release, "A", "instruction", encode(request)))
    ensure(type(cmd) is list and len(cmd) == 2 and cmd[0] == tag and type(cmd[1]) is str
           and "\n" not in cmd[1] and "\r" not in cmd[1] and len(cmd[1].encode()) < LIMIT
           and encode(parse(cmd[1])) == encode(expected), "unbound response")
    # Render only the fixed public projection. Do not copy padding from a faulty endpoint.
    return encode(expected)


def exchange(log, peer, epoch, raw, send):
    """Hold ownership through the one-shot handoff, including a bounded pipe write."""
    request = packet(raw)
    with log.transaction():
        state = log.state
        ensure(state.peer == peer and state.epoch == epoch, "stale session")
        capture = state.capture(raw)
        proposal = propose(log.release, capture)
        if proposal is None or not log.select(capture, proposal):
            reply = projection(log.release, ["deny", request["id"], state.revision], "deny",
                               dict(id=request["id"], revision=state.revision, ok=False, stopped=False, result=None))
            send(reply)
            return False
        try:
            for op in log.release.reply:
                if op == "P":
                    response = log.state.pending.encode()
                    ensure(0 < len(response) < LIMIT, "invalid mailbox")
                elif op == "D":
                    log.append("drain", peer)
                elif op == "S":
                    send(response)
                else:
                    raise Unknown("unrecognized reply step")
            return log.state.history[6]
        except Exception as error:
            raise Unknown("selected with uncertain delivery") from error


def serve(log, epoch, floor):
    # No path, role, clock, executable, administrative command or vote in this protocol.
    wire = Wire(SimpleNamespace(stdout=sys.stdin.buffer, stdin=sys.stdout.buffer))
    peer = secrets.token_hex(32)

    def send(data):
        wire.write(data + b"\n", timeout=10)

    with log.transaction(floor=floor):
        s = log.state
        ensure(s.enabled and s.epoch == epoch and not s.history[6], "inactive session")
        expected = dict(event="ready", revision=s.revision, files=[o["key"] for o in s.history[3]])
        ready = projection(log.release, ["announce", ["ready", s.history]], "announce", expected)
        log.append("open", peer)
        send(ready)
    try:
        for _ in range(256):
            try:
                raw = wire.line(timeout=300).decode("utf-8")
            except EOFError:
                ensure(not wire.buffer, "incomplete packet")
                break
            if exchange(log, peer, epoch, raw, send):
                break
    finally:
        if not log.uncertain:
            with log.transaction():
                if log.state.peer == peer and log.state.epoch == epoch:
                    log.append("close", peer)

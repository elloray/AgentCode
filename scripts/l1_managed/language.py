"""C/C++ diagnostics with Apple's installed clangd. No project paths or flags."""
from pathlib import Path
import os
import select
import tempfile
import time

from . import observed
from .common import BASE_ENV, Wire, child, confined, encode, ensure, natural, parse


def send(wire, packet):
    body = encode({"jsonrpc": "2.0", **packet})
    wire.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)


def read(wire, until):
    header = wire.line(until - time.monotonic())
    length = int(header.removeprefix(b"Content-Length: ").rstrip())
    ensure(header == f"Content-Length: {length}\r".encode() and 0 < length <= wire.size, "invalid LSP header")
    ensure(wire.line(until - time.monotonic()) == b"\r", "invalid LSP separator")
    while len(wire.buffer) < length:
        ensure(select.select([wire.reader], [], [], max(0, until - time.monotonic()))[0], "LSP deadline")
        data = os.read(wire.reader, length - len(wire.buffer))
        ensure(data, "short LSP frame")
        wire.buffer.extend(data)
    msg = parse(bytes(wire.buffer[:length]))
    del wire.buffer[:length]
    ensure(msg["jsonrpc"] == "2.0" and "error" not in msg, "clangd rejected message")
    return msg


def issues_from(params, uri):
    """Check *all* diagnostics before limiting what a client can see."""
    version = params.get("version")
    ensure(params["uri"] == uri and natural(version) and version == 1, "wrong LSP document")
    rows = params["diagnostics"]
    ensure(type(rows) is list, "bad diagnostic list")
    errors, warnings = [], []
    for item in rows:
        at = item["range"]["start"]
        ensure(natural(at["line"], 32768) and natural(at["character"], 32768), "bad location")
        severity = item.get("severity", 1)
        ensure(natural(severity, 4) and severity > 0, "bad diagnostic severity")
        # No arbitrary messages or terminal escapes. An error after a long
        # run of warnings must still fail the test and appear in the report.
        target = errors if severity == 1 else warnings
        if len(target) < 32:
            target.append(dict(line=at["line"] + 1, column=at["character"] + 1, error=severity == 1))
    return (errors + warnings)[:32]


def diagnostics(clangd, extension, text):
    ensure(extension in (".c", ".cpp", ".h", ".hpp") and type(text) is str and
           len(text.encode()) <= 32768 and "\x00" not in text, "unsupported document")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-lsp-") as tmp:
        base = Path(tmp)
        uri = (base / ("input" + extension)).as_uri()
        flags = ["--enable-config=0", "--background-index=0", "--clang-tidy=0", "--pch-storage=memory",
                 "--limit-results=16", "-j=1", "--compile-commands-dir=" + tmp]
        cmd = confined("clangd.sb", dict(CLANGD=clangd, LIBS=clangd.parent.parent / "lib", SCRATCH=base),
                       [clangd, *flags])
        with child(cmd, cwd=base, env=dict(BASE_ENV, TMPDIR=tmp, HOME=tmp)) as proc:
            wire, until = Wire(proc, 2**20), time.monotonic() + 15
            observed.verify(proc, clangd)
            send(wire, dict(id=1, method="initialize", params=dict(
                processId=None, rootUri=base.as_uri(),
                capabilities=dict(textDocument=dict(publishDiagnostics=dict(versionSupport=True))),
                initializationOptions=dict(fallbackFlags=["-nostdinc", "-fsyntax-only"]))))
            for _ in range(32):
                row = read(wire, until)
                if row.get("id") == 1 and "capabilities" in row.get("result", {}):
                    break
                ensure("id" not in row, "unexpected clangd request")
            else:
                raise ValueError("language server startup failed")
            send(wire, dict(method="initialized", params={}))
            doc = dict(uri=uri, languageId="c" if extension == ".c" else "cpp", version=1, text=text)
            send(wire, dict(method="textDocument/didOpen", params=dict(textDocument=doc)))
            for _ in range(64):
                row = read(wire, until)
                ensure("id" not in row, "unexpected clangd request")
                if row.get("method") != "textDocument/publishDiagnostics":
                    continue
                return issues_from(row["params"], uri)
            raise ValueError("no diagnostic response")

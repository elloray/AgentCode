"""L1.26. The only application text in this dylib is a fixed register selector."""
import ctypes
import struct
import subprocess

from l1_managed.common import ensure, measure, natural
from l1_managed.storage import fresh

U64 = (1 << 64) - 1
IMAGE = struct.pack("<11I", 0xd28000e6, 0xca000028, 0xca020069, 0xaa080128,
                    0xca0400a9, 0xca0600ea, 0xaa0a0129, 0xaa090100, 0xf100001f, 0x9a9f0080,
                    0xd65f03c0)
# Full, independently recorded local link result. A new platform needs review,
# even if the code range is identical. Never derive this pin from the loaded file.
LINKED = "5f9b70ce045974370d803fe71191453da36feb907c99fe53cc91445d4aa37860"


def link(root, tmp, *, env=None):
    raw = subprocess.check_output(["lake", "env", "lean", "--run", "EmitExternal.lean"],
                                  cwd=root / "kernel", env=env, timeout=120)
    header = ".text\n.p2align 2\n.globl _l1_permit\n_l1_permit:\n.byte "
    ensure(raw == (header + ",".join(map(str, IMAGE)) + "\n").encode(), "unexpected proof bytes")
    fresh(tmp / "emit.s", raw)
    for name, src in (("typed", tmp / "emit.s"), ("asm", root / "scripts/l1_external/permit.s")):
        output = tmp / f"{name}.dylib"
        subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-dynamiclib",
                        "-Wl,-install_name,@rpath/libL1Permit.dylib", src, "-o", output],
                       check=True, timeout=90, cwd=tmp, env=env)
        ensure(measure(output) == LINKED, "unreviewed selector image")
    return tmp / "typed.dylib"


class Selector:
    def __init__(self, path):
        ensure(measure(path) == LINKED, "refusing to load unknown library")
        self.lib = ctypes.CDLL(str(path))
        self.entry = self.lib.l1_permit
        self.entry.argtypes = [ctypes.c_uint64] * 8
        self.entry.restype = ctypes.c_uint64
        self.check_code()

    def check_code(self):
        ensure(ctypes.string_at(ctypes.cast(self.entry, ctypes.c_void_p), len(IMAGE)) == IMAGE,
               "loaded selector changed")

    def decide(self, trusted, offered, a, b, active):
        epoch, pos, handle = trusted
        other, seq, key = offered
        ensure(all(natural(n, U64) for n in (epoch, pos, handle, other, seq, key))
               and all(type(bit) is bool for bit in (a, b, active)), "invalid register input")
        mask = int(a) | (int(b) << 1) | (int(active) << 2)
        self.check_code()
        result = self.entry(epoch, other, pos, seq, handle, key, 0, mask)
        self.check_code()
        reference = handle if mask == 7 and (epoch, pos, handle) == (other, seq, key) else 0
        ensure(result == reference, "incorrect native return")
        return result != 0

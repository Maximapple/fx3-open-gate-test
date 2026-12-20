import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx3_run as R
import fx3_apply as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave26BFx3Tests(unittest.TestCase):
    def test_rt300_pinned_clean_and_wired(self):
        entries = [
            ("RT16", "libJit_fx3_rt300_apply.so", "f1df2d8c8ec32667d1e708a2cb64fde2f2a121e731d36850b1c8d1b12705a92b", 0),
            ("RT17", "libJit_fx3_rt300_putback.so", "dba3a6b30bebccec1462d8231db6872a67e0093fe75cdde9558608359e40e922", 0),
        ]
        for step, fn, want_sha, want_needed in entries:
            b = (CT6 / "helper_fx3" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.WRITE_STEPS[step][:2], (fn, want_sha))
            self.assertEqual(R.PINS[step], (fn, want_sha))
        self.assertEqual(A.STEPS["og-remaintime-300m"], ("RT16",))
        self.assertEqual(A.STEPS["og-remaintime-300m-putback"], ("RT17",))


if __name__ == "__main__":
    unittest.main()

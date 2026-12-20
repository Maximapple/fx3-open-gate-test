import hashlib, json, struct, unittest
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / 'windows/tools/camera_tests/CT6_memory_read_check'
sys.path.insert(0, str(CT6))
import fx3_run as R
import fx3_apply as A

class LutCustomKeysTests(unittest.TestCase):
    def test_libs_pinned_size_arch_dt_needed_and_clean(self):
        entries = [('u16', 'libJit_fx3_lutck_apply.so', '0b7272d0eaf3dea5fe23b6601c30dafd14065a1da817e2d8150046e1c799ba8d', 'lutck_fx3_v1'), ('u17', 'libJit_fx3_lutck_putback.so', 'cb2d52ef0303eace01cb048e2d82ce044844297a11fdbf937a1816533c772196', 'lutck_fx3_v1'), ('v16', 'libJit_fx3a_lutck_apply.so', '7d8993a21ca5852d7f57e297430be392e508a67226cbc6d75e3493ea334bfff3', 'lutck_fx3a_v1'), ('v17', 'libJit_fx3a_lutck_putback.so', '6d287706aa1bb379165320b36647e40ff26b5e45c5da27c78d06b664a54c092e', 'lutck_fx3a_v1')]
        for step_key, fn, want_sha, design in entries:
            p = CT6 / 'helper_fx3' / fn
            self.assertTrue(p.is_file(), str(p))
            b = p.read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from('<H', b, 18)[0], 183)
            e_phoff = struct.unpack_from('<Q', b, 0x20)[0]
            e_phentsize, e_phnum = struct.unpack_from('<HH', b, 0x36)
            needed = 0
            for i in range(e_phnum):
                pt, _, po, _, _, fs, _, _ = struct.unpack_from('<IIQQQQQQ', b, e_phoff + i * e_phentsize)
                if pt == 2:
                    for off in range(po, po + fs, 16):
                        tag, _ = struct.unpack_from('<qQ', b, off)
                        if tag == 0: break
                        if tag == 1: needed += 1
            self.assertEqual(needed, 0)
            for tok in (b'/Users/', b'.paradev', b'D08D601F53D9'):
                self.assertNotIn(tok, b)
            self.assertIn(step_key, R.WRITE_STEPS)
            self.assertEqual(R.PINS[step_key], (fn, want_sha))
            self.assertIn(step_key, R.LEVELS)
            d = json.loads((ROOT / 'windows/tools/modding/designs' / f'{design}.json').read_text())
            self.assertTrue(d['ram_only'])
            self.assertTrue(d['still_flags_zero'])
            self.assertIn('OFFLINE-EMULATED ONLY', d['status'])

    def test_cli_steps_registered(self):
        for cli, want_steps in [('lut-custom-keys', ['u16']), ('lut-custom-keys-putback', ['u17']), ('lut-custom-keys-fx3a', ['v16']), ('lut-custom-keys-fx3a-putback', ['v17'])]:
            self.assertIn(cli, A.STEPS)
            self.assertEqual(A.STEPS[cli], tuple(want_steps))

    def test_no_level_collisions(self):
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)), 'duplicate level number in LEVELS')

if __name__ == '__main__':
    unittest.main()

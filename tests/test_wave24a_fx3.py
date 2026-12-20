import hashlib, json, struct, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx3_run as R
import fx3_apply as A


class Wave24AFx3Tests(unittest.TestCase):
    def test_libs_pinned_size_arch_dt_needed_and_clean(self):
        entries = [('DC16', 'libJit_fx3_dcal_apply.so', 'fe8818e5ec25839d5abb50f0ad4e0344f202020f80a0f6d894111ed2f578e9ac', 'dcal_warm_fx3_v1'), ('DC17', 'libJit_fx3_dcal_putback.so', '2e843c287ad6dd346be1d0e41f0ddf5c11f42ebc49f1e5c7c50ce393c54b0b9e', 'dcal_warm_fx3_v1'), ('DC26', 'libJit_fx3a_dcal_apply.so', '07037e1df5aff78bcbdd34db8cab43215048452729f28b9798ba0ffc456ab5b1', 'dcal_warm_fx3a_v1'), ('DC27', 'libJit_fx3a_dcal_putback.so', '44eb2fed0d9082b6f32519d5945c711557d97ad51f59a8d6fd928a3677eb05f2', 'dcal_warm_fx3a_v1'), ('DP16', 'libJit_fx3_dsqpp_apply.so', 'c5cf8e7100805063f4f41a2e62bdfdc233eed2d3f6b1bcf4a8a5e9d666554c75', 'dsqpp_fx3_v1'), ('DP17', 'libJit_fx3_dsqpp_putback.so', 'fc179f38deb37a6d3152fd52d354ac8192ce5802de4657fb9d4a14f9f2f96a03', 'dsqpp_fx3_v1'), ('VN16', 'libJit_fx3_vnroff_apply.so', '8718dbb89d1b4e05cd327cf42a1e70e4fa8d940f12c6eb7c6ed7a2134de3e33c', 'vnroff_fx3_v1'), ('VN17', 'libJit_fx3_vnroff_putback.so', '0349caab6fa0651e1ea3f0bbd8443092bdc8122bdc33f41911ed66177553bfc2', 'vnroff_fx3_v1')]
        for step, fn, want_sha, design in entries:
            b = (CT6 / "helper_fx3" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            for tok in (b"/Users/", b".paradev", b"D08D601F53D9"):
                self.assertNotIn(tok, b, fn)
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertIn(step, R.LEVELS)
            self.assertIn(step, R.WRITE_STEPS)
            d = json.loads((ROOT / "windows/tools/modding/designs" / f"{design}.json").read_text())
            self.assertTrue(d["ram_only"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)))
        self.assertEqual(len(R.WRITE_STEPS), len(set(R.WRITE_STEPS)))
        new_keys = {e[0].lower() for e in entries}
        other_keys = {k.lower() for k in R.WRITE_STEPS if k not in {e[0] for e in entries}}
        self.assertFalse(new_keys & other_keys)

    def test_cli_opt_in_dry_run(self):
        for cmd, step in (
            ("lcd-display-cal", "DC16"),
            ("lcd-display-cal-putback", "DC17"),
            ("lcd-display-cal-fx3a", "DC26"),
            ("lcd-display-cal-fx3a-putback", "DC27"),
            ("desqueeze-photo-protect", "DP16"),
            ("desqueeze-photo-protect-putback", "DP17"),
            ("video-nr-off", "VN16"),
            ("video-nr-off-putback", "VN17"),
        ):
            self.assertEqual(A.STEPS[cmd], (step,))
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), cmd, "--dry-run"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn(step, r.stdout)
            self.assertIn("OFFLINE-EMULATED ONLY", r.stdout)


if __name__ == "__main__":
    unittest.main()

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "windows/tools/camera_tests/CT6_memory_read_check"))
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402


class Fx3ApplyFlagsTests(unittest.TestCase):
    def test_firmware_shown_accepts_fx3_and_fx3a(self):
        for ver in ("7.02", "2.02"):
            buf = io.StringIO()
            with mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), redirect_stdout(buf):
                self.assertEqual(fx3_apply.firmware_shown(ver), ver)
            self.assertIn(ver, buf.getvalue())

        with mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                fx3_apply.firmware_shown("1.00")
        self.assertIn("Nothing was sent", str(cm.exception))

        with mock.patch("builtins.input", return_value=" 2.02 "):
            self.assertEqual(fx3_apply.firmware_shown(None), "2.02")

    def test_confirmed_flag_and_interactive(self):
        with mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), redirect_stdout(io.StringIO()):
            self.assertTrue(fx3_apply.confirmed(True))
        with mock.patch("builtins.input", return_value="YES"):
            self.assertTrue(fx3_apply.confirmed(False))
        with mock.patch("builtins.input", return_value="nope"):
            self.assertFalse(fx3_apply.confirmed(False))

    def test_main_accepts_firmware_and_yes_without_prompting(self):
        called = []
        try:
            with mock.patch.object(sys, "argv", ["fx3_apply.py", "apply", "--firmware", "2.02", "--yes"]), \
                    mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), \
                    mock.patch.object(fx3_apply, "one_session_apply", side_effect=lambda *a: called.append(a)), \
                    redirect_stdout(io.StringIO()):
                fx3_apply.main()
            self.assertEqual(len(called), 1)
            self.assertEqual(called[0][2], "2.02")
        finally:
            fx3_run.set_target_firmware("7.02")


if __name__ == "__main__":
    unittest.main()

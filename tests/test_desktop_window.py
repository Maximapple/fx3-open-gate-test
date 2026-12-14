# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""The desktop window's firmware field, saved settings, password handling, and apply CLI flags (no camera, no sudo, no real Keychain)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "desktop"))
try:
    import tkinter  # noqa: F401
    import open_gate_window as w
except ImportError:                                                       # a Python without tkinter cannot load the window
    w = None

OPTIONS = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf-8"))
APPLY_SCRIPT = ROOT / OPTIONS["apply"]


@unittest.skipIf(w is None, "this Python has no tkinter")
class FirmwareTests(unittest.TestCase):
    def test_empty_firmware_adds_nothing(self):
        self.assertNotIn("--firmware", w.args_for(OPTIONS, 0, {}, {}, [], ""))
        self.assertNotIn("--firmware", w.args_for(OPTIONS, 0, {}, {}, [], "   "))

    def test_firmware_is_passed_last(self):
        self.assertEqual(w.args_for(OPTIONS, 0, {}, {}, [], " 7.02 ")[-2:], ["--firmware", "7.02"])
        self.assertEqual(w.args_for(OPTIONS, 0, {}, {}, [], " 2.02 ")[-2:], ["--firmware", "2.02"])

    def test_yes_adds_y_last(self):
        self.assertEqual(w.args_for(OPTIONS, 0, {}, {}, [], "7.02", yes=True)[-3:], ["--firmware", "7.02", "-y"])
        self.assertNotIn("-y", w.args_for(OPTIONS, 0, {}, {}, [], "7.02"))

    def test_groups_and_experimental_marks(self):
        groups = {a["name"]: w.action_group(a) for a in OPTIONS["actions"]}
        self.assertEqual(groups["Open gate apply"], "open")
        self.assertEqual(groups["Playback fix apply"], "single")
        self.assertEqual(groups["Noise reduction off (temporal + spatial)"], "single")
        self.assertEqual(groups["Dead/hot-pixel fix apply (ddxbase, offline-emulated)"], "single")
        self.assertEqual(groups["Open gate putback"], "putback")
        self.assertEqual(groups["Dead/hot-pixel fix putback (ddxbase)"], "putback")
        self.assertFalse(w.is_experimental(OPTIONS["actions"][0]))
        self.assertTrue(w.is_experimental(next(a for a in OPTIONS["actions"] if a["args"] == ["apply4224"])))
        self.assertTrue(w.is_experimental({"name": "x", "text": "NOT YET RUN ON A PHYSICAL FX3"}))

    def test_firmware_must_be_digits_and_dots(self):
        for bad in ("7.02 x", "--no-si", "7..02", "v7.02", "7.02;"):
            with self.assertRaises(ValueError):
                w.args_for(OPTIONS, 0, {}, {}, [], bad)


@unittest.skipIf(w is None, "this Python has no tkinter")
class StateTableTests(unittest.TestCase):
    def facts(self, name):
        return w.state_facts(next(a for a in OPTIONS["actions"] if a["name"] == name))

    def test_default_row(self):
        f = self.facts("Open gate apply")
        self.assertEqual((f["label"], f["res"], f["aspect"], f["focus"], f["experimental"]),
                         ("Open gate apply", "3840 × 2560", "3:2", "—", "No"))

    def test_untested_states_are_marked(self):
        f = self.facts("Open gate apply 4224x2816 300mbps")
        self.assertEqual((f["label"], f["res"], f["aspect"], f["experimental"]),
                         ("Open gate apply 300mbps", "4224 × 2816", "3:2", "Yes"))
        self.assertIn("300 Mbps", f["notes"])

    def test_aspect_ratios(self):
        self.assertEqual(w.aspect_ratio(3840, 2560), "3:2")
        self.assertEqual(w.aspect_ratio(4224, 2816), "3:2")

    def test_columns_that_say_nothing_are_left_out(self):
        facts = [w.state_facts(a) for a in OPTIONS["actions"] if w.action_group(a) == "open"]
        names = [c for c, _h, _w in w.table_columns(facts)]
        self.assertNotIn("remux", names)
        self.assertEqual(names[:2], ["res", "aspect"])

    def test_ellipsize(self):
        measure = len
        self.assertEqual(w.ellipsize("short", 10, measure), "short")
        cut = w.ellipsize("300 Mbps; PAL; headers 3840x2160", 12, measure)
        self.assertTrue(cut.endswith("…") and len(cut) <= 12, cut)

    def test_unsaid_facts_are_a_dash_not_a_guess(self):
        f = w.state_facts({"name": "Some state", "text": "", "args": []})
        self.assertEqual((f["res"], f["remux"], f["focus"], f["c3"], f["notes"]), ("—",) * 4 + ("",))


@unittest.skipIf(w is None, "this Python has no tkinter")
class StepProgressTests(unittest.TestCase):
    def run_lines(self, lines):
        p = w.StepProgress()
        p.start()
        for line in lines:
            p.feed(line)
        return p

    RULE = "=" * 78

    def test_live_session(self):
        p = self.run_lines([self.RULE, "Step 1 of 6: check, the read-only check", "Step 1 of 6: done",
                            "", self.RULE, "Step 2 of 6: L5, sensor side"])
        self.assertEqual((p.total, p.done, p.current), (6, 1, 2))
        self.assertTrue(p.status().startswith("Step 2 of 6: L5"))
        p.feed("Step 2 of 6: done")
        p.finish(0)
        self.assertEqual((p.state, p.done), ("done", 6))

    def test_stopped(self):
        p = self.run_lines([self.RULE, "Step 1 of 6: a", "Step 1 of 6: done", self.RULE, "Step 2 of 6: b", "STOPPED at step 2: not done."])
        p.finish(1)
        self.assertEqual((p.state, p.done), ("stopped", 1))
        self.assertEqual(p.status(), "Stopped at step 2 of 6 (1 done).")

    def test_waiting_before_any_step(self):
        p = self.run_lines(["Waiting for the camera to show as a USB drive"])
        self.assertIn("Starting", p.status())
        p.finish(1)
        self.assertEqual(p.status(), "Stopped before the first step.")

    def test_simulated_passes_before_the_real_session_are_ignored(self):
        sim = []
        for _ in range(3):
            for n in range(1, 7):
                sim += [self.RULE, "Step %d of 6: x" % n, "Step %d of 6: done" % n]
        p = self.run_lines(["Before the camera, the whole plan runs on the simulated camera"] + sim)
        self.assertEqual((p.total, p.done), (0, 0))
        self.assertIn("simulated camera", p.status())
        p.feed("Found a camera in service mode")
        for line in [self.RULE, "Step 1 of 6: check, the read-only check"]:
            p.feed(line)
        self.assertEqual((p.total, p.done, p.current), (6, 0, 1))

    def test_offline_fx3_format_with_zero_check(self):
        p = self.run_lines([
            "FX3 7.02 / FX3A 2.02, apply: 5 steps, all in ONE USB session, after the read-only check in the same session",
            "  0. check  the read-only check",
            "  1. L5  apply the sensor-side design",
            "--- check, its self-test on the simulated camera:",
            "--- L5, its self-test on the simulated camera:",
        ])
        self.assertEqual((p.total, p.done, p.current), (2, 1, 2))
        p.feed("The 2 steps in ONE session on the simulated camera: every check passed. Nothing was sent to any device.")
        self.assertEqual(p.done, 2)


@unittest.skipIf(w is None, "this Python has no tkinter")
class NoiseReductionNoteTests(unittest.TestCase):
    def test_note_for_every_saved_switch_off(self):
        for args in (["nr-off"], ["--nr-off"], ["--nrv-off"], ["--nr-off", "--lim28-off"]):
            self.assertIn("STAYS OFF after a cold boot", w.nr_note(args), args)

    def test_putback_asks_for_the_saving_sequence(self):
        note = w.nr_note(["nr-putback", "--nr-off", "--lim28-off"])
        self.assertIn("saving sequence", note)
        self.assertNotIn("STAYS OFF", note)

    def test_no_note_when_noise_reduction_is_untouched(self):
        for args in ([], ["--nrs-off"], ["--lim28-off"], ["playback"]):
            self.assertEqual(w.nr_note(args), "", args)


@unittest.skipIf(w is None, "this Python has no tkinter")
class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = w.settings_path(OPTIONS, system="macos", home=self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def test_paths_per_system(self):
        self.assertEqual(w.settings_path(OPTIONS, system="windows", env={"APPDATA": "/a"}), Path("/a/Open Gate/FX3 _ FX3A/settings.json"))
        self.assertEqual(w.settings_path(OPTIONS, system="linux", env={}, home="/h"), Path("/h/.config/open-gate/FX3 _ FX3A/settings.json"))
        self.assertEqual(w.settings_path(OPTIONS, system="linux", env={"XDG_CONFIG_HOME": "/x"}, home="/h"),
                         Path("/x/open-gate/FX3 _ FX3A/settings.json"))

    def test_round_trip_by_name(self):
        box = OPTIONS["boxes"][1]["name"]
        s = w.settings_from_picks(OPTIONS, 2, {}, {box: True}, ["--no-meta"], "7.02")
        w.write_settings(self.path, s)
        self.assertEqual(json.loads(self.path.read_text())["action"], OPTIONS["actions"][2]["name"])
        action, _choices, boxes, extra, firmware = w.picks_from_settings(OPTIONS, w.read_settings(self.path))
        self.assertEqual((action, boxes[box], extra, firmware), (2, True, "--no-meta", "7.02"))

    def test_unknown_names_fall_back_to_defaults(self):
        action, _choices, boxes, _extra, firmware = w.picks_from_settings(
            OPTIONS, {"format": 1, "action": "gone", "boxes": {OPTIONS["boxes"][0]["name"]: "yes"}, "firmware": 7.02})
        self.assertEqual(action, 0)
        self.assertFalse(boxes[OPTIONS["boxes"][0]["name"]])
        self.assertEqual(firmware, "")

    def test_damaged_or_foreign_file_means_defaults(self):
        self.path.parent.mkdir(parents=True)
        for text in ("{bad", "[]", '{"format": 2}'):
            self.path.write_text(text)
            self.assertEqual(w.read_settings(self.path), {})
        self.assertEqual(w.read_settings(self.path.with_name("missing.json")), {})


class Event:
    def __init__(self, type, delta=0, num=None):
        self.type, self.delta, self.num = type, delta, num


@unittest.skipIf(w is None, "this Python has no tkinter")
class ScrollTests(unittest.TestCase):
    def test_touchpad_uses_signed_low_16_bits(self):
        self.assertEqual(w.scroll_steps(Event("39", (3 << 16) | (-5 & 0xFFFF))), 5)
        self.assertEqual(w.scroll_steps(Event("39", 7)), -7)
        self.assertEqual(w.scroll_steps(Event("39", 9 << 16)), 0)

    def test_wheel_notches_and_small_deltas(self):
        self.assertEqual(w.scroll_steps(Event("MouseWheel", 120)), -40)
        self.assertEqual(w.scroll_steps(Event("MouseWheel", -240)), 80)
        self.assertEqual(w.scroll_steps(Event("MouseWheel", -2)), 20)
        self.assertEqual(w.scroll_steps(Event("MouseWheel", 0)), 0)

    def test_x11_buttons(self):
        self.assertEqual(w.scroll_steps(Event("ButtonPress", num=4)), -40)
        self.assertEqual(w.scroll_steps(Event("ButtonPress", num=5)), 40)


class FakeKeychain:
    def __init__(self):
        self.store = {}

    def get_password(self, service, account):
        return self.store.get((service, account))

    def set_password(self, service, account, password):
        self.store[(service, account)] = password

    def delete_password(self, service, account):
        self.store.pop((service, account), None)


@unittest.skipIf(w is None, "this Python has no tkinter")
class PasswordTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tkinter.Tk()
        except tkinter.TclError as exc:
            self.skipTest("no display: %s" % exc)
        self.root.withdraw()
        self.dir = tempfile.TemporaryDirectory()
        self.saved = (w.KEYCHAIN, w.settings_path)
        w.KEYCHAIN = FakeKeychain()
        w.settings_path = lambda o: Path(self.dir.name) / "settings.json"
        self.app = w.App(self.root, w.find_desktop(), OPTIONS)

    def tearDown(self):
        w.KEYCHAIN, w.settings_path = self.saved
        self.root.destroy()
        self.dir.cleanup()

    def finish(self, *events):
        for e in events:
            self.app.q.put(e)
        self.app.poll()

    def test_accepted_password_is_kept_and_saved_in_keychain_when_ticked(self):
        self.app.keychain.set(True)
        self.app.run_password = "pw"
        self.finish(("done", 0))
        self.assertEqual(self.app.password, "pw")
        self.assertEqual(w.keychain_get(OPTIONS), "pw")
        self.assertNotIn("pw", (Path(self.dir.name) / "settings.json").read_text())

    def test_accepted_password_not_in_keychain_when_unticked(self):
        self.app.keychain.set(False)
        self.app.run_password = "pw"
        self.finish(("done", 0))
        self.assertEqual(self.app.password, "pw")
        self.assertIsNone(w.keychain_get(OPTIONS))

    def test_refused_password_is_forgotten_everywhere(self):
        self.app.keychain.set(True)
        w.keychain_set(OPTIONS, "old")
        self.app.password = "old"
        self.app.run_password = "old"
        self.finish(("badpw",), ("done", 1))
        self.assertIsNone(self.app.password)
        self.assertIsNone(w.keychain_get(OPTIONS))

    def test_unticking_deletes_the_keychain_copy(self):
        self.app.keychain.set(True)
        w.keychain_set(OPTIONS, "pw")
        self.app.keychain.set(False)
        self.app.keychain_toggled()
        self.assertIsNone(w.keychain_get(OPTIONS))


class ApplyCliTests(unittest.TestCase):
    def test_selftest_accepts_firmware_and_yes(self):
        for fw in ("7.02", "2.02"):
            r = subprocess.run([sys.executable, "-I", "-B", str(APPLY_SCRIPT), "apply", "--selftest", "--firmware", fw, "-y"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn("every check passed", r.stdout)


if __name__ == "__main__":
    unittest.main()

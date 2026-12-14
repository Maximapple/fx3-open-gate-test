# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""The desktop window of this kit (Windows, macOS, Linux; tkinter): the same applies as the launchers, with buttons and boxes.

    windows\\open_gate_window.cmd, macos/open_gate_window.command, linux/open_gate_window.sh   (after the setup script of your system)
    or the packaged app (desktop/build_package.py)

What it runs is this kit's own apply script, unchanged, with the arguments of the launcher you pick plus the boxes you tick (the window
shows the command line). Each run is its own process (desktop/run_child.py), so the window stays responsive; the script's questions
(firmware version, YES, ...) come up here as dialogs. A live run on macOS and Linux goes through sudo with the password typed here, as
the .command/.sh launchers do (the window itself never runs as root); Self-test and Dry run send nothing and need no password.
What the window offers is read from desktop/kit_options.json, which the kit's publish script writes from its launcher list.
"""
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
if FROZEN and len(sys.argv) > 1 and sys.argv[1] == "--child":          # the packaged app started as its own work process
    sys.path.insert(0, getattr(sys, "_MEIPASS", ""))
    import run_child
    raise SystemExit(run_child.main(sys.argv[2:]))

import tkinter as tk                                                      # noqa: E402
from tkinter import font as tkfont, messagebox, simpledialog, ttk                         # noqa: E402

try:                                                                      # macOS: the login Keychain, for the opt-in "remember password"
    if sys.platform != "darwin":
        raise ImportError
    from keyring.backends import macOS as _keychain_backend               # noqa: E402
    KEYCHAIN = _keychain_backend.Keyring()
except Exception:                                                         # not macOS, keyring missing, or no usable Keychain
    KEYCHAIN = None

MARK = "\x1e"
LOG_LINES = 6000                                                          # the log box keeps the newest lines (the sessions keep everything)
SYSTEM = "windows" if os.name == "nt" else "macos" if sys.platform == "darwin" else "linux"
OFFLINE = ("--dry-run", "--selftest")
FIRMWARE_FORM = re.compile(r"^[0-9]+(\.[0-9]+)*$")
# A live run on macOS/Linux: one root shell runs the script and then gives the sessions back to you (as the kits' run.sh launchers do).
# `trap : INT` keeps that shell alive through a stop, so the sessions are given back then too.
AS_ROOT = ('trap : INT; private=$1; shift; "$@"; status=$?\n'
           '[ -d "$private" ] && chown -R "$SUDO_UID:$SUDO_GID" "$private"; exit $status')


def find_desktop():
    """The desktop folder of this kit: the one holding kit_options.json, next to this file or above the packaged app."""
    starts = [Path(__file__).resolve().parent] if not FROZEN else [Path(sys.executable).resolve().parent]
    for start in starts:
        for base in [start] + list(start.parents)[:6]:
            for d in (base, base / "desktop"):
                if (d / "kit_options.json").is_file():
                    return d
    raise SystemExit("kit_options.json not found: keep the window in the kit's desktop folder")


def load_options(desk):
    o = json.loads((desk / "kit_options.json").read_text(encoding="utf-8"))
    if o.get("format") != 1 or not o.get("actions") or not o.get("apply"):
        raise SystemExit("kit_options.json: not a format-1 options file with actions and an apply script")
    return o


def args_for(o, action, choices, boxes, extra, firmware="", yes=False):
    """The apply script's arguments for these picks. choices: {choice name: option index}; boxes: {box name: bool}; extra: tokens;
    firmware: the version the camera shows, passed as --firmware (empty: the script asks it). The script still checks the value.
    yes: -y, so the script does not ask to type YES (the window's Apply popup confirms instead)."""
    firmware = firmware.strip()
    if firmware and not FIRMWARE_FORM.match(firmware):
        raise ValueError("firmware version: digits and dots only, as the camera shows it (e.g. 7.02 or 2.02)")
    args = list(o["actions"][action]["args"])
    for ch in o.get("choices", []):
        args += ch["options"][choices.get(ch["name"], ch.get("default", 0))]["args"]
    for b in o.get("boxes", []):
        if boxes.get(b["name"], b.get("default", False)):
            args += b["args"]
        else:
            args += b.get("off", [])
    bad = [t for t in extra if t not in o.get("extra", [])]
    if bad:
        raise ValueError("not an option of this kit: %s (allowed: %s)" % (" ".join(bad), " ".join(o.get("extra", [])) or "none"))
    args += [t for t in extra if t not in args]
    return args + (["--firmware", firmware] if firmware else []) + (["-y"] if yes else [])


# Noise reduction is the exception to "a cold boot returns the camera to stock": kit 2.4 (ArcaneLantern, 2026-12-10) reports that the
# camera saves the temporal (and chroma) switch in its settings store. Not checked on a camera from this window.
NR_SAVED_OFF = ("--nr-off", "--nrv-off", "--nr-off-only", "--nrc-off", "nr-off")
NR_SAVING_SEQUENCE = "MOVIE live view, change one menu setting, take a still, then battery out for 10 seconds"


def nr_note(args):
    """The Apply popup's noise reduction note for these arguments, or "" when they don't touch the saved switches."""
    if "--nr-putback" in args or "nr-putback" in args:
        return ("Noise reduction: the camera saved the temporal switch, so after this put-back do the saving sequence (%s) "
                "so it stores stock again." % NR_SAVING_SEQUENCE)
    if any(a in args for a in NR_SAVED_OFF):
        return ("Noise reduction off STAYS OFF after a cold boot: the camera saves the temporal switch (reported in kit 2.4). "
                "To undo it: Show put-backs > Put back noise reduction, then the saving sequence (%s)." % NR_SAVING_SEQUENCE)
    return ""


class StepProgress:
    """How far a run has got, read from the apply script's own console lines (it has no other progress output):
    live: "Step n of N: <what>" when a step starts and again when it ends; with --replug the end is "Step n: <result>".
    offline: "The N pinned libraries ..." then "--- step n: ..." per step. The end: DONE / every check passed, or STOPPED."""

    STEP_OF = re.compile(r"^Step (\d+) of (\d+): (.*)")
    SIMULATING = "the whole plan runs on the simulated camera"            # one session: the plan runs ~10 times simulated first,
    LIVE = "Found a camera in service mode"                               # printing the same step lines; real steps follow this
    STEP_END = re.compile(r"^Step (\d+): ")
    OFFLINE_TOTAL = re.compile(r"^The (\d+) pinned libraries")
    OFFLINE_STEP = re.compile(r"^--- step (\d+): (.*)")
    PLAN_STEP = re.compile(r"^(\d+)\.\s+([A-Za-z0-9_-]+)\s+(.*)")
    OFFLINE_KEY_STEP = re.compile(r"^--- ([A-Za-z0-9_-]+), (what the session would send|its self-test on the simulated camera):")

    def __init__(self):
        self.reset()

    def reset(self, state="idle"):
        self.state, self.total, self.done, self.current, self.what = state, 0, 0, 0, ""
        self.simulating, self.after_rule = False, False
        self.plan_steps, self.plan_zero = {}, False

    def start(self):
        self.reset("running")

    def _begin(self, n, what):
        self.current, self.what = n, what
        self.done = max(self.done, n - 1)

    def feed(self, line):
        line = line.strip()
        rule, self.after_rule = self.after_rule, len(line) >= 20 and set(line) == {"="}
        if self.SIMULATING in line:
            self.simulating = True
            return
        if line.startswith(self.LIVE):
            self.simulating = False
            self.total = self.done = self.current = 0
            return
        m = self.STEP_OF.match(line)
        if m:
            if self.simulating:
                return
            n, self.total = int(m.group(1)), max(self.total, int(m.group(2)))
            if rule:                                                      # under a ==== rule: the step starts
                self._begin(n, m.group(3))
            else:                                                         # its result line: it ended
                self.done = max(self.done, n)
                self.what = m.group(3)
            return
        m = self.STEP_END.match(line)
        if m:
            self.done = max(self.done, int(m.group(1)))
            return
        m = self.OFFLINE_TOTAL.match(line)
        if m:
            self.total = int(m.group(1))
            return
        m = self.OFFLINE_STEP.match(line)
        if m:
            self._begin(int(m.group(1)), m.group(2))
            return
        m = self.PLAN_STEP.match(line)
        if m and not self.simulating and not self.current:
            raw_n, key = int(m.group(1)), m.group(2)
            if raw_n == 0:
                self.plan_zero = True
                self.plan_steps = {k: v + 1 for k, v in self.plan_steps.items()}
            n = raw_n + (1 if self.plan_zero else 0)
            self.plan_steps[key] = n
            self.total = max(self.total, n)
            return
        m = self.OFFLINE_KEY_STEP.match(line)
        if m:
            key = m.group(1)
            n = self.plan_steps.get(key, self.current + 1)
            self.total = max(self.total, n)
            self._begin(n, "%s (%s)" % (key, m.group(2)))
            return
        if line.startswith("STOPPED") or line.startswith("STOP:"):
            self.state = "stopped"
        elif line.startswith("DONE") or "every check passed" in line or re.match(r"^All \d+ steps (passed|in one connection)", line):
            self.done = max(self.done, self.total)

    def finish(self, code):
        if self.state == "running":
            self.state = "done" if code == 0 else "stopped"
        if self.state == "done":
            self.done = max(self.done, self.total)

    def status(self):
        """The line shown next to the bar."""
        if self.state == "idle":
            return "Ready."
        if self.state == "running" and self.simulating:
            return "Checking the plan on the simulated camera…"
        if self.state == "running" and not self.total:
            return "Starting (checks, then waiting for the camera)…"
        if self.state == "running":
            return "Step %d of %d: %s" % (max(self.current, 1), self.total, self.what)
        if self.state == "done":
            return "Done: %d of %d steps." % (self.done, self.total) if self.total else "Finished."
        return ("Stopped at step %d of %d (%d done)." % (self.current, self.total, self.done) if self.current
                else "Stopped before the first step.")


def child_command(desk, o, args, frozen=FROZEN, system=SYSTEM):
    """The work process: this kit's Python (its setup script's environment) running run_child.py on the apply script."""
    repo = desk.parent
    script = str(repo / o["apply"])
    if not frozen:
        py = sys.executable
        if os.name == "nt" and py.lower().endswith("pythonw.exe"):
            py = str(Path(py).with_name("python.exe"))                    # the work process needs real standard streams
        return [py, "-I", "-B", "-X", "utf8", str(desk / "run_child.py"), script] + args
    venv = repo / o.get("python", {}).get(system, "")
    if o.get("python", {}).get(system) and venv.is_file():
        return [str(venv), "-I", "-B", "-X", "utf8", str(desk / "run_child.py"), script] + args
    return [sys.executable, "--child", script] + args


def root_command(desk, o, cmd):
    """macOS/Linux, live run: the same command in one root shell through sudo (password on standard input, -k: always asked)."""
    env = ["env"] + (["LD_LIBRARY_PATH=" + os.environ["LD_LIBRARY_PATH"]] if os.environ.get("LD_LIBRARY_PATH") else [])
    return ["sudo", "-k", "-S", "-p", "", "--"] + env + ["/bin/bash", "-c", AS_ROOT, "run", str(desk.parent / o["sessions"])] + cmd


def settings_path(o, system=SYSTEM, env=None, home=None):
    """Where the window keeps your picks, per user and per kit, outside the kit folder (a new kit version keeps them)."""
    env = os.environ if env is None else env
    home = Path.home() if home is None else Path(home)
    kit = re.sub(r"[^A-Za-z0-9 ._-]", "_", o.get("kit") or o.get("title") or "kit")
    if system == "windows":
        base = Path(env["APPDATA"]) / "Open Gate" if env.get("APPDATA") else home / "AppData" / "Roaming" / "Open Gate"
    elif system == "macos":
        base = home / "Library" / "Application Support" / "Open Gate"
    else:
        base = (Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else home / ".config") / "open-gate"
    return base / kit / "settings.json"


def read_settings(path):
    """The saved picks, or {} when there are none or the file is damaged (then the window starts with the kit's defaults)."""
    try:
        s = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return s if isinstance(s, dict) and s.get("format") == 1 else {}


def write_settings(path, s):
    """Written whole to a temporary file, then put in place, so a crash never leaves half a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(s, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(path))


def settings_from_picks(o, action, choices, boxes, extra, firmware):
    """The picks by NAME, not by position: a kit version with other or reordered options cannot turn them into different ones."""
    return {"format": 1,
            "action": o["actions"][action]["name"],
            "choices": {ch["name"]: ch["options"][choices.get(ch["name"], ch.get("default", 0))]["name"] for ch in o.get("choices", [])},
            "boxes": {b["name"]: bool(boxes.get(b["name"], b.get("default", False))) for b in o.get("boxes", [])},
            "extra": " ".join(extra),
            "firmware": firmware.strip()}


def picks_from_settings(o, s):
    """The saved picks as the window's (action, choices, boxes, extra, firmware). Anything this kit does not have: its default."""
    names = [a["name"] for a in o["actions"]]
    action = names.index(s["action"]) if s.get("action") in names else 0
    saved = s.get("choices") if isinstance(s.get("choices"), dict) else {}
    choices = {}
    for ch in o.get("choices", []):
        opts = [x["name"] for x in ch["options"]]
        choices[ch["name"]] = opts.index(saved[ch["name"]]) if saved.get(ch["name"]) in opts else ch.get("default", 0)
    saved = s.get("boxes") if isinstance(s.get("boxes"), dict) else {}
    boxes = {b["name"]: saved[b["name"]] if isinstance(saved.get(b["name"]), bool) else bool(b.get("default", False))
             for b in o.get("boxes", [])}
    extra = s.get("extra") if isinstance(s.get("extra"), str) and o.get("extra") else ""
    firmware = s.get("firmware") if isinstance(s.get("firmware"), str) else ""
    return action, choices, boxes, extra, firmware


def keychain_service(o):
    return "Open Gate %s" % (o.get("kit") or o.get("title") or "kit")


def keychain_account():
    import getpass
    return getpass.getuser()


def keychain_get(o):
    """The password saved in the login Keychain, or None (none saved, or the Keychain refused)."""
    if KEYCHAIN is None:
        return None
    try:
        return KEYCHAIN.get_password(keychain_service(o), keychain_account()) or None
    except Exception:
        return None


def keychain_set(o, password):
    if KEYCHAIN is None:
        return False
    try:
        KEYCHAIN.set_password(keychain_service(o), keychain_account(), password)
        return True
    except Exception:
        return False


def keychain_delete(o):
    if KEYCHAIN is None:
        return
    try:
        KEYCHAIN.delete_password(keychain_service(o), keychain_account())
    except Exception:                                                     # none saved: nothing to delete
        pass


COLOURS = {                                                               # macOS: system colours that follow light and dark mode
    "dim": ("systemSecondaryLabelColor", "#555"),
    "accent": ("systemLinkColor", "#1E5FA8"),
    "error": ("systemSystemRedColor", "#B00020"),
    "line": ("systemSeparatorColor", "#B8B8B8"),
}
EXPERIMENTAL = re.compile(r"not yet run|has not run|not run on|untested|offline-emulated", re.I)


def is_experimental(item):
    """A mod whose own name or description in kit_options.json says it has not run on this camera (built and emulated only)."""
    return bool(EXPERIMENTAL.search("%s %s" % (item.get("name", ""), item.get("text", ""))))


def aspect_ratio(w, h):
    """The frame's shape: a common ratio by name (3:2), any other as width over height to two places (1.36:1)."""
    r = w / h
    for name, value in (("3:2", 1.5), ("4:3", 4 / 3), ("16:9", 16 / 9), ("2.4:1", 2.4), ("2:1", 2.0), ("1:1", 1.0)):
        if abs(r - value) < 0.005:
            return name
    return "%.2f:1" % r


def table_columns(facts):
    """The open-gate table's columns. One where every row says the same (today: no state needs a remux) tells nothing and is left
    out; the C3 de-squeeze cycle is left to each state's description."""
    cols = [("res", "Resolution", 110), ("aspect", "Aspect", 70), ("remux", "Remux", 60), ("focus", "Focus frames", 95),
            ("experimental", "Experimental", 95), ("notes", "Notes", 300)]
    return [c for c in cols if c[0] in ("res", "aspect", "notes") or len({f[c[0]] for f in facts}) > 1]


def ellipsize(text, width, measure):
    """text cut to fit width pixels (measure: text -> pixels), ending in an ellipsis when cut."""
    if measure(text) <= width:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if measure(text[:mid].rstrip() + "\u2026") <= width:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip(" ;,") + "\u2026"


def state_facts(a):
    """One row of the open-gate table, read from the state's name and description in kit_options.json (the kit has no fields for
    these, so they are found in its own wording; anything the text doesn't say shows as a dash, never a guess)."""
    name, text = a.get("name", ""), a.get("text", "")
    low = text.lower()
    m = re.search(r"(\d{4})\s*x\s*(\d{4})", name) or re.search(r"(\d{4})\s*x\s*(\d{4})", text)
    res = "%s × %s" % m.groups() if m else "—"
    aspect = aspect_ratio(int(m.group(1)), int(m.group(2))) if m else "—"
    if re.search(r"\b\d{4}\s*x\s*\d{4}\b", name):
        label = re.sub(r"\s*\b\d{4}\s*x\s*\d{4}\b", "", name).strip(" ,:(") or name
    else:
        label = re.sub(r"[\s:(]*\d{4}\s*x\s*\d{4}.*$", "", name).strip(" ,:(") or name
    label = re.sub(r",\s*PAL only$", "", label)                          # said in the notes
    if "no remux" in low or "file headers" in low:
        remux = "No"
    elif "remux" in low:
        remux = "Yes"
    else:
        remux = "—"
    notes = []
    rate = re.search(r"(\d+) Mbps", text)
    if rate:
        notes.append(rate.group(0))
    for phrase, note in (("pal", "PAL"), ("24p only", "24p only (NTSC)"),
                         ("without the screen step", "no screen"),
                         ("without the xavc s-i step", "no S-I"),
                         ("no xavc s-i", "no S-I"),
                         ("headers keep saying 3840x2160", "headers 3840x2160"),
                         ("headers keep 3840x2160", "headers 3840x2160"),
                         ("no b pictures", "no B pictures"),
                         ("no in-camera playback", "no in-camera playback"),
                         ("anamorphic", "for 1.6x anamorphic" if "1.6x" in low else "anamorphic")):
        if phrase in low or (phrase == "pal" and "pal" in name.lower()):
            notes.append(note)
    rec = re.search(r"Record ([^.]+)", text)
    if rec:
        notes.append("record " + rec.group(1))
    return {"label": label, "res": res, "aspect": aspect, "remux": remux,
            "focus": "Yes" if "focus frames" in low else "—",
            "c3": "Yes" if "c3" in low else "—",
            "experimental": "Yes" if is_experimental(a) else "No",
            "notes": "; ".join(dict.fromkeys(notes))}


def action_group(a):
    """open: an open-gate state; single: one mod on its own; putback: undoes one."""
    args = a.get("args", [])
    if any("putback" in t for t in args):
        return "putback"
    if any(t.endswith("-only") for t in args) or (args and args[0] in ("playback", "nr-off", "ddxbase-check", "ddxbase")):
        return "single"
    return "open"


class Tooltip:
    """A short text next to a widget while the pointer is on it."""

    def __init__(self, widget, text, wrap=380):
        self.widget, self.text, self.wrap, self.tip = widget, text, wrap, None
        widget.bind("<Enter>", self.show, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def show(self, _e=None):
        if self.tip is not None:
            return
        x, y = self.widget.winfo_rootx() + 20, self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        if sys.platform == "darwin":
            # The system's own help-tag window: square, thin border, no focus taken (as IDLE does)
            try:
                self.tip.tk.call("::tk::unsupported::MacWindowStyle", "style", self.tip._w, "help", "noActivates")
            except tk.TclError:
                pass
            frame = ttk.Frame(self.tip, padding=(6, 3))
        else:
            frame = ttk.Frame(self.tip, padding=(6, 3), relief="solid", borderwidth=1)
        self.tip.wm_geometry("+%d+%d" % (x, y))
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=self.text, wraplength=self.wrap, justify="left").pack()

    def hide(self, _e=None):
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None


# Colours of our own, as (light mode, dark mode): a true orange for EXPERIMENTAL (the system orange reads as yellow), and a slate grey
# for headings. Picked once when the window opens; on macOS by the appearance at that moment.
THEMED = {"warn": ("#D9480F", "#FF8A3D"), "heading": ("#5A6B80", "#9AAABD")}


def dark_mode(root):
    """macOS in dark mode (Tk 8.6.10 and later can tell); False elsewhere or when it can't be told."""
    if sys.platform != "darwin":
        return False
    try:
        return bool(int(root.tk.call("::tk::unsupported::MacWindowStyle", "isdark", root._w)))
    except (tk.TclError, ValueError):
        return False


def colours(root):
    """The window's text colours: the system's own on macOS (Tk 8.6.10 and later), fixed ones elsewhere or on an older Tk; THEMED
    ones by light or dark mode."""
    dark = dark_mode(root)
    out = {key: pair[1 if dark else 0] for key, pair in THEMED.items()}
    for key, (system_name, fixed) in COLOURS.items():
        out[key] = fixed
        if sys.platform == "darwin":
            try:
                root.winfo_rgb(system_name)
                out[key] = system_name
            except tk.TclError:
                pass
    return out


def scroll_steps(event):
    """How far a wheel or trackpad event scrolls, in pixels (down is positive), or 0.

    <MouseWheel>: one notch is 120 on Windows and Tk 9; on Tk 8.6 for macOS it is a few units. <TouchpadScroll> (Tk 9, macOS
    trackpads): the delta holds dx in its high 16 bits and dy in its low 16 bits, both signed. <Button-4>/<Button-5>: X11."""
    if getattr(event, "num", None) in (4, 5):
        return -40 if event.num == 4 else 40
    d = int(getattr(event, "delta", 0) or 0)
    if str(event.type) in ("TouchpadScroll", "39"):
        dy = d & 0xFFFF
        dy = dy - 0x10000 if dy & 0x8000 else dy
        return -dy
    if not d:
        return 0
    return -d // 3 if abs(d) >= 120 else -d * 10


def about_lines(o):
    """The About text; kit_options.json may lack the kit keys (an older options file): then the title stands in."""
    kit = o.get("kit_name") or o.get("title", "Open gate kit")
    version = (" " + o["version"]) if o.get("version") else ""
    build = (", build " + o["kit_build"]) if o.get("kit_build") else ""
    return ["%s%s%s" % (kit, version, build),
            "Copyright (C) 2026 Arcane Lantern \u2014 https://github.com/ArcaneLantern",
            "Licensed under GPL-3.0-only with additional terms under section 7 (see LICENSE and NOTICE in the kit folder).",
            "Contributors: %s. Not affiliated with Sony." % (o.get("contributors") or "see NOTICE"),
            "This program comes with ABSOLUTELY NO WARRANTY. Patching a camera is at your own risk."]


class App:
    def __init__(self, root, desk, o):
        self.root, self.desk, self.o = root, desk, o
        self.q = queue.Queue()
        self.child = None
        self.busy = False
        self.recent = []
        self.settings_file = settings_path(o)
        self.saved = None
        self.save_failed = False
        self.password = None                                              # accepted by sudo in this window: kept in memory only
        self.run_password = None                                          # the one handed to sudo for the run going on
        self.run_badpw = False
        root.title(o.get("title", "Open gate"))
        root.geometry("1320x900")
        self.c = colours(root)
        self.build()
        self.measure_left()
        root.update_idletasks()
        root.minsize(self.bottom_bar.winfo_reqwidth(), 640)               # never so narrow that the bottom bar's items overlap
        self.restore()
        self.refresh()
        root.after(60, self.poll)
        root.protocol("WM_DELETE_WINDOW", self.close)

    # ---------------------------------------------------------------- the window

    def build(self):
        o = self.o
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill="both", expand=True)
        ttk.Label(top, text=o.get("title", ""), font=("TkDefaultFont", 18, "bold")).pack(anchor="w")
        if o.get("subtitle"):
            ttk.Label(top, text=o["subtitle"], foreground=self.c["dim"]).pack(anchor="w")
        # Top: the open-gate table and the single mods. Below: settings on the left, the console on the right.
        upper = ttk.Frame(top)                                            # fixed height: as tall as its tables
        upper.pack(fill="x", pady=(8, 0))
        body = ttk.PanedWindow(top, orient="horizontal")                  # only the settings/console divider moves
        body.pack(fill="both", expand=True, pady=(6, 0))
        self.build_tables(upper)
        left = ttk.Frame(body, width=500)
        right = ttk.Frame(body)
        body.add(left, weight=0)
        body.add(right, weight=1)
        canvas = tk.Canvas(left, borderwidth=0, highlightthickness=0, width=490)
        bar = ttk.Scrollbar(left, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.bind("<Configure>", lambda e: self.left_resized(e.width))
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")                                  # first, so a narrow pane never squeezes it out
        canvas.pack(side="left", fill="both", expand=True)
        self.body, self.inner_id, self.left_min = body, inner_id, 0
        canvas.configure(yscrollincrement=1)                              # one unit is one pixel: smooth trackpad scrolling
        self.left_canvas = canvas
        for event in ("<MouseWheel>", "<TouchpadScroll>", "<Button-4>", "<Button-5>"):
            try:
                self.root.bind_all(event, self.scroll_left, add="+")
            except tk.TclError:                                           # <TouchpadScroll> is Tk 9 only
                pass
        # A scroll over a dropdown scrolls the pane; it must never change the dropdown's value
        for event in self.root.bind_class("TCombobox"):
            if "Wheel" in event or "TouchpadScroll" in event or event in ("<Button-4>", "<Button-5>"):
                self.root.unbind_class("TCombobox", event)

        self.widgets = []
        self.extra = tk.StringVar(value="")
        self.firmware = tk.StringVar(value="")
        self.keychain = tk.BooleanVar(value=False)
        self.skip_yes = tk.BooleanVar(value=False)
        W = 450                                                           # wrap width of the pane's text

        # Recording settings: each kit choice as a drop-down.
        self.choice_vars = {}
        if o.get("choices"):
            self.heading(inner, "Recording settings")
            grid = ttk.Frame(inner)
            grid.pack(anchor="w", fill="x")
            grid.columnconfigure(1, weight=1)
            for r, ch in enumerate(o["choices"]):
                v = tk.IntVar(value=ch.get("default", 0))
                self.choice_vars[ch["name"]] = v
                ttk.Label(grid, text=ch["name"]).grid(row=r, column=0, sticky="w", padx=(0, 8), pady=2)
                names = [opt["name"] + ("   [experimental]" if is_experimental(opt) else "") for opt in ch["options"]]
                cb = ttk.Combobox(grid, values=names, state="readonly", width=12)
                cb.grid(row=r, column=1, sticky="ew", pady=2, padx=(0, 4))   # as wide as the pane allows
                cb.current(v.get())
                cb.bind("<<ComboboxSelected>>", lambda _e, v=v, cb=cb: (v.set(cb.current()), self.refresh()))
                v.trace_add("write", lambda *_a, v=v, cb=cb: cb.current(v.get()))
                self.widgets.append(cb)

        # Add-ons: the boxes, their text on hover and while ticked.
        self.box_vars = {}
        if o.get("boxes"):
            self.heading(inner, "Add-ons")
            ttk.Label(inner, text="Hover over one for what it does.", foreground=self.c["dim"]).pack(anchor="w")
        self.box_texts = {}
        for bx in o.get("boxes", []):
            v = tk.BooleanVar(value=bool(bx.get("default", False)))
            self.box_vars[bx["name"]] = v
            row = ttk.Frame(inner)
            row.pack(anchor="w", pady=(3, 0))
            b = ttk.Checkbutton(row, text=bx["name"], variable=v, command=self.refresh)
            b.pack(side="left")
            self.widgets.append(b)
            if is_experimental(bx):
                self.badge(row, lambda v=v: (v.set(not v.get()), self.refresh()))
            if bx.get("text"):
                Tooltip(b, bx["text"])
                self.box_texts[bx["name"]] = ttk.Label(inner, text=bx["text"], foreground=self.c["dim"], wraplength=W - 22)
                self.box_texts[bx["name"]].pack_forget()
                self.box_rows = getattr(self, "box_rows", {})
                self.box_rows[bx["name"]] = row
        if o.get("extra"):
            self.heading(inner, "Extra options (as on the launcher's command line)")
            e = ttk.Entry(inner, textvariable=self.extra, width=60)
            e.pack(anchor="w")
            e.bind("<KeyRelease>", lambda _e: self.refresh())
            self.widgets.append(e)
            ttk.Label(inner, text="Allowed: " + "  ".join(o["extra"]), foreground=self.c["dim"], wraplength=W).pack(anchor="w")
        # Camera and confirmation: firmware, password, YES.
        self.heading(inner, "Camera and confirmation")
        row = ttk.Frame(inner)
        row.pack(anchor="w")
        ttk.Label(row, text="Firmware version the camera shows (Menu > Setup > Version):").pack(side="left")
        e = ttk.Entry(row, textvariable=self.firmware, width=8)
        e.pack(side="left", padx=(6, 0))
        e.bind("<KeyRelease>", lambda _e: self.refresh())
        self.widgets.append(e)
        ttk.Label(inner, text="Empty: the script asks it at each run. Either way it must be the version the kit is for, or nothing is sent.",
                  foreground=self.c["dim"], wraplength=W).pack(anchor="w")
        b = ttk.Checkbutton(inner, text="Skip typing YES (-y): the Apply popup is the confirmation", variable=self.skip_yes, command=self.refresh)
        b.pack(anchor="w", pady=(8, 0))
        self.widgets.append(b)
        ttk.Label(inner, text="Passes -y to the script, so it does not ask to type YES. The Apply popup still comes up, and every "
                              "other check the script makes still stops the run.", foreground=self.c["dim"], wraplength=W - 22
                  ).pack(anchor="w", padx=(22, 0))
        if SYSTEM != "windows":
            ttk.Label(inner, text="Apply asks for your %s password once while this window is open%s: taking the camera over from the "
                                  "system's own USB driver needs admin rights. Only the apply process gets them."
                                  % ("Mac" if SYSTEM == "macos" else "account", " (or never, with the box below)" if SYSTEM == "macos" else ""),
                      foreground=self.c["dim"], wraplength=W).pack(anchor="w", pady=(8, 0))
        if SYSTEM == "macos":
            b = ttk.Checkbutton(inner, text="Remember my password in the login Keychain", variable=self.keychain, command=self.keychain_toggled)
            b.pack(anchor="w", pady=(2, 0))
            if KEYCHAIN is None:
                b.state(["disabled"])
                ttk.Label(inner, text="Not available: the keyring package is missing (run setup.command again).",
                          foreground=self.c["dim"], wraplength=W).pack(anchor="w", padx=(22, 0))
            else:
                self.widgets.append(b)
                ttk.Label(inner, text="Saved after sudo accepts it, removed when sudo refuses it or you untick this.",
                          foreground=self.c["dim"], wraplength=W - 22).pack(anchor="w", padx=(22, 0))
        if o.get("before"):
            self.heading(inner, "Before a live run")
            for line in o["before"]:
                ttk.Label(inner, text="• " + line, wraplength=W).pack(anchor="w")
        ttk.Frame(inner, height=12).pack()

        # The command line on top, the console in a thin frame, the buttons along the bottom with Apply on its own at the right.
        # "Console" level with "Recording settings" on the left, the command it would run to its right
        header = ttk.Frame(right)
        header.pack(side="top", fill="x", pady=(10, 2))
        ttk.Label(header, text="Console", font=("TkDefaultFont", 12, "bold"), foreground=self.c["heading"]).pack(side="left", anchor="s")
        self.cmdline = ttk.Label(header, text="", foreground=self.c["accent"], wraplength=640)
        self.cmdline.pack(side="left", anchor="s", padx=(12, 0), pady=(0, 1))
        header.bind("<Configure>", lambda e: self.cmdline.configure(wraplength=max(200, e.width - 110)))
        # One bar along the bottom of the window: the copyright and About on the left, the run buttons on the right, Apply last.
        buttons = ttk.Frame(self.root, padding=(10, 6, 10, 8))
        buttons.pack(side="bottom", fill="x", before=top)
        # Apply is the system's default button (the accent fill on macOS); same size and weight as the others.
        self.b_apply = ttk.Button(buttons, text="Apply to camera", default="active", command=lambda: self.run(None))
        self.mode_buttons = [ttk.Button(buttons, text=m["name"], command=lambda m=m: self.run(m["args"])) for m in o.get("modes", [])]
        self.b_stop = ttk.Button(buttons, text="Stop waiting", command=self.stop)
        self.b_folder = ttk.Button(buttons, text="Sessions folder", command=self.open_folder)
        self.b_apply.pack(side="right", padx=(6, 0))
        for b in reversed(self.mode_buttons + [self.b_stop, self.b_folder]):   # packed from the right: reversed keeps their order
            b.pack(side="right", padx=(6, 0))
        ttk.Label(buttons, text=about_lines(o)[1], foreground=self.c["dim"]).pack(side="left")
        ttk.Button(buttons, text="About", command=self.about).pack(side="left", padx=(10, 0))
        self.bottom_bar = buttons
        # Above the buttons: how far the run has got, read from the script's own step lines.
        status = ttk.Frame(self.root, padding=(10, 4, 10, 0))
        status.pack(side="bottom", fill="x", before=top)
        ttk.Separator(self.root, orient="horizontal").pack(side="bottom", fill="x", padx=10, pady=(6, 0), before=top)   # a thin line above it
        self.progress = StepProgress()
        self.status_text = ttk.Label(status, text="", width=70, anchor="w")
        self.status_text.pack(side="left")
        self.progress_bar = ttk.Progressbar(status, orient="horizontal", mode="determinate", maximum=1, value=0)
        self.progress_bar.pack(side="left", fill="x", expand=True, padx=(8, 0))
        tips = {"Self-test": "Runs the script's own offline checks. Nothing is sent to the camera.",
                "Dry run": "Runs the whole plan on the simulated camera. Nothing is sent to the camera."}
        Tooltip(self.b_apply, "Confirms in a popup, then sends the picked mods to the camera over USB (memory only).")
        for b, m in zip(self.mode_buttons, o.get("modes", [])):
            Tooltip(b, tips.get(m["name"], "Runs the script with %s. Nothing is sent to the camera." % " ".join(m["args"])))
        Tooltip(self.b_stop, "Stops the script while it waits for the camera, before anything is sent.")
        Tooltip(self.b_folder, "Opens the folder where each run saves its log and results.")
        logframe = tk.Frame(right, borderwidth=0, highlightthickness=1, highlightbackground=self.c["line"], highlightcolor=self.c["line"])
        logframe.pack(side="top", fill="both", expand=True, pady=(6, 0))
        logbar = ttk.Scrollbar(logframe, orient="vertical")
        self.log = tk.Text(logframe, font=("Courier", 9), wrap="none", height=20, undo=False, borderwidth=0, highlightthickness=0,
                           padx=6, pady=4, yscrollcommand=logbar.set)
        logbar.configure(command=self.log.yview)
        logbar.pack(side="right", fill="y")
        self.log.pack(side="left", fill="both", expand=True)

    def experimental_picks(self, action, choices, boxes):
        """The names of the picked mods whose own text says they have not run on this camera, for the Apply popup."""
        out = []
        if is_experimental(self.o["actions"][action]):
            out.append(self.o["actions"][action]["name"])
        for ch in self.o.get("choices", []):
            opt = ch["options"][choices.get(ch["name"], ch.get("default", 0))]
            if is_experimental(opt):
                out.append("%s: %s" % (ch["name"], opt["name"]))
        out += [b["name"] for b in self.o.get("boxes", []) if boxes.get(b["name"]) and is_experimental(b)]
        return out

    def measure_left(self):
        """After the build: which texts wrap (and how far in they start), and the narrowest the left pane may get (its widest row)."""
        self.wrapped = []

        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, ttk.Label) and int(str(ch.cget("wraplength")) or 0) > 0:
                    self.wrapped.append((ch, 450 - int(str(ch.cget("wraplength")))))
                walk(ch)
        walk(self.left_canvas)
        self.root.update_idletasks()
        rows = list(getattr(self, "box_rows", {}).values())
        self.left_min = max([r.winfo_reqwidth() + 22 for r in rows] + [300])

    def left_resized(self, width):
        """The left pane's width changed: its content takes that width, the texts wrap to it, and it never gets narrower than its
        widest row (the divider is moved back)."""
        if width < self.left_min:
            try:
                self.body.sashpos(0, self.left_min + 20)
            except tk.TclError:
                pass
        self.left_canvas.itemconfigure(self.inner_id, width=width)
        for lab, indent in getattr(self, "wrapped", []):
            lab.configure(wraplength=max(200, width - 20 - indent))

    def subheading(self, parent, text):
        ttk.Label(parent, text=text, font=("TkDefaultFont", 11, "bold")).pack(anchor="w", pady=(6, 0))

    def badge(self, row, on_click):
        """EXPERIMENTAL next to a mod whose own text says it has not run on this camera."""
        lab = ttk.Label(row, text="EXPERIMENTAL", foreground=self.c["warn"], font=("TkDefaultFont", 9, "bold"))
        lab.pack(side="left", padx=(6, 0))
        lab.bind("<Button-1>", lambda _e: on_click())
        Tooltip(lab, "Not yet run on this camera (built and emulated only), as its description says. Report what happens.")

    def build_tables(self, upper):
        """The open-gate states as a table (facts read from each one's description), the single mods beside it with the put-backs
        folded under them, and the picked one's description underneath. Picking a row in either picks that mod."""
        o = self.o
        self.action = tk.IntVar(value=0)
        groups = {"open": [], "single": [], "putback": []}
        for i, a in enumerate(o["actions"]):
            groups[action_group(a)].append(i)
        upper.columnconfigure(0, weight=4)
        upper.columnconfigure(1, weight=1)
        rows = max(len(groups["open"]), len(groups["single"]) + 1, 4)
        ttk.Label(upper, text="Open gate", font=("TkDefaultFont", 12, "bold"), foreground=self.c["heading"]).grid(row=0, column=0, sticky="w")
        ttk.Label(upper, text="Single mods", font=("TkDefaultFont", 12, "bold"), foreground=self.c["heading"]
                  ).grid(row=0, column=1, sticky="w", padx=(12, 0))

        facts = {i: state_facts(o["actions"][i]) for i in groups["open"]}
        cols = table_columns(list(facts.values()))
        table = ttk.Treeview(upper, columns=[c for c, _h, _w in cols], show="tree headings", selectmode="browse", height=rows)
        table.heading("#0", text="State", anchor="w")
        table.column("#0", width=150, minwidth=120, stretch=False)
        for c, head, width in cols:
            table.heading(c, text=head, anchor="w" if c == "notes" else "center")
            table.column(c, width=width, minwidth=50, stretch=(c == "notes"), anchor="w" if c == "notes" else "center")
        for i in groups["open"]:
            f = facts[i]
            table.insert("", "end", iid=str(i), text=f["label"], values=[f[c] for c, _h, _w in cols],
                         tags=("experimental",) if f["experimental"] == "Yes" else ())
        table.grid(row=1, column=0, sticky="nsew")
        self.table, self.table_notes = table, {str(i): f["notes"] for i, f in facts.items()}
        self.table_font = tkfont.nametofont("TkDefaultFont")
        # The State column as wide as its longest name (plus the tree's indent), not a fixed width
        table.column("#0", width=max(self.table_font.measure(f["label"]) for f in facts.values()) + 34 if facts else 120, minwidth=60)
        for event in ("<Configure>", "<ButtonRelease-1>"):                # resized, or a column edge dragged
            table.bind(event, lambda _e: self.root.after_idle(self.fit_notes), add="+")

        modsframe = ttk.Frame(upper)
        modsframe.columnconfigure(0, weight=1)
        modsframe.rowconfigure(0, weight=1)
        mods = ttk.Treeview(modsframe, columns=["experimental"], show="tree headings", selectmode="browse", height=rows)
        modsbar = ttk.Scrollbar(modsframe, orient="vertical", command=mods.yview)
        mods.configure(yscrollcommand=lambda first, last: self.scrollbar_if_needed(modsbar, first, last))
        mods.heading("#0", text="Mod", anchor="w")
        mods.column("#0", width=300, minwidth=160, stretch=True)
        mods.heading("experimental", text="Experimental")
        mods.column("experimental", width=95, minwidth=60, stretch=False, anchor="center")
        for i in groups["single"]:
            a = o["actions"][i]
            mods.insert("", "end", iid=str(i), text=a["name"], values=["Yes" if is_experimental(a) else "No"],
                        tags=("experimental",) if is_experimental(a) else ())
        if groups["putback"]:
            mods.insert("", "end", iid="putbacks", text="Put-backs (undo one mod)", values=[""], open=False)
            for i in groups["putback"]:
                a = o["actions"][i]
                mods.insert("putbacks", "end", iid=str(i), text=a["name"], values=["Yes" if is_experimental(a) else "No"])
        mods.grid(row=0, column=0, sticky="nsew")
        modsbar.grid(row=0, column=1, sticky="ns")
        modsbar.grid_remove()                                             # shown only while the list is longer than its box
        modsframe.grid(row=1, column=1, sticky="nsew", padx=(12, 0))

        self.trees = (table, mods)
        for tree in self.trees:
            tree.tag_configure("experimental", foreground=self.c["warn"])
            tree.bind("<<TreeviewSelect>>", lambda _e, tree=tree: self.tree_picked(tree))
        # The picked mod's description: a fixed three-line box (a label would grow past the top pane and be cut off)
        try:
            bg = ttk.Style().lookup("TFrame", "background") or None
        except tk.TclError:
            bg = None
        self.action_text = tk.Text(upper, height=3, wrap="word", borderwidth=0, highlightthickness=0, cursor="arrow",
                                   foreground=self.c["dim"], font="TkDefaultFont", takefocus=0)
        if bg:
            self.action_text.configure(background=bg)
        self.action_text.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 4))

    @staticmethod
    def scrollbar_if_needed(bar, first, last):
        """A list's scrollbar: shown while not all of the list fits, hidden when it does."""
        if float(first) <= 0.0 and float(last) >= 1.0:
            bar.grid_remove()
        else:
            bar.grid()
        bar.set(first, last)

    def fit_notes(self):
        """Each note cut to the Notes column's width with an ellipsis; the full text is in the description under the table."""
        width = int(self.table.column("notes", "width")) - 14
        for iid, note in self.table_notes.items():
            self.table.set(iid, "notes", ellipsize(note, width, self.table_font.measure))

    def tree_picked(self, tree):
        """A row clicked in the table or the mod list: that mod is picked. The put-backs heading, or a click while a run is going on,
        puts the selection back on the picked mod."""
        sel = tree.selection()
        if not sel:
            return
        if self.busy or not sel[0].isdigit():
            self.sync_trees()
            return
        if int(sel[0]) != self.action.get():
            self.action.set(int(sel[0]))
            self.refresh()

    def sync_trees(self):
        """The picked mod is the one row selected, in whichever list holds it (its put-backs heading opened); the other list has none."""
        cur = str(self.action.get())
        for tree in self.trees:
            if tree.exists(cur):
                parent = tree.parent(cur)
                if parent:
                    tree.item(parent, open=True)
                if tuple(tree.selection()) != (cur,):
                    tree.selection_set(cur)
                tree.see(cur)
            elif tree.selection():
                tree.selection_remove(*tree.selection())

    def scroll_left(self, event):
        """Wheel and trackpad over the left pane, wherever the pointer is in it (a box, a label, the canvas itself). Over the log the
        log scrolls by its own bindings, so this does nothing there."""
        try:
            w = self.root.winfo_containing(event.x_root, event.y_root)
        except (KeyError, tk.TclError):                                   # a menu or dialog under the pointer
            return
        while w is not None and w is not self.left_canvas:
            w = w.master
        if w is None or self.left_canvas.yview() == (0.0, 1.0):          # not over the pane, or it all fits
            return
        steps = scroll_steps(event)
        if steps:
            self.left_canvas.yview_scroll(steps, "units")

    def about(self):
        """Appropriate Legal Notices (GPL-3.0 section 0; NOTICE term 1b): kit, build id, copyright, licence, contributors, no warranty."""
        messagebox.showinfo("About", "\n\n".join(about_lines(self.o)), parent=self.root)

    def heading(self, parent, text):
        ttk.Label(parent, text=text, font=("TkDefaultFont", 12, "bold"), foreground=self.c["heading"]).pack(anchor="w", pady=(10, 2))

    def picks(self):
        return (self.action.get(), {k: v.get() for k, v in self.choice_vars.items()}, {k: v.get() for k, v in self.box_vars.items()},
                self.extra.get().split(), self.firmware.get())

    def restore(self):
        """The picks saved last time, set in the window before its first refresh (which saves them again)."""
        s = read_settings(self.settings_file)
        action, choices, boxes, extra, firmware = picks_from_settings(self.o, s)
        self.keychain.set(KEYCHAIN is not None and s.get("keychain") is True)
        self.skip_yes.set(s.get("skip_yes") is True)
        self.action.set(action)
        for name, i in choices.items():
            self.choice_vars[name].set(i)
        for name, on in boxes.items():
            self.box_vars[name].set(on)
        self.extra.set(extra)
        self.firmware.set(firmware)                                       # refresh() selects the row (opening the put-backs if needed)

    def save(self):
        """Your picks, written when they change. Never the password. A failure is reported once and the window goes on."""
        s = settings_from_picks(self.o, *self.picks())
        s["keychain"] = bool(self.keychain.get())
        s["skip_yes"] = bool(self.skip_yes.get())
        if s == self.saved:
            return
        try:
            write_settings(self.settings_file, s)
            self.saved = s
        except OSError as exc:
            if not self.save_failed:
                self.save_failed = True
                self.say("(could not save your settings to %s: %s)" % (self.settings_file, exc))

    def keychain_toggled(self):
        """Ticked: the password this window already holds goes into the Keychain. Unticked: the Keychain copy is deleted."""
        if self.keychain.get():
            if self.password is not None and keychain_set(self.o, self.password):
                self.say("(password saved in the login Keychain)")
        else:
            keychain_delete(self.o)
            self.say("(password removed from the login Keychain)")
        self.refresh()

    def forget_password(self):
        self.password = None
        if KEYCHAIN is not None:
            keychain_delete(self.o)

    def refresh(self):
        self.save()
        a = self.o["actions"][self.action.get()]
        text = "%s: %s" % (a["name"], a.get("text", ""))
        if action_group(a) == "putback":
            text += ("\n\nA cold boot (battery out for 10 seconds) removes the other mods at once. Noise reduction off is the exception: "
                     "the camera saves the temporal switch (reported in kit 2.4), so put it back here, then do the saving sequence (%s)."
                     % NR_SAVING_SEQUENCE)
        self.action_text.configure(state="normal")
        self.action_text.delete("1.0", "end")
        self.action_text.insert("1.0", text)
        self.action_text.configure(state="disabled")
        self.sync_trees()
        for name, lab in self.box_texts.items():                         # a ticked add-on shows what it does
            if self.box_vars[name].get():
                lab.pack(anchor="w", padx=(22, 0), after=self.box_rows[name])
            else:
                lab.pack_forget()
        try:
            args = args_for(self.o, *self.picks(), yes=self.skip_yes.get())
            self.cmdline.configure(text="%s %s" % (Path(self.o["apply"]).name, " ".join(args)), foreground=self.c["accent"])
            ok = True
        except ValueError as exc:
            self.cmdline.configure(text=str(exc), foreground=self.c["error"])
            ok = False
        st = "disabled" if self.busy else "!disabled"
        for w in self.widgets + [self.b_folder]:
            w.state([st])
        for w in [self.b_apply] + self.mode_buttons:
            w.state(["disabled" if (self.busy or not ok) else "!disabled"])
        self.b_stop.state(["!disabled" if self.busy else "disabled"])

    # ---------------------------------------------------------------- the log

    def show_progress(self):
        p = self.progress
        text = p.status()
        if len(text) > 110:
            text = text[:109] + "\u2026"
        colour = {"stopped": self.c["error"], "done": self.c["accent"]}.get(p.state, "")
        if self.status_text.cget("text") != text:
            self.status_text.configure(text=text, foreground=colour)
        maximum, value = max(p.total, 1), p.done                          # still until the first real step: no animation
        if (float(self.progress_bar.cget("maximum")), float(self.progress_bar.cget("value"))) != (maximum, value):
            self.progress_bar.configure(maximum=maximum, value=value)

    def say(self, line):
        self.write_log([line])

    def write_log(self, lines):
        """One insert for a batch of lines, then the box cut to its newest LOG_LINES lines."""
        self.log.insert("end", "\n".join(lines) + "\n")
        n = int(self.log.index("end-1c").split(".")[0])
        if n > LOG_LINES + 500:
            self.log.delete("1.0", "%d.0" % (n - LOG_LINES))
        self.log.see("end")
        self.recent = (self.recent + [x for x in lines if x.strip()])[-14:]

    def poll(self):
        batch = []
        try:
            for _ in range(2000):                                           # at most this many lines per tick: the window stays responsive
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    batch.append(rest[0])
                    self.progress.feed(rest[0])
                    continue
                if batch:
                    self.write_log(batch)
                    batch = []
                if kind == "ask":
                    self.answer(rest[0])
                elif kind == "done":
                    self.say("(finished, exit code %s)" % rest[0])
                    self.progress.finish(rest[0])
                    if self.run_password is not None and not self.run_badpw:  # sudo took it: keep it for the next apply
                        self.password = self.run_password
                        if self.keychain.get() and keychain_get(self.o) != self.password and keychain_set(self.o, self.password):
                            self.say("(password saved in the login Keychain)")
                    self.run_password = None
                    self.child = None
                    self.busy = False
                    self.refresh()
                elif kind == "badpw":
                    self.run_badpw = True
                    self.forget_password()
                    self.say("!! sudo did not accept the password. Nothing was sent. Apply again to type it again%s."
                             % (" (the Keychain copy was removed)" if self.keychain.get() else ""))
        except queue.Empty:
            pass
        if batch:
            self.write_log(batch)
        self.show_progress()
        self.root.after(60, self.poll)

    # ---------------------------------------------------------------- the work process

    def run(self, mode):
        action, choices, boxes, extra, firmware = self.picks()
        try:
            args = args_for(self.o, action, choices, boxes, extra, firmware, yes=self.skip_yes.get())
        except ValueError as exc:
            self.say("!! " + str(exc))
            return
        if mode:
            args += [m for m in mode if m not in args]
        live = not any(m in args for m in OFFLINE)
        if live:
            a = self.o["actions"][action]
            notes = "\n".join("• " + x for x in self.o.get("before", []))
            asks = [] if "--firmware" in args else ["the firmware version"]
            if not self.skip_yes.get():
                asks.append("YES")
            last = ("The script asks %s before anything is sent." % " and ".join(asks) if asks else
                    "This is the only confirmation: OK starts sending to the camera once the script's own checks pass.")
            risky = self.experimental_picks(action, choices, boxes)
            warn = ("EXPERIMENTAL, not yet run on this camera:\n" + "\n".join("• " + x for x in risky) + "\n\n") if risky else ""
            nr = nr_note(args)
            warn += (nr + "\n\n") if nr else ""
            if not messagebox.askokcancel(self.o.get("title", "Apply"), "%s\n\n%s%s %s\n\n%s\n\n%s"
                                          % (a["name"], warn, Path(self.o["apply"]).name, " ".join(args), notes, last),
                                          icon="warning" if risky or nr else "question", parent=self.root):
                return
        cmd = child_command(self.desk, self.o, args)
        password = None
        if live and SYSTEM != "windows" and os.geteuid() != 0:
            if not shutil.which("sudo"):
                self.say("!! sudo is not installed: run this window as root instead. Nothing was sent.")
                return
            password, source = self.password, "kept from the last run"
            if password is None and self.keychain.get():
                password, source = keychain_get(self.o), "from the login Keychain"
            if password is None:
                password, source = simpledialog.askstring(
                    "Admin rights", "Your %s password (for sudo: taking the camera over from the system's USB driver):"
                    % ("Mac" if SYSTEM == "macos" else "account"), show="*", parent=self.root), "typed"
            if password is None:
                self.say("Cancelled. Nothing was sent.")
                return
            cmd = root_command(self.desk, self.o, cmd)
        self.run_password, self.run_badpw = password, False
        self.say("")
        self.say("$ %s %s%s" % (Path(self.o["apply"]).name, " ".join(args), "   (through sudo, password %s)" % source if password is not None else ""))
        self.start(cmd, password)

    def start(self, cmd, password=None):
        flags = 0x08000000 if os.name == "nt" else 0                       # CREATE_NO_WINDOW
        try:
            child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                                     encoding="utf-8", errors="replace", creationflags=flags, cwd=str(self.desk.parent))
        except OSError as exc:
            self.say("!! could not start the work process: %s. Nothing was sent." % exc)
            return
        if password is not None:
            try:
                child.stdin.write(password + "\n")
                child.stdin.flush()
            except OSError:
                pass
        self.child = child
        self.busy = True
        self.progress.start()
        self.refresh()

        def read():
            for line in child.stdout:
                line = line.rstrip("\n")
                if line.startswith(MARK + "?"):
                    self.q.put(("ask", line[2:]))
                    continue
                if password is not None and ("Sorry, try again" in line or "incorrect password" in line):
                    self.q.put(("badpw",))
                    try:
                        child.stdin.close()                                 # sudo stops at the end of its input
                    except OSError:
                        pass
                    continue
                self.q.put(("log", line))
            self.q.put(("done", child.wait()))
        threading.Thread(target=read, daemon=True).start()

    def send(self, line):
        if self.child is not None and self.child.poll() is None:
            try:
                self.child.stdin.write(line + "\n")
                self.child.stdin.flush()
            except (OSError, ValueError):
                pass

    def answer(self, prompt):
        """A question of the script: the lines before it (they say what it is about) and the question, in a dialog."""
        context = "\n".join(self.recent[-10:])
        got = simpledialog.askstring(self.o.get("title", "Question"), "%s\n\n%s" % (context, prompt), parent=self.root)
        if got is None:
            self.say("(no answer given: an empty one is sent, so the script refuses and sends nothing)")
            got = ""
        self.send(got)

    def stop(self):
        if self.child is None:
            return
        if messagebox.askyesno("Stop", "Stop the script?\n\nUse this while it waits for the camera (nothing has been sent then). During a step "
                                       "it is better to let it finish: a stopped step can leave the camera half done (then cold boot it).",
                               parent=self.root):
            self.send(MARK + "cancel")

    def open_folder(self):
        out = self.desk.parent / self.o["sessions"]
        out.mkdir(parents=True, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(str(out))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(out)])
            else:
                subprocess.Popen(["xdg-open", str(out)])
        except OSError as exc:
            self.say("could not open %s: %s" % (out, exc))

    def close(self):
        if self.child is not None and self.child.poll() is None:              # its log goes to this window: closing it would cut the run
            messagebox.showinfo("Close", "A run is still going: let it end first (or use Stop waiting while it waits for the camera).",
                                parent=self.root)
            return
        self.save()
        self.root.destroy()


def main():
    desk = find_desktop()
    o = load_options(desk)
    root = tk.Tk()
    try:
        ttk.Style(root).theme_use("vista" if os.name == "nt" else "aqua" if sys.platform == "darwin" else "clam")
    except tk.TclError:
        pass
    App(root, desk, o)
    root.mainloop()


if __name__ == "__main__":
    main()

"""Tests for FX3 7.02 / FX3A 2.02 RAM-only ARRI LogC4/AWG4 and RED Log3G10/RWG steps."""
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_FX3 = CT6 / "helper_fx3"
BUILD_SCRIPT = REPO / "contrib/fx3/arri_red_curves/build_arri_red_curves_fx3.py"
FX3_APPLY = CT6 / "fx3_apply.py"
FX3_RUN = CT6 / "fx3_run.py"

STEPS = ("LC16", "LC17", "AW16", "AW17", "LG16", "LG17", "RW16", "RW17")
FORMS = (
    "logc4", "logc4-putback",
    "awg4", "awg4-putback",
    "arri-look", "arri-look-putback",
    "log3g10", "log3g10-putback",
    "rwg", "rwg-putback",
    "red-look", "red-look-putback",
)


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_curve_libraries_elf_and_pins():
    fx3_run = _load_mod(FX3_RUN, "fx3_run_test")
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_fx3_test")
    for k in STEPS:
        assert k in fx3_run.WRITE_STEPS
        assert k in fx3_run.LEVELS
        so_name, pin_sha, _ = fx3_run.WRITE_STEPS[k]
        p = HELPER_FX3 / so_name
        assert p.is_file(), f"missing {p}"
        data = p.read_bytes()
        assert len(data) <= 65520
        assert hashlib.sha256(data).hexdigest() == pin_sha
        builder.audit_elf(p)
        with p.open("rb") as f:
            elf = ELFFile(f)
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")]
            assert needed == ["libsencore.so"]


def test_unicorn_emulation_all_steps():
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_fx3_emu")
    summary = builder.verify_all_in_unicorn()
    assert summary["passed_checks"] == 32


def test_selftest_and_dry_run():
    for step in STEPS:
        r = subprocess.run(
            [sys.executable, str(FX3_RUN), step, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert "all checks passed" in r.stdout
    for form in FORMS:
        r_dry = subprocess.run(
            [sys.executable, str(FX3_APPLY), form, "--dry-run"],
            capture_output=True, text=True, check=True,
        )
        assert "OFFLINE-EMULATED ONLY" in r_dry.stdout
        r_st = subprocess.run(
            [sys.executable, str(FX3_APPLY), form, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert "every check passed" in r_st.stdout


def test_desktop_and_launchers():
    opts = json.loads((REPO / "desktop/kit_options.json").read_text(encoding="utf8"))
    args_list = [tuple(a["args"]) for a in opts["actions"]]
    for form in ("arri-look", "arri-look-putback", "red-look", "red-look-putback"):
        assert (form,) in args_list
    for fn in ("arri_look_apply", "arri_look_putback", "red_look_apply", "red_look_putback"):
        mac = REPO / f"macos/{fn}.command"
        win = REPO / f"windows/{fn}.cmd"
        assert mac.is_file() and win.is_file()
        assert (mac.stat().st_mode & 0o111) != 0

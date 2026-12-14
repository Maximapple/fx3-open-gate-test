"""Offline AGENTS.md section 1-6 compliance & emulation suite for FX3 7.02 fx3boot_v1."""

import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
SDBOOT = KIT / "helper_fx3/sdboot"
EMU = SDBOOT / "emu"


def _dev_dir():
    env = os.environ.get("FX3_DEV")
    if env and Path(env).is_dir():
        return Path(env)
    work = ROOT / "work/extracted/fx3_702/0700_part_image/dev"
    if work.is_dir():
        return work
    return None


def _elf_dyn_and_pts(data: bytes):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    e_type, e_mach = struct.unpack_from("<HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    pts = []
    segs = []
    dyn = {}
    needed = []
    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        pts.append(p[0])
        if p[0] == 1:
            segs.append((p[3], p[2], p[4], p[5]))

    def v2o(va):
        for vaddr, off, _, fsz in segs:
            if vaddr <= va < vaddr + fsz:
                return off + (va - vaddr)
        raise AssertionError(f"va not in segments: {hex(va)}")

    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", data, p[2] + k)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(val)
                else:
                    dyn.setdefault(tag, val)
    needed_names = []
    und = []
    if 5 in dyn:
        st = v2o(dyn[5])

        def s(o):
            end = data.find(b"\0", st + o)
            return data[st + o : end].decode()

        needed_names = [s(o) for o in needed]
        if 6 in dyn:
            nsym = 0
            for i in range(e_shnum):
                sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
                if sh[1] == 11:
                    nsym = sh[5] // 24
            if not nsym and 4 in dyn:
                nsym = struct.unpack_from("<I", data, v2o(dyn[4]) + 4)[0]
            so = v2o(dyn[6])
            for i in range(1, nsym):
                name_off, _, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", data, so + i * 24)
                if shndx == 0:
                    und.append(s(name_off))
    return {"e_type": e_type, "e_mach": e_mach, "pts": pts, "needed": needed_names, "und": und}


def test_pins_and_runner_sync():
    r = subprocess.run(
        [sys.executable, "-B", str(SDBOOT / "pins_for_runner.py"), "--check"],
        capture_output=True, text=True, check=True,
    )
    assert "37 loader steps of build fx3boot_v1" in r.stdout

    # Verify fx3_run.py enforces --writes-flash on flash-touching loader steps and --selftest passes
    selftest = subprocess.run(
        [sys.executable, "-B", str(KIT / "fx3_run.py"), "W42", "--selftest"],
        capture_output=True, text=True, check=True,
    )
    assert "selftest" in selftest.stdout.lower() or selftest.returncode == 0

    refuse_flash = subprocess.run(
        [sys.executable, "-B", str(KIT / "fx3_run.py"), "W40", "--writes-memory", "--go"],
        capture_output=True, text=True,
    )
    assert refuse_flash.returncode != 0
    assert "--writes-flash" in (refuse_flash.stdout + refuse_flash.stderr)


def test_elf_sizes_and_freestanding():
    so_files = sorted(SDBOOT.glob("*.so"))
    assert len(so_files) >= 55
    for p in so_files:
        assert p.stat().st_size <= 65520, f"{p.name} exceeds 65520 B: {p.stat().st_size}"

    helper_b = (SDBOOT / "fx3boot_helper").read_bytes()
    hi = _elf_dyn_and_pts(helper_b)
    assert hi["e_type"] == 2 and hi["e_mach"] == 183
    assert 2 not in hi["pts"] and 3 not in hi["pts"], "fx3boot_helper must be static with no PT_INTERP/PT_DYNAMIC"

    hook_b = (SDBOOT / "fx3boot_hook.so").read_bytes()
    hki = _elf_dyn_and_pts(hook_b)
    assert hki["e_type"] == 3 and hki["e_mach"] == 183
    assert hki["needed"] == [] and hki["und"] == []


def test_step_ids_and_agents_static_compliance():
    pins = json.loads((SDBOOT / "fx3boot_pins.json").read_text(encoding="utf8"))
    for step in pins["steps"]:
        assert not re.fullmatch(r"X(1[89]|2[0-9]|3[6-8])", step), f"colliding X step: {step}"
        assert not re.fullmatch(r"W(3[6-8])", step), f"colliding W step: {step}"

    helper_c = (SDBOOT / "fx3boot_helper.c").read_text(encoding="utf8")
    hook_c = (SDBOOT / "fx3boot_hook.c").read_text(encoding="utf8")
    m = re.search(r"#define\s+SD_FILE_CAP\s+(\d+)", helper_c)
    assert m and 1 <= int(m.group(1)) <= 256
    for forbidden in ("mkdosfs", "uc_mkfs", "pformat", "/setting/", "Backup.bin", "insmod", "rmmod", "reboot", "poweroff", "mount("):
        assert forbidden not in helper_c and forbidden not in hook_c

    readme = (SDBOOT / "README.md").read_text(encoding="utf8")
    design = (SDBOOT / "DESIGN.md").read_text(encoding="utf8")
    assert "OFFLINE-EMULATED ONLY" in readme and "OFFLINE-EMULATED ONLY" in design


def test_dash_script_flow_checks():
    if not Path("/bin/dash").is_file():
        pytest.skip("/bin/dash not installed")
    dev = _dev_dir()
    if dev is None:
        pytest.skip("unpacked FX3 7.02 dev tree not present")
    bt = dev / "nflasha15_unpacked/bin/startBTCore.sh"
    if not bt.is_file():
        bt = dev / "nflasha15/bin/startBTCore.sh"
    assert bt.is_file()
    r = subprocess.run(["/bin/dash", "-n", str(bt)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_unicorn_section5_all_gates():
    dev = _dev_dir()
    if dev is None:
        pytest.skip("unpacked FX3 7.02 dev tree not present")
    env = dict(os.environ, FX3_DEV=str(dev))
    subprocess.run([sys.executable, "-B", str(EMU / "prepare_emu.py")], env=env, check=True)
    r_cp = subprocess.run([sys.executable, "-B", str(EMU / "emu_fx3cp_diff.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS" in r_cp.stdout
    r_ro = subprocess.run([sys.executable, "-B", str(EMU / "emu_fx3read_out.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS" in r_ro.stdout
    r_boot = subprocess.run([sys.executable, "-B", str(EMU / "emu_fx3boot.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS (66 checks)" in r_boot.stdout

"""Offline tests for FX3 7.02 & FX3A 2.02 FX2-style AWB priority (lens-compat-bypass absent).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper_fx3"
DESIGNS = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
import fx3_run as run_mod  # noqa: E402
import fx3_apply as app_mod  # noqa: E402

EXPECTED = {'w16': ('libJit_fx3_awb97a.so', 16576, '636959434134fa5060d4e75368f0720f27f29d06914d9ff47b537fbd67545939'), 'w17': ('libJit_fx3_awb97p.so', 16576, 'f64beeb410aa0f23ca2673a7d145b6ec9a933dcb328b51202338918a06e20431'), 'x16': ('libJit_fx3_awb88a.so', 16576, '79a7794f47c09fb0042547b8a1f336b2b0a74f7d7cbd5cc6b560082f253f04d9'), 'x17': ('libJit_fx3_awb88p.so', 16576, 'e4a217e0d8438bbb0778e7e992a4d45846110cfed40d83f2cc963f683d9d26fd')}
STEPS_MAP = {'awbprio': ('w16',), 'awbprio-putback': ('w17',), 'awbprio-88': ('x16',), 'awbprio-88-putback': ('x17',)}
LEVEL_MAP = {'w16': 7116, 'w17': 7117, 'x16': 7216, 'x17': 7217}


def _dt_needed(raw: bytes) -> list:
    e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 0x36)
    phs = [struct.unpack_from("<IIQQQQQQ", raw, e_phoff + k * e_phentsize) for k in range(e_phnum)]
    dyn = next(p for p in phs if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    va2off = lambda va: next(p[2] + va - p[3] for p in phs if p[0] == 1 and p[3] <= va < p[3] + p[5])
    strtab = va2off(tags[5])
    return [raw[strtab + n:raw.index(b"\0", strtab + n)].decode() for n in needed]


def test_pins_elf_and_unique_levels():
    assert len(set(run_mod.WRITE_STEPS)) == len(run_mod.WRITE_STEPS)
    other_lower = {k.lower() for k in run_mod.WRITE_STEPS if k not in EXPECTED}
    for k in EXPECTED:
        assert k.lower() not in other_lower
    assert len(set(run_mod.LEVELS.values())) == len(run_mod.LEVELS)
    for k, (fname, sz, sha) in EXPECTED.items():
        assert run_mod.WRITE_STEPS[k][:2] == (fname, sha)
        assert run_mod.LEVELS[k] == LEVEL_MAP[k]
        p = HELPER / fname
        assert p.is_file()
        raw = p.read_bytes()
        assert len(raw) == sz <= 65520
        assert hashlib.sha256(raw).hexdigest() == sha
        assert _dt_needed(raw) == ["libsencore.so"]
    for cmd, seq in STEPS_MAP.items():
        assert app_mod.STEPS[cmd] == seq


def test_awbprio_designs_volatile_only():
    for design in ['awbprio97_fx3_v1', 'awbprio88_fx3_v1']:
        d = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        assert d["volatile_ram_only"] is True
        assert d["in_backup_block"] is False
        assert len(d["sites"]) == 3
        assert len(d["guards"]) >= 2
        for s in d["sites"]:
            assert int(s["ram_address"], 16) % 4 == 0

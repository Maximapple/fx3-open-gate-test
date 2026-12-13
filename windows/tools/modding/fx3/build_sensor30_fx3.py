#!/usr/bin/env python3
"""Build merged 4-mode 29.97p (30p) Open Gate sensor designs & headers for Sony FX3 7.02 (and FX3A 2.02).

Generates:
  windows/tools/modding/designs/ogsq_fx3_30_v1.json                  (3840x2560, ratio 16/19, 4-mode NTSC+PAL)
  windows/tools/modding/designs/ogh2816_fx3_30_v1.json               (4224x2816, ratio 27/32, 4-mode NTSC+PAL)
  windows/tools/camera_tests/CT6_memory_read_check/helper/expected_sites_ogsq_fx3_30_v1.h
  windows/tools/camera_tests/CT6_memory_read_check/helper/expected_sites_ogh2816_fx3_30_v1.h

Modes patched (NTSC 59.94 Hz + PAL 50 Hz, MULTI_REC N_RECS=4 REC_VARIANTS=2, REC=0x15c):
  - 0x820  (index 10) + 0x2820 (index 11, SteadyShot Active): 29.97p / 25p open-gate readout (from 0xe011 index 37)
  - 0x8c0  (index 12) + 0x28c0 (index 13, SteadyShot Active): 23.98p / 24p open-gate readout (from 0xe011 index 37)
  - Shared left/right picture records 0xbb31d8 & 0xbb3d90 (from ogsq_fx3_v2 / ogh2816_fx3_v1).

Self-checks against FX3 7.02 cpapp-b.bin in ARM32 Thumb-2 Unicorn:
  1. All 0x820 & 0x8c0 cells and NTSC/PAL stored records match ogsq_fx3_v2 / ogh2816_fx3_v1 bit-for-bit.
  2. Only modes {0x820, 0x2820, 0x8c0, 0x28c0} change across all 40 modes in both NTSC and PAL.
  3. All 4 variant byte sets (NTSC stock/new, PAL stock/new) at rec_offs differ per mode.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
from fractions import Fraction
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
MOD = HERE.parent
DES = MOD / "designs"
ROOT = HERE.parents[3]
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper"

BASE = 0x108000
IMAGE_END = BASE + 15980568
DATA_LO = 0xAEA000
REC_BASE = 0x1FDD574
NMODES = 40
SRC_IDX = 37  # 0xe011
REC_SIZE = 0x15C  # 348 B
K_FRAME = 23
LINES = 122 + 22 + 6 + 8 + 2832 + 8  # 2998

# ARM32 Thumb-2 sensor calc coordinates in FX3 7.02 cpapp-b.bin
CTOR = 0x857E3C
CALC = 0x859D6C
PARAM_OFF = 0x6A0
CFG_OFF = 0x548
LOG_FN = 0x9E6684
OBJ_ADDR = 0x08010000

# Sensor tables (RAM addresses; file_off = ram - BASE)
TBL_IDS = 0xC53790
TBL_COLMAP = (0xC53538, 8)
TBL_RX = (0xC53FB0, 12)
TBL_RX2 = (0xC54910, 16)
TBL_D = (0xC54B90, 28)
TBL_TIM = (0xC54190, 24)
TBL_TIM_B = (0xC54550, 24)
TBL_WIN = (0xD46FAC, 38)
TBL_ST1 = (0xD4759C, 38)
TBL_LC = (0xD47B8C, 14)
TBL_CROP = (0xC53830, 20)
TBL_GEO = (0xBFB188, 12)
TBL_RL = (0xD47DBC, 18)

RUNTIME_OFFS = {
    0, 1, 2, 3, 4, 5, 13, 14, 15, 25, 26, 27, 29, 30, 31,
    66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
}

# (index, mode_id, tim_59_94, tim_50, rl_4words, tim_units_59_94, tim_units_50)
ALL_MODE_TARGETS = [
    (10, 0x820,  (313, 3828, 29, 23),  (313, 4600, 23, 1),    (934, 1127, 728, 728),  1201200, 1440000),
    (11, 0x2820, (313, 3828, 29, 23),  (313, 4600, 23, 1),    (934, 1127, 728, 728),  1201200, 1440000),
    (12, 0x8C0,  (313, 4788, 57, 34),  (313, 4780, 239, 193), (1174, 1172, 728, 728), 1501500, 1500000),
    (13, 0x28C0, (313, 4788, 57, 34),  (313, 4780, 239, 193), (1174, 1172, 728, 728), 1501500, 1500000),
]

VARIANTS = {
    "ogsq_fx3_30_v1": {
        "ref_v2": "ogsq_fx3_v2",
        "title": "3840x2560 Open Gate at 23.98p/24p and 29.97p/25p (0x8c0/0x28c0 + 0x820/0x2820, 4-mode MULTI_REC NTSC+PAL, ratio 16/19)",
        "out_raster": [3840, 2560],
        "aspect_ratio": [16, 19],
        "ratio_tuple": (16, 19),
    },
    "ogh2816_fx3_30_v1": {
        "ref_v2": "ogh2816_fx3_v1",
        "title": "4224x2816 Open Gate at 23.98p/24p and 29.97p/25p (0x8c0/0x28c0 + 0x820/0x2820, 4-mode MULTI_REC NTSC+PAL, ratio 27/32)",
        "out_raster": [4224, 2816],
        "aspect_ratio": [27, 32],
        "ratio_tuple": (27, 32),
    },
}

hx = lambda b: ", ".join(f"0x{x:02x}" for x in b)


def find_cpapp(explicit_path: str | None = None) -> Path:
    cands: list[Path] = []
    if explicit_path:
        cands.append(Path(explicit_path))
    if os.environ.get("FX3_CPAPP_B"):
        cands.append(Path(os.environ["FX3_CPAPP_B"]))
    if os.environ.get("FX3_FW_DIR"):
        d = Path(os.environ["FX3_FW_DIR"])
        cands.extend([d / "nflasha8_unpacked/cpapp-b.bin", d / "nflasha8/cpapp-b.bin"])
    cands.extend([
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/cpapp-b.bin",
    ])
    for p in cands:
        if p.is_file():
            return p
    raise FileNotFoundError("FX3 7.02 cpapp-b.bin not found; pass --cpapp PATH or set FX3_CPAPP_B / FX3_FW_DIR")


def check_row(h: int, v: int, p: int, e: int, units: int) -> None:
    f = Fraction(units, v) - h
    assert 0 < e < p <= 255 and p % 2 == 1 and v % p == 0 and v % 4 == 0, (h, v, p, e)
    assert f == Fraction(e, p) and f.denominator == p, (f, e, p)
    assert v * h < units < v * (h + 1) and h * v + (v // p) * e == units
    assert v >= LINES


def trow(h: int, v: int, p: int, e: int) -> bytes:
    return struct.pack("<3I", h, v, 1 | (p << 8) | (e << 16)) * 2


def run_all_calc(cp: bytes, hz_flag: int = 0, pal_rl_swap: bool = False) -> list[bytes]:
    """Run FX3 7.02 cpapp-b.bin Thumb-2 sensor calculator across all 40 modes."""
    img = bytearray(cp)
    if pal_rl_swap:
        rl_base = TBL_RL[0]
        for i in range(NMODES):
            o10 = rl_base + 18 * i + 10 - BASE
            o12 = rl_base + 18 * i + 12 - BASE
            img[o10 : o10 + 2] = img[o12 : o12 + 2]

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x00100000, 0x03000000, UC_PROT_ALL)
    uc.mem_write(BASE, bytes(img))
    uc.mem_map(OBJ_ADDR, 0x00200000, UC_PROT_ALL)
    uc.mem_map(0x00000000, 0x00010000, UC_PROT_ALL)
    uc.mem_map(0xF0000000, 0x06000000, UC_PROT_ALL)

    uc.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
    uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

    def hk_ret0(u, _a, _s, _):
        u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    for fn in (LOG_FN, 0x52DF3C, 0x52DEC4):
        uc.hook_add(UC_HOOK_CODE, hk_ret0, begin=fn, end=fn + 2)

    HALT = 0x0000F000
    SP = 0x081F0000

    uc.reg_write(UC_ARM_REG_R0, OBJ_ADDR)
    uc.reg_write(UC_ARM_REG_SP, SP)
    uc.reg_write(UC_ARM_REG_LR, HALT | 1)
    uc.emu_start(CTOR | 1, HALT, count=500_000)

    param_ptr = OBJ_ADDR + PARAM_OFF
    uc.mem_write(param_ptr + 0xC, bytes([hz_flag]))
    uc.reg_write(UC_ARM_REG_R0, param_ptr)
    uc.reg_write(UC_ARM_REG_R1, OBJ_ADDR + CFG_OFF)
    uc.reg_write(UC_ARM_REG_SP, SP)
    uc.reg_write(UC_ARM_REG_LR, HALT | 1)
    uc.emu_start(CALC | 1, HALT, count=20_000_000)

    return [bytes(uc.mem_read(REC_BASE + i * REC_SIZE, REC_SIZE)) for i in range(NMODES)]


def build_variant(
    name: str,
    cfg: dict,
    cp_stock: bytes,
    ntsc_stock: list[bytes],
    pal_stock: list[bytes],
) -> tuple[dict, bytes]:
    ref_v2 = json.loads((DES / f"{cfg['ref_v2']}.json").read_text(encoding="utf8"))
    ref_lrc = [p for p in ref_v2["patches"] if p["kind"] == "R"]
    assert len(ref_lrc) == 2

    cp = bytearray(cp_stock)
    patches: list[dict] = []

    def emit(kind: str, ram: int, new: bytes, note: str) -> None:
        fo = ram - BASE
        old = bytes(cp_stock[fo : fo + len(new)])
        assert old != new, f"no-op patch at {ram:#x}: {note}"
        assert bytes(cp[fo : fo + len(new)]) == old, f"double patch at {ram:#x}"
        cp[fo : fo + len(new)] = new
        patches.append({
            "kind": kind,
            "addr": hex(ram),
            "old": old.hex(),
            "new": new.hex(),
            "note": note,
            "where": "file",
        })

    def tbl_ram(tbl: tuple[int, int], idx: int) -> int:
        return tbl[0] + tbl[1] * idx

    for rp in ref_lrc:
        emit("R", int(rp["addr"], 16), bytes.fromhex(rp["new"]), rp["note"])

    src_col = cp_stock[tbl_ram(TBL_COLMAP, SRC_IDX) - BASE : tbl_ram(TBL_COLMAP, SRC_IDX) - BASE + 8]
    src_rx = cp_stock[tbl_ram(TBL_RX, SRC_IDX) - BASE : tbl_ram(TBL_RX, SRC_IDX) - BASE + 12]
    src_rx2 = cp_stock[tbl_ram(TBL_RX2, SRC_IDX) - BASE : tbl_ram(TBL_RX2, SRC_IDX) - BASE + 16]
    src_d = cp_stock[tbl_ram(TBL_D, SRC_IDX) - BASE : tbl_ram(TBL_D, SRC_IDX) - BASE + 28]
    src_win = cp_stock[tbl_ram(TBL_WIN, SRC_IDX) - BASE : tbl_ram(TBL_WIN, SRC_IDX) - BASE + 38]
    src_st1 = cp_stock[tbl_ram(TBL_ST1, SRC_IDX) - BASE : tbl_ram(TBL_ST1, SRC_IDX) - BASE + 38]
    src_lc = cp_stock[tbl_ram(TBL_LC, SRC_IDX) - BASE : tbl_ram(TBL_LC, SRC_IDX) - BASE + 14]
    src_crop = cp_stock[tbl_ram(TBL_CROP, SRC_IDX) - BASE : tbl_ram(TBL_CROP, SRC_IDX) - BASE + 20]
    src_geo = cp_stock[tbl_ram(TBL_GEO, SRC_IDX) - BASE : tbl_ram(TBL_GEO, SRC_IDX) - BASE + 12]

    for idx, mid, tim_t, tim_b_t, rl_t, u_ntsc, u_pal in ALL_MODE_TARGETS:
        assert struct.unpack_from("<I", cp_stock, TBL_IDS + idx * 4 - BASE)[0] == mid
        check_row(*tim_t, u_ntsc)
        check_row(*tim_b_t, u_pal)
        mlab = hex(mid)
        g_hits = [
            a for a in range(TBL_GEO[0] - 0x300, TBL_GEO[0] + 0x300, 12)
            if struct.unpack_from("<I", cp_stock, a - BASE)[0] == mid
        ]
        assert len(g_hits) == 1, (mlab, g_hits)
        emit("S", g_hits[0] + 0xA, src_geo[0xA:0xC], f"{mlab}: geo+0xa -> 0 (V offset -> 0)")
        emit("S", tbl_ram(TBL_COLMAP, idx), src_col[0:4], f"{mlab}: colmap+0 -> 0xe011 value (full height)")
        emit("S", tbl_ram(TBL_CROP, idx) + 0x6, src_crop[0x6:0x8], f"{mlab}: crop+0x6 -> 0xe011 value")
        emit("S", tbl_ram(TBL_CROP, idx) + 0x12, src_crop[0x12:0x14], f"{mlab}: crop+0x12 -> 0xe011 value")
        emit("S", tbl_ram(TBL_RX, idx), src_rx[0:2], f"{mlab}: rx+0 -> 0xe011 value")
        emit("S", tbl_ram(TBL_RX, idx) + 4, src_rx[4:6], f"{mlab}: rx+4 -> 0xe011 value")
        emit("S", tbl_ram(TBL_TIM, idx), trow(*tim_t), f"{mlab}: tim 59.94Hz -> {tim_t}")
        emit("S", tbl_ram(TBL_TIM_B, idx), trow(*tim_b_t), f"{mlab}: tim_b 50Hz -> {tim_b_t}")
        emit("S", tbl_ram(TBL_RX2, idx), src_rx2[0:2], f"{mlab}: rx2+0 -> 0xe011 value")
        emit("S", tbl_ram(TBL_RX2, idx) + 4, src_rx2[4:6], f"{mlab}: rx2+4 -> 0xe011 value")
        emit("S", tbl_ram(TBL_D, idx) + 4, src_d[4:6], f"{mlab}: d+4 -> 0xe011 value")
        emit("S", tbl_ram(TBL_WIN, idx) + 0x12, src_win[0x12:0x16], f"{mlab}: win+0x12 -> 0xe011 value")
        emit("S", tbl_ram(TBL_WIN, idx) + 0x1A, src_win[0x1A:0x1C], f"{mlab}: win+0x1a -> 0xe011 value")
        emit("S", tbl_ram(TBL_ST1, idx) + 0x16, src_st1[0x16:0x18], f"{mlab}: st1+0x16 -> 0xe011 value")
        emit("S", tbl_ram(TBL_ST1, idx) + 0x1A, src_st1[0x1A:0x1C], f"{mlab}: st1+0x1a -> 0xe011 value")
        emit("S", tbl_ram(TBL_ST1, idx) + 0x1E, src_st1[0x1E:0x20], f"{mlab}: st1+0x1e -> 0xe011 value")
        emit("S", tbl_ram(TBL_LC, idx) + 0x8, src_lc[0x8:0xA], f"{mlab}: lc+0x8 -> 0xe011 value")
        emit("S", tbl_ram(TBL_LC, idx) + 0xC, src_lc[0xC:0xE], f"{mlab}: lc+0xc -> 0xe011 value")
        emit("S", tbl_ram(TBL_RL, idx) + 10, struct.pack("<4H", *rl_t), f"{mlab}: rl+10 -> {rl_t}")

    patches.sort(key=lambda p: int(p["addr"], 16))
    spans = [(int(p["addr"], 16), len(p["old"]) // 2) for p in patches]
    assert all(a + la <= b for (a, la), (b, _) in zip(spans, spans[1:])), "overlapping sites!"
    assert len(patches) == 78, f"expected 78 sites, got {len(patches)}"

    # Verify ref_v2 patches are a strict subset of our 78 sites
    v2_set = {(int(p["addr"], 16), p["old"], p["new"]) for p in ref_v2["patches"]}
    cur_set = {(int(p["addr"], 16), p["old"], p["new"]) for p in patches}
    assert v2_set <= cur_set, f"{name}: ref_v2 patches are not a strict subset!"

    # Emulate NTSC and PAL stored records
    ntsc_des = run_all_calc(bytes(cp), hz_flag=0, pal_rl_swap=False)
    pal_des = run_all_calc(bytes(cp), hz_flag=1, pal_rl_swap=True)
    assert [i for i in range(NMODES) if ntsc_des[i] != ntsc_stock[i]] == [10, 11, 12, 13]
    assert [i for i in range(NMODES) if pal_des[i] != pal_stock[i]] == [10, 11, 12, 13]

    r0, r1 = cfg["ratio_tuple"]
    offs: set[int] = {6, 7}
    stored_records: dict[str, dict] = {}
    var_pairs: dict[tuple[str, int], tuple[bytes, bytes]] = {}
    for idx, mid, _, _, _, _, _ in ALL_MODE_TARGETS:
        mode_entry = {"index": idx}
        for sy, st_list, de_list in (("ntsc", ntsc_stock, ntsc_des), ("pal", pal_stock, pal_des)):
            st = st_list[idx]
            de = bytearray(de_list[idx])
            assert st[6] == 1 and st[7] == 1 and de[6] == 1 and de[7] == 1
            de[6], de[7] = r0, r1
            for o in RUNTIME_OFFS:
                de[o] = st[o]
            de_b = bytes(de)
            offs |= {o for o in range(REC_SIZE) if st[o] != de_b[o]}
            var_pairs[(sy, mid)] = (st, de_b)
            mode_entry[sy] = {"stock": st.hex(), "design": de_b.hex()}
        stored_records[hex(mid)] = mode_entry

    rec_offs = sorted(offs)
    assert rec_offs[:2] == [6, 7] and not (set(rec_offs) & RUNTIME_OFFS) and 2 < len(rec_offs) <= 128
    for _, mid, _, _, _, _, _ in ALL_MODE_TARGETS:
        sets = [bytes(b[o] for o in rec_offs) for sy in ("ntsc", "pal") for b in var_pairs[(sy, mid)]]
        assert len(set(sets)) == 4, f"{mid:#x}: NTSC/PAL stock/new byte sets not all distinct"
        for sy in ("ntsc", "pal"):
            stored_records[hex(mid)][sy]["bytes_that_change"] = sum(
                var_pairs[(sy, mid)][0][o] != var_pairs[(sy, mid)][1][o] for o in rec_offs
            )
    # Cross-check 0x820 and 0x8c0 stored records against ref_v2
    for mid_hex in ("0x820", "0x8c0"):
        for sy in ("ntsc", "pal"):
            assert stored_records[mid_hex][sy]["stock"] == ref_v2["stored_records"][mid_hex][sy]["stock"]
            assert stored_records[mid_hex][sy]["design"] == ref_v2["stored_records"][mid_hex][sy]["design"]

    for mid_hex in stored_records:
        stored_records[mid_hex]["offsets_that_differ"] = [hex(o) for o in rec_offs]

    sha = hashlib.sha256(cp_stock).hexdigest()
    mode_ids = sorted([hex(m[1]) for m in ALL_MODE_TARGETS], key=lambda h: int(h, 16))
    design = {
        "design": name,
        "build": "fx3_702",
        "camera": "ILME-FX3 (FX3), firmware 7.02 / ILME-FX3A 2.02",
        "title": cfg["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical FX3 / FX3A hardware",
        "artifact": "cpapp-b.bin",
        "artifact_sha256": sha,
        "generated_by": "windows/tools/modding/fx3/build_sensor30_fx3.py",
        "based_on": [cfg["ref_v2"], "0x28c0/0x2820 SteadyShot Active modes"],
        "out_raster": cfg["out_raster"],
        "aspect_ratio": cfg["aspect_ratio"],
        "mode_ids": mode_ids,
        "modes": mode_ids,
        "record_size": REC_SIZE,
        "rec_offs": rec_offs,
        "summary": {
            "sites": len(patches),
            "bytes": sum(len(p["new"]) // 2 for p in patches),
            "modes": len(ALL_MODE_TARGETS),
            "rec_variants": 2,
            "rec_bytes": len(rec_offs),
        },
        "patches": patches,
        "stored_records": stored_records,
    }
    return design, bytes(cp)


def emit_header(cp_stock: bytes, design: dict) -> tuple[int, int]:
    name = design["design"]
    sha = hashlib.sha256(cp_stock).hexdigest()
    assert design["build"] == "fx3_702" and design["artifact_sha256"] == sha
    sites = sorted((int(p["addr"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])) for p in design["patches"])
    for a, old, new in sites:
        assert len(old) == len(new) and old != new and cp_stock[a - BASE : a - BASE + len(old)] == old
        lo, hi = a & ~63, (a + len(old) + 63) & ~63
        assert hi - lo <= 4096 and DATA_LO <= lo and hi <= IMAGE_END
    assert all(a + len(o) <= b for (a, o, _), (b, _, _) in zip(sites, sites[1:]))

    modes = sorted(int(m, 16) for m in design["stored_records"])
    assert [hex(m) for m in modes] == design["mode_ids"]
    rec_offs = design["rec_offs"]
    ratio = bytes(design["aspect_ratio"])

    out = [
        f"/* Generated by windows/tools/modding/fx3/build_sensor30_fx3.py from modding/designs/{name}.json (FX3 7.02). Do not edit. */",
        f"/* {len(sites)} sites, {sum(len(o) for _, o, _ in sites)} bytes, and the stored records of {', '.join(design['mode_ids'])}. Stock bytes were compared with cpapp-b.bin {sha[:16]}. */",
    ]
    rows = []
    for k, (a, old, new) in enumerate(sites):
        out.append(f"static const u8 site{k}_old[{len(old)}] = {{ {hx(old)} }};")
        out.append(f"static const u8 site{k}_new[{len(new)}] = {{ {hx(new)} }};")
        rows.append(f"    {{ 0x{a:x}, {len(old)}, site{k}_old, site{k}_new, 0, 0 }},")

    stock, new_arr = [], []
    for m in modes:
        sr = design["stored_records"][hex(m)]
        st_m, nw_m = [], []
        for v in ("ntsc", "pal"):
            s = bytes.fromhex(sr[v]["stock"])
            n = bytes.fromhex(sr[v]["design"])
            assert len(s) == len(n) == REC_SIZE and s[6] == s[7] == 1 and n[6:8] == ratio
            assert all(s[k] == n[k] for k in range(REC_SIZE) if k not in rec_offs)
            st_m.append(bytes(s[k] for k in rec_offs))
            nw_m.append(bytes(n[k] for k in rec_offs))
        assert len({st_m[0], st_m[1], nw_m[0], nw_m[1]}) == 4
        stock.append(st_m)
        new_arr.append(nw_m)

    arr = lambda t: "{ " + ", ".join("{ " + ", ".join(f"{{ {hx(v)} }}" for v in m) + " }" for m in t) + " }"
    mode_text_items = ", ".join(f'"{m:#x}"' for m in modes)
    out += [
        "#define MULTI_REC 1",
        f"#define N_RECS {len(modes)}",
        "#define REC_VARIANTS 2",
        '#define REC_VARIANTS_TEXT "NTSC 60 Hz or PAL 50 Hz"',
        f"#define REC_BYTES {len(rec_offs)}",
        f"static const u32 rec_modes[N_RECS] = {{ {', '.join(f'0x{m:x}' for m in modes)} }};",
        f"static const char *const rec_mode_text[N_RECS] = {{ {mode_text_items} }};",
        'static const char *const rec_variant_name[REC_VARIANTS] = { "NTSC (60 Hz)", "PAL (50 Hz)" };',
        f"static const unsigned short rec_offs[REC_BYTES] = {{ {', '.join(f'0x{k:x}' for k in rec_offs)} }};",
        "/* per mode (rec_modes order), per variant (NTSC, PAL): the bytes at rec_offs before and after */",
        f"static const u8 rec_stock[N_RECS][REC_VARIANTS][REC_BYTES] = {arr(stock)};",
        f"static const u8 rec_new[N_RECS][REC_VARIANTS][REC_BYTES] = {arr(new_arr)};",
        f'#define SITES_TEXT "{len(sites)}"',
        f'#define ALL_TEXT "{len(sites) + len(modes)}"',
        "/* offs: null for a site whose `length` bytes all change; else the offsets, inside `length` bytes, of the noffs bytes that change. */",
        "struct cp_site { u64 address; u32 length; const u8 *stock; const u8 *changed; const unsigned short *offs; u32 noffs; };",
        "static const struct cp_site cp_sites[] = {",
    ] + rows + ["};"]
    (HELPER / f"expected_sites_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))
    return len(sites), len(rec_offs)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cpapp", help="Path to FX3 7.02 cpapp-b.bin")
    args = ap.parse_args()

    cp_stock = find_cpapp(args.cpapp).read_bytes()
    ntsc_stock = run_all_calc(cp_stock, hz_flag=0, pal_rl_swap=False)
    pal_stock = run_all_calc(cp_stock, hz_flag=1, pal_rl_swap=True)

    for name, cfg in VARIANTS.items():
        design, _ = build_variant(name, cfg, cp_stock, ntsc_stock, pal_stock)
        (DES / f"{name}.json").write_bytes((json.dumps(design, indent=1) + "\n").encode("utf8"))
        ns, nr = emit_header(cp_stock, design)
        print(f"wrote {name}: sites={ns} bytes={design['summary']['bytes']} modes={design['mode_ids']} rec_bytes={nr}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Generate hs10bit_fx3_v1 and ntscpal_fx3_v1 design JSONs, PB_H headers, and libJit_fx3_{HS,NP}{36,37,38}.so for FX3 7.02 / FX3A 2.02.

Implements Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  1. hs10bit_fx3_v1 (65 sites, 260 bytes): suppresses XAVC HS 4:2:2 10bit playback environment caution
     0x3bd -> 0x407 (CAUTION_ID_NO_CAUTION_DISPLAY) across 2 callers, 8 getters, 45 option-row ctors
     in .text (55 seg0 sites), and 10 .data.rel.ro option rows. Takes effect immediately in RAM.
  2. ntscpal_fx3_v1 (2 sites, 8 bytes): skips "Running on NTSC." (0x300) / "Running on PAL." (0x308) modal
     checks in rep_boot_controller::init. Applies to warm standby/resume cycles only (not cold boot).

Zero flash, NAND, Backup.bin, or sdboot-loader writes.
OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Usage:
  python build_suppress_popups_fx3.py [--appfw PATH] [--compile]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
S3 = CT6 / "helper_fx3"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
PB_C = HERE / "suppress_popups_pb.c"

APPFW_SHA256 = "545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f"
SEG1_VA_START = 0x03D20000
SEG1_FOFF_START = 0x03D10000
SEG1_DELTA = SEG1_VA_START - SEG1_FOFF_START


def va_to_foff(va: int) -> int:
    return va if va < SEG1_VA_START else va - SEG1_DELTA


NTSCPAL_PATCHES = [
    ("NTSCPAL-boot-1", 0x02325170, "f5300034", "87010014", "rep_boot_controller::init", "cbz w21, #0x232578c -> b #0x232578c (skip NTSC/PAL modal 1)"),
    ("NTSCPAL-boot-2", 0x02325640, "35040034", "21000014", "rep_boot_controller::init", "cbz w21, #0x23256c4 -> b #0x23256c4 (skip NTSC/PAL modal 2)"),
]

NTSCPAL_GUARDS = [
    (0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x02325160, 16, "572a1894150040b9e00313aa52f21d94", "rep_boot_controller::init NTSC/PAL site 1 pre-guard"),
    (0x02325174, 16, "a0af40b9e00400341f040071e0040054", "rep_boot_controller::init NTSC/PAL site 1 post-guard"),
    (0x02325630, 16, "23291894150040b9e00313aa1ef11d94", "rep_boot_controller::init NTSC/PAL site 2 pre-guard"),
    (0x02325644, 16, "a0af40b9600300341f04007160030054", "rep_boot_controller::init NTSC/PAL site 2 post-guard"),
]

CTOR_SPECS = [
    ("HS10-ctor-1", 0x02054D88, "a3778052", "e3808052", "option_row_ctor_1", "mov w3, #0x3bd -> mov w3, #0x407", "42c03291e40314aa62b200f9e20316aa"),
    ("HS10-ctor-2", 0x02054DAC, "a3778052", "e3808052", "option_row_ctor_2", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae00312aae10317aa"),
    ("HS10-ctor-3", 0x02054DCC, "a3778052", "e3808052", "option_row_ctor_3", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030faae10317aa"),
    ("HS10-ctor-4", 0x02054DEC, "a3778052", "e3808052", "option_row_ctor_4", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030eaae10317aa"),
    ("HS10-ctor-5", 0x02054E0C, "a3778052", "e3808052", "option_row_ctor_5", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030daae10317aa"),
    ("HS10-ctor-6", 0x02054E2C, "a3778052", "e3808052", "option_row_ctor_6", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030caae10317aa"),
    ("HS10-ctor-7", 0x02054E4C, "a3778052", "e3808052", "option_row_ctor_7", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030baae10317aa"),
    ("HS10-ctor-8", 0x02054E6C, "a3778052", "e3808052", "option_row_ctor_8", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae0030aaae10317aa"),
    ("HS10-ctor-9", 0x02054E8C, "a3778052", "e3808052", "option_row_ctor_9", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae00309aae10317aa"),
    ("HS10-ctor-10", 0x02054EAC, "a3778052", "e3808052", "option_row_ctor_10", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae00308aae10317aa"),
    ("HS10-ctor-11", 0x02054ECC, "a3778052", "e3808052", "option_row_ctor_11", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae00307aae10317aa"),
    ("HS10-ctor-12", 0x02054EEC, "a3778052", "e3808052", "option_row_ctor_12", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae00306aae10317aa"),
    ("HS10-ctor-13", 0x02054F08, "a3778052", "e3808052", "option_row_ctor_13", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aae0031caa"),
    ("HS10-ctor-14", 0x02054F28, "a3778052", "e3808052", "option_row_ctor_14", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aae0031baa"),
    ("HS10-ctor-15", 0x02054F48, "a3778052", "e3808052", "option_row_ctor_15", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aae0031aaa"),
    ("HS10-ctor-16", 0x02054F68, "a3778052", "e3808052", "option_row_ctor_16", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aae00319aa"),
    ("HS10-ctor-17", 0x02054F88, "a3778052", "e3808052", "option_row_ctor_17", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aae00318aa"),
    ("HS10-ctor-18", 0x02054FAC, "a3778052", "e3808052", "option_row_ctor_18", "mov w3, #0x3bd -> mov w3, #0x407", "6002078be40314aae20316aae10317aa"),
    ("HS10-ctor-19", 0x02054FCC, "a3778052", "e3808052", "option_row_ctor_19", "mov w3, #0x3bd -> mov w3, #0x407", "6002088be40314aae20316aae10317aa"),
    ("HS10-ctor-20", 0x02054FEC, "a3778052", "e3808052", "option_row_ctor_20", "mov w3, #0x3bd -> mov w3, #0x407", "6002098be40314aae20316aae10317aa"),
    ("HS10-ctor-21", 0x0205500C, "a3778052", "e3808052", "option_row_ctor_21", "mov w3, #0x3bd -> mov w3, #0x407", "60020a8be40314aae20316aae10317aa"),
    ("HS10-ctor-22", 0x0205502C, "a3778052", "e3808052", "option_row_ctor_22", "mov w3, #0x3bd -> mov w3, #0x407", "60020b8be40314aae20316aae10317aa"),
    ("HS10-ctor-23", 0x0205504C, "a3778052", "e3808052", "option_row_ctor_23", "mov w3, #0x3bd -> mov w3, #0x407", "60020c8be40314aae20316aae10317aa"),
    ("HS10-ctor-24", 0x0205506C, "a3778052", "e3808052", "option_row_ctor_24", "mov w3, #0x3bd -> mov w3, #0x407", "60020d8be40314aae20316aae10317aa"),
    ("HS10-ctor-25", 0x0205508C, "a3778052", "e3808052", "option_row_ctor_25", "mov w3, #0x3bd -> mov w3, #0x407", "60020e8be40314aae20316aae10317aa"),
    ("HS10-ctor-26", 0x020550AC, "a3778052", "e3808052", "option_row_ctor_26", "mov w3, #0x3bd -> mov w3, #0x407", "60020f8be40314aae20316aae10317aa"),
    ("HS10-ctor-27", 0x020550CC, "a3778052", "e3808052", "option_row_ctor_27", "mov w3, #0x3bd -> mov w3, #0x407", "6002108be40314aae20316aae10317aa"),
    ("HS10-ctor-28", 0x020550EC, "a3778052", "e3808052", "option_row_ctor_28", "mov w3, #0x3bd -> mov w3, #0x407", "6002118be40314aae20316aae10317aa"),
    ("HS10-ctor-29", 0x0205510C, "a3778052", "e3808052", "option_row_ctor_29", "mov w3, #0x3bd -> mov w3, #0x407", "6002128be40314aae20316aae10317aa"),
    ("HS10-ctor-30", 0x02055128, "a3778052", "e3808052", "option_row_ctor_30", "mov w3, #0x3bd -> mov w3, #0x407", "e50315aae40314aae20316aae10317aa"),
    ("HS10-ctor-31", 0x02055144, "a3778052", "e3808052", "option_row_ctor_31", "mov w3, #0x3bd -> mov w3, #0x407", "e50315aae40314aae20316aae10317aa"),
    ("HS10-ctor-32", 0x02055160, "a3778052", "e3808052", "option_row_ctor_32", "mov w3, #0x3bd -> mov w3, #0x407", "e50315aae40314aae20316aae10317aa"),
    ("HS10-ctor-33", 0x0205517C, "a3778052", "e3808052", "option_row_ctor_33", "mov w3, #0x3bd -> mov w3, #0x407", "e50315aae40314aae20316aae10317aa"),
    ("HS10-ctor-34", 0x02055198, "a3778052", "e3808052", "option_row_ctor_34", "mov w3, #0x3bd -> mov w3, #0x407", "e50315aae40314aae20316aae10317aa"),
    ("HS10-ctor-35", 0x020551B8, "a3778052", "e3808052", "option_row_ctor_35", "mov w3, #0x3bd -> mov w3, #0x407", "60021e8be40314aae20316aae10317aa"),
    ("HS10-ctor-36", 0x020551D8, "a3778052", "e3808052", "option_row_ctor_36", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aa6002008b"),
    ("HS10-ctor-37", 0x020551F8, "a3778052", "e3808052", "option_row_ctor_37", "mov w3, #0x3bd -> mov w3, #0x407", "6002068be40314aae20316aae10317aa"),
    ("HS10-ctor-38", 0x02055218, "a3778052", "e3808052", "option_row_ctor_38", "mov w3, #0x3bd -> mov w3, #0x407", "6002078be40314aae20316aae10317aa"),
    ("HS10-ctor-39", 0x02055238, "a3778052", "e3808052", "option_row_ctor_39", "mov w3, #0x3bd -> mov w3, #0x407", "6002088be40314aae20316aae10317aa"),
    ("HS10-ctor-40", 0x02055258, "a3778052", "e3808052", "option_row_ctor_40", "mov w3, #0x3bd -> mov w3, #0x407", "6002098be40314aae20316aae10317aa"),
    ("HS10-ctor-41", 0x02055278, "a3778052", "e3808052", "option_row_ctor_41", "mov w3, #0x3bd -> mov w3, #0x407", "60020a8be40314aae20316aae10317aa"),
    ("HS10-ctor-42", 0x02055298, "a3778052", "e3808052", "option_row_ctor_42", "mov w3, #0x3bd -> mov w3, #0x407", "60020b8be40314aae20316aae10317aa"),
    ("HS10-ctor-43", 0x020552B8, "a3778052", "e3808052", "option_row_ctor_43", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aa00603191"),
    ("HS10-ctor-44", 0x020552D8, "a3778052", "e3808052", "option_row_ctor_44", "mov w3, #0x3bd -> mov w3, #0x407", "e40314aae20316aae10317aa00c03291"),
    ("HS10-ctor-45", 0x020554E0, "a5778052", "e5808052", "option_row_ctor_45", "mov w5, #0x3bd -> mov w5, #0x407", "fd030091f30b00f9f30300aa600000b4"),
]

DATA_ROW_SPECS = [
    ("HS10-opt-1", 0x043E9B54, "76691c02ffffffff256f1c02ffffffff"),
    ("HS10-opt-2", 0x043E9C84, "fc6f1c02ffffffff0d7b1c02ffffffff"),
    ("HS10-opt-3", 0x043EEC5C, "76691c02ffffffff256f1c02ffffffff"),
    ("HS10-opt-4", 0x043EED8C, "fc6f1c02ffffffff0d7b1c02ffffffff"),
    ("HS10-opt-5", 0x043F347C, "a16e1c02fffffffff97a1c02ffffffff"),
    ("HS10-opt-6", 0x043F35AC, "76691c02ffffffff256f1c02ffffffff"),
    ("HS10-opt-7", 0x043F8824, "796a1c02ffffffff7f701c02ffffffff"),
    ("HS10-opt-8", 0x043F89EC, "a16e1c02fffffffff97a1c02ffffffff"),
    ("HS10-opt-9", 0x043F8B1C, "76691c02ffffffff256f1c02ffffffff"),
    ("HS10-opt-10", 0x043FC5AC, "796a1c02ffffffff7f701c02ffffffff"),
]

HS10BIT_PATCHES = [
    ("HS10-fmt-branch", 0x01CCC8D0, "e1020054", "17000014", "FileFormatSelect", "b.ne #0x1ccc92c -> b #0x1ccc92c (skip 0x3bd push on 0xb4)"),
    ("HS10-rec-branch", 0x01CDB934, "81040054", "24000014", "RecSettingSelect", "b.ne #0x1cdb9c4 -> b #0x1cdb9c4 (skip 0x3bd push on 0xb4)"),
    ("HS10-get-1", 0x01E55F78, "a0778052", "e0808052", "caution_getter_1", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-2", 0x01E55FF4, "a0778052", "e0808052", "caution_getter_2", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-3", 0x01E5607C, "a0778052", "e0808052", "caution_getter_3", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-4", 0x01E560CC, "a0778052", "e0808052", "caution_getter_4", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-5", 0x01E56108, "a1778052", "e1808052", "caution_getter_5", "mov w1, #0x3bd -> mov w1, #0x407"),
    ("HS10-get-6", 0x01E56160, "a0778052", "e0808052", "caution_getter_6", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-7", 0x01E561B0, "a0778052", "e0808052", "caution_getter_7", "mov w0, #0x3bd -> mov w0, #0x407"),
    ("HS10-get-8", 0x01E561EC, "a1778052", "e1808052", "caution_getter_8", "mov w1, #0x3bd -> mov w1, #0x407"),
    *[(pid, va, old_h, new_h, fn, note) for pid, va, old_h, new_h, fn, note, _ in CTOR_SPECS],
    *[(pid, va, "bd030000", "07040000", "option_row_table", "option-row caution_id 0x3bd -> 0x407 (.data.rel.ro)") for pid, va, _ in DATA_ROW_SPECS],
]

HS10BIT_GUARDS = [
    (0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x01CCC8C0, 16, "64ff2b94e00313aad76b2a94ffd20271", "File Format 0xb4 pre-guard"),
    (0x01CCC8D4, 16, "a0778052e30313aaa2130191a1030191", "File Format 0xb4 post-guard"),
    (0x01CDB924, 16, "4bc32b94e00313aabe2f2a94dfd20271", "Rec Setting 0xb4 pre-guard"),
    (0x01CDB938, 16, "a07780529642409195424091b8030191", "Rec Setting 0xb4 post-guard"),
    (0x01E55F68, 16, "e00313aad22e31949f120071a14e8052", "caution getter 1 pre-guard"),
    (0x01E55FE4, 16, "e00313aab02f3194347d2b94ddffff17", "caution getter 2 pre-guard"),
    (0x01E5606C, 16, "800000547f420071e080805241000054", "caution getter 3 pre-guard"),
    (0x01E560BC, 16, "800000547f5e0071e080805241000054", "caution getter 4 pre-guard"),
    (0x01E560F8, 16, "140040b9e00313aa6d2e31949f120071", "caution getter 5 pre-guard"),
    (0x01E56150, 16, "800000547f420071e080805241000054", "caution getter 6 pre-guard"),
    (0x01E561A0, 16, "800000547f5e0071e080805241000054", "caution getter 7 pre-guard"),
    (0x01E561DC, 16, "140040b9e00313aa342e31949f120071", "caution getter 8 pre-guard"),
    *[(va - 16, 16, pre_h, f"{fn} pre-guard") for _, va, _, _, fn, _, pre_h in CTOR_SPECS],
    *[(va - 16, 16, pre_h, f"{pid} pre-guard (.data.rel.ro)") for pid, va, pre_h in DATA_ROW_SPECS],
]

SPECS = {
    "hs10bit_fx3_v1": {
        "title": "Suppress XAVC HS 4:2:2 10bit caution popup (0x3bd -> 0x407, volatile RAM)",
        "timing_note": "Takes effect immediately in RAM; cold boot restores stock.",
        "caution_ids": {"hs10bit": "0x3bd", "no_caution": "0x407"},
        "prefix": "HS",
        "patches": HS10BIT_PATCHES,
        "guards": HS10BIT_GUARDS,
    },
    "ntscpal_fx3_v1": {
        "title": "Suppress NTSC/PAL boot modal popups (0x300/0x308, volatile RAM, warm resume only)",
        "timing_note": "Applies to warm standby/resume cycles only (not cold boot).",
        "caution_ids": {"ntsc": "0x300", "pal": "0x308"},
        "prefix": "NP",
        "patches": NTSCPAL_PATCHES,
        "guards": NTSCPAL_GUARDS,
    },
}


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def verify_layout_and_binary(design_name: str, appfw_path: Path | None) -> None:
    spec = SPECS[design_name]
    covered: set[int] = set()
    for pid, va, old_hex, new_hex, _, _ in spec["patches"]:
        foff = va_to_foff(va)
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex, pid
        for b in range(foff, foff + 4):
            assert b not in covered, f"{design_name}: overlapping patch byte at foff 0x{b:x}"
            covered.add(b)
    for va, ln, exp_hex, note in spec["guards"]:
        foff = va_to_foff(va)
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_hex)) == ln, note
        for b in range(foff, foff + ln):
            assert b not in covered, f"{design_name}: guard {note} overlaps patch at foff 0x{b:x}"

    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for va, ln, exp_hex, note in spec["guards"]:
        foff = va_to_foff(va)
        if raw[foff:foff + ln] != bytes.fromhex(exp_hex):
            raise SystemExit(f"{design_name} guard mismatch at va=0x{va:x} foff=0x{foff:x} ({note})")
    for pid, va, old_hex, _, _, _ in spec["patches"]:
        foff = va_to_foff(va)
        if raw[foff:foff + 4] != bytes.fromhex(old_hex):
            raise SystemExit(f"{design_name} site mismatch at va=0x{va:x} foff=0x{foff:x} ({pid})")


def write_design(design_name: str) -> str:
    spec = SPECS[design_name]
    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "fx3_702",
        "camera": "ILME-FX3 7.02 / ILME-FX3A 2.02",
        "title": spec["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "timing_note": spec["timing_note"],
        "target_library": "appFw.so",
        "persistent_writes": False,
        "caution_ids": spec["caution_ids"],
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < SEG1_VA_START else "data.rel.ro",
                "function": fn,
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "old": old_hex,
                "new": new_hex,
                "code": va < SEG1_VA_START,
                "note": note,
            }
            for pid, va, old_hex, new_hex, fn, note in spec["patches"]
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_hex,
                "note": note,
            }
            for va, ln, exp_hex, note in spec["guards"]
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS_DIR / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* guard: {note} */"
        for va, ln, exp_hex, note in spec["guards"] if va < SEG1_VA_START
    ] + [
        f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */"
        for pid, va, old_hex, new_hex, _, _ in spec["patches"] if va < SEG1_VA_START
    ]
    ds_items = [
        (va, ln, 0, exp_hex, "00" * ln, f"guard: {note}")
        for va, ln, exp_hex, note in spec["guards"] if va >= SEG1_VA_START
    ] + [
        (va, 4, 1, old_hex, new_hex, pid)
        for pid, va, old_hex, new_hex, _, _ in spec["patches"] if va >= SEG1_VA_START
    ]
    ds_entries = [
        f"    {{ 0x{va:x}, {ln}, {kind}, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {note} */"
        for va, ln, kind, old_h, new_h, note in ds_items
    ]
    ds_foffs = [f"    0x{va_to_foff(va):x}, /* 0x{va:x} */" for va, *_ in ds_items]
    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    hdr = "\n".join([
        "/* Generated by contrib/fx3/suppress_popups/build_suppress_popups_fx3.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILME-FX3 7.02). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        f"#define PB_N_DS {len(ds_entries)}",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *(
            ["static const struct pb_site pb_ds[PB_N_DS] = {", *ds_entries, "};",
             "static const u32 pb_ds_foff[PB_N_DS] = {", *ds_foffs, "};"]
            if ds_entries else
            ["static const struct pb_site pb_ds[1] = { { 0 } };", "static const u32 pb_ds_foff[1] = { 0 };"]
        ),
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    prefix = SPECS[design_name]["prefix"]
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = S3 / f"libJit_fx3_{prefix}{lvl}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{prefix}{lvl} size={out_so.stat().st_size} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build hs10bit_fx3_v1 and ntscpal_fx3_v1 designs and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional FX3 7.02 appFw.so path for verification")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_fx3_{HS,NP}{36,37,38}.so via ziglang")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["FX3_APPFW"]) if os.environ.get("FX3_APPFW") else None)
    for design_name in SPECS:
        verify_layout_and_binary(design_name, appfw_path)
        build_id = write_design(design_name)
        print(f"wrote {design_name} build_id={build_id}")
        if args.compile:
            compile_libs(design_name, build_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

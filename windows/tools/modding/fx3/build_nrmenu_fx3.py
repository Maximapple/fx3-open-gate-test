#!/usr/bin/env python3
"""Build nrmenu_fx3_v1 design JSON and expected_pb_nrmenu_fx3_v1.h for FX3 7.02.

RAM-only native menu item ('Video NR' on leaf 0x4373528 / group 806 [0x326] ->
Setup > Display Option and Custom Key > Shooting group 0x309a29c gid=0x03 slot 6,
rows 2395..2399) + appFw.so 2560p playback classifier bypass (0x27043b8..0x27043c4,
0x2a4f28c, 0x2a4f294). Uses the async/cache-safe v2 nr_menu block.
Offline-emulated only, not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[4]
SRC = ROOT / "windows/tools/modding/fx3/nr_menu.c"
DESIGN_OUT = ROOT / "windows/tools/modding/designs/nrmenu_fx3_v1.json"
HEADER_OUT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/expected_pb_nrmenu_fx3_v1.h"

APPFW_SHA256 = "545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f"
RW_DELTA = 0x10000

# Forbidden addresses/strings that must never appear inside PB_BLOCK:
FORBIDDEN_U32 = (0x01E44ABC, 0x01E4F114)  # stock 0x5e2 setter & commit
FORBIDDEN_STRINGS = (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload")

# seg0 (PT_LOAD[0], file_off == VA) guards:
S0_GUARDS = [
    (0x0000000, 16, bytes.fromhex("7f454c46020101030000000000000000"), "ELF64 header magic"),
    (0x3097D40, 16, bytes.fromhex("00000000000000000600000002000000"), "custom-key table header and tab count (6)"),
    (0x309A290, 16, bytes.fromhex("00000000000000000000000003000000"), "custom-key table group 0x03 pre-guard"),
    (0x27043A0, 16, bytes.fromhex("e0c79f1ac0035fd600e001511fdc1f71"), "playback 4K height classifier guard"),
    (0x2A4F270, 16, bytes.fromhex("00008052a90100545fbc2171e3df8152"), "playback resolution classify pre-guard"),
    (0x2A4F2A0, 16, bytes.fromhex("c0035fd660008052c0035fd600047839"), "playback resolution classify post-guard"),
]

# seg0 patches: Custom Key group 0x03 (Shooting) free slot 6 (data index 0x326 -> group 806) + 2560p playback classifier
S0_PATCHES = [
    (0x309A5C0, "00000000", "26030000", "custom-key group 0x03 slot 6: data index 0x326 (Video NR)"),
    (0x309A618, "0000000000000000000000000000", "0101000000010101000000010000", "custom-key group 0x03 slot 6 column-6 key types"),
    (0x309A2A4, "06000000", "07000000", "custom-key group 0x03 item count 6 -> 7"),
    (0x27043B8, "1fc02171", "00c02151", "playback height 2160..2560 check: sub w0, w0, #0x870"),
    (0x27043BC, "e0179f1a", "1f400671", "playback height 2160..2560 check: cmp w0, #0x190"),
    (0x27043C0, "c0035fd6", "fcffff17", "playback height 2160..2560 check: b 0x27043b0"),
    (0x27043C4, "00c42151", "00042851", "playback height >2560 bucket: sub w0, w0, #0xa01"),
    (0x2A4F28C, "5fc02171", "5f002871", "classify resolution 2160..2560 cmp w2, #0xa00"),
    (0x2A4F294, "2000407a", "2090407a", "classify resolution 2160..2560 ccmp ls"),
]

# seg1 (PT_LOAD[1], file_off = VA - 0x10000): leaf 0x4373528 + rows 2395..2399
DS_GUARDS = [
    (0x4373568, 8, bytes.fromhex("ffffffffe2050000"), "leaf 806 +0x40 setting 0x5e2 guard"),
    (0x4377570, 8, bytes.fromhex("00000000e2050000"), "row 2395 value 0 & setting 0x5e2 guard"),
    (0x4377608, 8, bytes.fromhex("01000000e2050000"), "row 2396 value 1 & setting 0x5e2 guard"),
    (0x43776A0, 8, bytes.fromhex("02000000e2050000"), "row 2397 value 2 & setting 0x5e2 guard"),
    (0x4377738, 8, bytes.fromhex("03000000e2050000"), "row 2398 value 3 & setting 0x5e2 guard"),
    (0x43777D0, 8, bytes.fromhex("04000000e2050000"), "row 2399 value 4 & setting 0x5e2 guard"),
]

DS_PATCHES = [
    # rows 2395..2399 col-6 (model_idx=6) shown flag (+0x21 = +0x1b + 6)
    (0x4377551, "00", "01", "row 2395 +0x21 col-6 flag 0 -> 1"),
    (0x43775E9, "00", "01", "row 2396 +0x21 col-6 flag 0 -> 1"),
    (0x4377681, "00", "01", "row 2397 +0x21 col-6 flag 0 -> 1"),
    (0x4377719, "00", "01", "row 2398 +0x21 col-6 flag 0 -> 1"),
    (0x43777B1, "00", "01", "row 2399 +0x21 col-6 flag 0 -> 1"),
    # leaf 806 (+0x18 press/release events from unused donor group 0x1b [27], +0x24 key screen, +0x31 col-6 [+0x2b+6], +0x34 count 7->5)
    (0x4373540, "0500000005000000", "78001c0079001c00", "leaf 806 press/release events 0x1c0078/0x1c0079"),
    (0x437354C, "07040000", "b1000000", "leaf 806 key selector screen 0x407 -> 0xb1"),
    (0x4373559, "00", "01", "leaf 806 +0x31 col-6 flag 0 -> 1"),
    (0x437355C, "07000000", "05000000", "leaf 806 row count 7 -> 5"),
]

# M-label text slots in seg1 (kind = 2; help_va stays 0xffffffff stock)
DS_LABELS = [
    (0x4377534, "08721c02", "row 2395 +0x4 (text) -> Stock NR"),
    (0x43775CC, "12611c02", "row 2396 +0x4 (text) -> NR Off"),
    (0x4377664, "9d781c02", "row 2397 +0x4 (text) -> NR+LIM Off"),
    (0x43776FC, "10681c02", "row 2398 +0x4 (text) -> 3DNR Off"),
    (0x4377794, "60641c02", "row 2399 +0x4 (text) -> Spatial Off"),
]

# Callback pointers in seg1: (va, old_target_in_appfw, sym_name, note)
PTR_SPECS = [
    (0x4373580, 0x01E00FA8, "nr_get", "leaf 806 +0x58 getter"),
    (0x4373588, 0x01E44ABC, "nr_set", "leaf 806 +0x60 setter"),
    (0x4373590, 0x01E4F114, "nr_commit", "leaf 806 +0x68 commit"),
    (0x43735B0, 0x01E00DE8, "nr_avail", "leaf 806 +0x88 availability"),
    (0x43775A8, 0x01E00F70, "nr_avail", "row 2395 +0x78 inhibit"),
    (0x4377640, 0x01E00F38, "nr_avail", "row 2396 +0x78 inhibit"),
    (0x43776D8, 0x01E00F00, "nr_avail", "row 2397 +0x78 inhibit"),
    (0x4377770, 0x01E00EC8, "nr_avail", "row 2398 +0x78 inhibit"),
    (0x4377808, 0x01E00E90, "nr_avail", "row 2399 +0x78 inhibit"),
]

# event_container (0x78ab0a0): remap unused donor group 27 (0x1b, col6=0) events 0x1c0078 / 0x1c0079 -> 806 (0x326)
TREES = [
    (0x78AB0A0, 0x1C0078, 27, 806, "event->group: press 0x1c0078 -> Video NR group 806"),
    (0x78AB0A0, 0x1C0079, 27, 806, "event->group: release 0x1c0079 -> Video NR group 806"),
]


def compile_block() -> tuple[bytes, dict[str, int]]:
    zig = [sys.executable, "-m", "ziglang"]
    lds = (
        "ENTRY(nr_get)\nSECTIONS {\n  . = 0;\n  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
        "  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.data*) *(.bss*) *(.got*) }\n}\n"
    )
    cflags = [
        "-target", "aarch64-linux-gnu", "-Oz", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fPIE", "-fno-plt", "-ffixed-x18", "-mgeneral-regs-only", "-fno-asynchronous-unwind-tables",
        "-ffunction-sections", "-Wall", "-Wextra", "-Werror",
    ]

    def build_once(offs: dict[str, int]) -> tuple[bytes, dict[str, int]]:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / "nr_menu.c"
            src.write_bytes(SRC.read_bytes())
            (tdp / "link.ld").write_text(lds, encoding="ascii")
            obj, elf = tdp / "m.o", tdp / "m.elf"
            defs = [
                f"-DNR_E_AVAIL={offs['nr_avail']}u",
                f"-DNR_E_GET={offs['nr_get']}u",
                f"-DNR_E_SET={offs['nr_set']}u",
                f"-DNR_E_COMMIT={offs['nr_commit']}u",
                f"-DNR_E_COND={offs['nr_cond']}u",
            ]
            subprocess.run(zig + ["cc"] + cflags + defs + ["-c", str(src), "-o", str(obj)], check=True)
            subprocess.run(zig + ["cc", "-target", "aarch64-linux-gnu", "-nostdlib", "-static", "-Wl,-T," + str(tdp / "link.ld"), str(obj), "-o", str(elf)], check=True)
            ef = ELFFile(io.BytesIO(elf.read_bytes()))
            text = ef.get_section_by_name(".text")
            assert text["sh_addr"] == 0
            bad = [s.name for s in ef.iter_sections() if s.name.startswith(".rela") or s.name in (".got", ".data", ".bss", ".dynamic")]
            assert not bad, f"Unexpected sections in block: {bad}"
            sym = {s.name: s["st_value"] for s in ef.get_section_by_name(".symtab").iter_symbols() if s.name}
            return text.data(), sym

    _, s1 = build_once({k: 0 for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")})
    blob, sym = build_once(s1)
    assert all(sym[k] == s1[k] for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond"))
    for fu in FORBIDDEN_U32:
        if struct.pack("<I", fu) in blob:
            raise SystemExit(f"Forbidden Sony callback 0x{fu:x} found inside compiled block")
    for fs in FORBIDDEN_STRINGS:
        if fs in blob:
            raise SystemExit(f"Forbidden string {fs!r} found inside compiled block")
    return blob, sym


def verify_disjoint_from_other_appfw_designs() -> None:
    ours = (
        [(va, va + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in S0_PATCHES]
        + [(va - RW_DELTA, va - RW_DELTA + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in DS_PATCHES]
        + [(va - RW_DELTA, va - RW_DELTA + 4, hex(va)) for va, _, _ in DS_LABELS]
        + [(va - RW_DELTA, va - RW_DELTA + 8, hex(va)) for va, *_ in PTR_SPECS]
    )
    for jf in sorted((ROOT / "windows/tools/modding/designs").glob("*.json")):
        if jf == DESIGN_OUT:
            continue
        other = json.loads(jf.read_text(encoding="utf8"))
        if other.get("target_library") != "appFw.so":
            continue
        other_spans = []
        for key in ("patches", "s0_patches", "ds_patches", "label_slots"):
            for it in other.get(key, []):
                off = int(it["file_off"], 16)
                ln = len(bytes.fromhex(it["old"])) if isinstance(it.get("old"), str) else int(it.get("length", 4))
                other_spans.append((off, off + ln, jf.name))
        for os_, oe, ova in ours:
            for ds, de, name in other_spans:
                if os_ < de and ds < oe:
                    raise SystemExit(f"Range overlap between nrmenu {ova} and {name}")


def verify_against_appfw(appfw_path: Path | None) -> None:
    s0_patch_ranges = [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in S0_PATCHES]
    for go, gl, _, gn in S0_GUARDS:
        for po, pe, pn in s0_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg0 guard {go:#x} ({gn}) overlaps {pn}")
    ds_patch_ranges = (
        [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in DS_PATCHES]
        + [(va, va + 4, n) for va, _, n in DS_LABELS]
        + [(va, va + 8, n) for va, *_, n in PTR_SPECS]
    )
    for go, gl, _, gn in DS_GUARDS:
        for po, pe, pn in ds_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg1 guard {go:#x} ({gn}) overlaps {pn}")
    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    ef = ELFFile(io.BytesIO(raw))
    rels = {}
    for rel in ef.get_section_by_name(".rela.dyn").iter_relocations():
        if rel["r_info_type"] == 1027:
            rels[rel["r_offset"]] = rel["r_addend"]
    for off, length, expected, note in S0_GUARDS:
        if raw[off:off + length] != expected:
            raise SystemExit(f"seg0 guard mismatch at {off:#x} ({note})")
    for va, old_h, _, note in S0_PATCHES:
        ob = bytes.fromhex(old_h)
        if raw[va:va + len(ob)] != ob:
            raise SystemExit(f"seg0 site mismatch at {va:#x} ({note})")
    for va, length, expected, note in DS_GUARDS:
        fo = va - RW_DELTA
        if raw[fo:fo + length] != expected:
            raise SystemExit(f"seg1 guard mismatch at {va:#x} ({note})")
    for va, old_h, _, note in DS_PATCHES:
        fo, ob = va - RW_DELTA, bytes.fromhex(old_h)
        if raw[fo:fo + len(ob)] != ob:
            raise SystemExit(f"seg1 site mismatch at {va:#x} ({note})")
    for va, old_h, note in DS_LABELS:
        fo, ob = va - RW_DELTA, bytes.fromhex(old_h)
        if raw[fo:fo + len(ob)] != ob:
            raise SystemExit(f"label mismatch at {va:#x} ({note})")
    for va, old_t, _, note in PTR_SPECS:
        got = rels.get(va)
        if got != old_t:
            raise SystemExit(f"ptr reloc mismatch at {va:#x} ({note}): got {got}, expected {old_t:#x}")


def fmt16(b: bytes) -> str:
    arr = list(b) + [0] * (16 - len(b))
    return "{ " + ", ".join(f"0x{x:02x}" for x in arr) + " }"


def write_outputs(blob: bytes, sym: dict[str, int]) -> None:
    design = {
        "schema_version": 1,
        "design": "nrmenu_fx3_v1",
        "build": "fx3_702",
        "camera": "ILME-FX3 (FX3), firmware 7.02 (and byte-identical appFw.so bodies; FX3A 2.02 guarded live)",
        "title": "RAM-only Video NR native menu + Custom Key + 2560p playback classifier (volatile RAM)",
        "status": "offline-emulated only, not yet tested on physical hardware",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "rw_delta": f"0x{RW_DELTA:x}",
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "block": {
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "entries": {k: f"0x{sym[k]:x}" for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")},
            "image": blob.hex(),
        },
        "s0_guards": [{"va": f"0x{o:x}", "file_off": f"0x{o:x}", "len": l, "bytes": b.hex(), "note": n} for o, l, b, n in S0_GUARDS],
        "s0_patches": [{"va": f"0x{va:x}", "file_off": f"0x{va:x}", "old": o, "new": nw, "note": nt} for va, o, nw, nt in S0_PATCHES],
        "ds_guards": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "len": l, "bytes": b.hex(), "note": n} for va, l, b, n in DS_GUARDS],
        "ds_patches": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": o, "new": nw, "note": nt} for va, o, nw, nt in DS_PATCHES],
        "label_slots": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": o, "note": nt} for va, o, nt in DS_LABELS],
        "pointers": [
            {"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old_target": f"0x{ot:x}", "sym": sn, "new_off": f"0x{sym[sn]:x}", "note": nt}
            for va, ot, sn, nt in PTR_SPECS
        ],
        "trees": [{"container": f"0x{cva:x}", "key": key, "old": ov, "new": nv, "note": nt} for cva, key, ov, nv, nt in TREES],
    }
    DESIGN_OUT.parent.mkdir(parents=True, exist_ok=True)
    DESIGN_OUT.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")

    s0_rows = [
        f"    {{ 0x{o:x}, {l}, 0, {fmt16(b)}, {fmt16(b'')} }}, /* {n} */"
        for o, l, b, n in S0_GUARDS
    ] + [
        f"    {{ 0x{va:x}, {len(bytes.fromhex(o))}, 1, {fmt16(bytes.fromhex(o))}, {fmt16(bytes.fromhex(nw))} }}, /* {nt} */"
        for va, o, nw, nt in S0_PATCHES
    ]

    ds_rows, ds_foff = [], []
    for va, l, b, n in DS_GUARDS:
        ds_rows.append(f"    {{ 0x{va:x}, {l}, 0, {fmt16(b)}, {fmt16(b'')} }}, /* {n} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")
    for va, o, nw, nt in DS_PATCHES:
        ob, nb = bytes.fromhex(o), bytes.fromhex(nw)
        ds_rows.append(f"    {{ 0x{va:x}, {len(ob)}, 1, {fmt16(ob)}, {fmt16(nb)} }}, /* {nt} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")
    for va, o, nt in DS_LABELS:
        ob = bytes.fromhex(o)
        ds_rows.append(f"    {{ 0x{va:x}, {len(ob)}, 2, {fmt16(ob)}, {fmt16(ob)} }}, /* {nt} */")
        ds_foff.append(f"0x{va - RW_DELTA:x}")

    ptr_rows = [
        f"    {{ 0x{va:x}, 0x{va - RW_DELTA:x}, 0x{ot:x}, 0x{sym[sn]:x} }}, /* {nt} */"
        for va, ot, sn, nt in PTR_SPECS
    ]
    tree_rows = [
        f"    {{ 0x{cva:x}, {key}, {ov}, {nv} }}, /* {nt} */"
        for cva, key, ov, nv, nt in TREES
    ]
    blk_lines = [
        "    " + ", ".join(f"0x{x:02x}" for x in blob[i:i + 16]) + ","
        for i in range(0, len(blob), 16)
    ]

    header = "\n".join([
        "/* Generated by windows/tools/modding/fx3/build_nrmenu_fx3.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (FX3, firmware 7.02). */",
        '#define PB_DESIGN "nrmenu_fx3_v1"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(s0_rows)}",
        f"#define PB_N_DS {len(ds_rows)}",
        f"#define PB_N_PTR {len(ptr_rows)}",
        f"#define PB_N_TREE {len(tree_rows)}",
        f"#define PB_BLOCK_BYTES {len(blob)}",
        "#define PB_MAX 64",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_rows,
        "};",
        "static const struct pb_site pb_ds[PB_N_DS] = {",
        *ds_rows,
        "};",
        f"static const volatile u32 pb_ds_foff[PB_N_DS] = {{ {', '.join(ds_foff)} }};",
        "static const struct pb_ptr pb_ptr[PB_N_PTR] = {",
        *ptr_rows,
        "};",
        "static const struct pb_treev pb_trees[PB_N_TREE] = {",
        *tree_rows,
        "};",
        "static const u8 pb_block[PB_BLOCK_BYTES] = {",
        *blk_lines,
        "};",
        "",
    ])
    HEADER_OUT.write_text(header, encoding="utf8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build nrmenu_fx3_v1 design JSON and PB_H header.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional unpacked FX3 7.02 appFw.so path for byte verification")
    args = ap.parse_args()
    appfw_path = args.appfw or (Path(os.environ["FX3_APPFW"]) if os.environ.get("FX3_APPFW") else None)
    blob, sym = compile_block()
    verify_disjoint_from_other_appfw_designs()
    verify_against_appfw(appfw_path)
    write_outputs(blob, sym)
    print(f"wrote {DESIGN_OUT} and {HEADER_OUT} ({len(blob)} B block)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

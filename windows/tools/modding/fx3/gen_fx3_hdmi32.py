"""Generate verified 4-byte-aligned FX3/FX3A HDMI 3:2 & Cinema OSD designs (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/hdmi32_fx3_v1.json (m43 check, m44 apply, m45 putback)
  - windows/tools/modding/designs/hdmi32_pro_fx3_v1.json (m46 check, m47 apply, m48 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_fx3_v1.h
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_pro_fx3_v1.h

Status: OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
FX3 7.02 and FX3A 2.02 share the exact same cpapp-b.bin at all code and data sites
(FX3A 2.02 differs only in 5 timestamp bytes on page 0x4a8000, untouched here).
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

CP_BASE = 0x108000
CP_SHA256 = "c90d00d807874a5309dc1b65b203287e83608ceee513cc57b53409333fb6bcba"
DRV_GLOBAL = 0x0127B520  # sensor control (0x127aff0) + 0x530: current drive mode ID (0x8c0/0x28c0 NTSC, 0x820/0x2820 PAL)
PRO_CAVE_WINDOW = (0x00ACA960, 0x00ACAA90)  # strictly inside executable .text dead-zero tail (< 0xacb000 .rodata)
PRO_PRE_GUARD = 0x00ACA950

REPO = Path(__file__).resolve().parents[4]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def default_cpapp() -> Path:
    env = os.environ.get("FX3_CPAPP") or os.environ.get("FX3_CPAPP_B")
    if env:
        return Path(env)
    return REPO / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"


def find_zig_cc():
    r = subprocess.run([sys.executable, "-c", "import ziglang"], capture_output=True)
    if r.returncode == 0:
        return [sys.executable, "-m", "ziglang", "cc"]
    pz = Path(sys.executable).resolve().parent / "python-zig"
    if pz.is_file():
        return [str(pz), "cc"]
    for name in ("python-zig", "zig"):
        exe = shutil.which(name)
        if exe:
            return [exe, "cc"] if name == "python-zig" else [exe, "cc"]
    raise RuntimeError("No zig / python-zig compiler found")


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def disasm_list(code: bytes, addr: int):
    return [(i.address, i.bytes, i.mnemonic, i.op_str) for i in MD.disasm(code, addr)]


def assert_disasm_full(code: bytes, addr: int, expected_mnemonics=None):
    insns = disasm_list(code, addr)
    covered = sum(len(b) for _, b, _, _ in insns)
    assert covered == len(code), f"disassembly incomplete at {addr:#x}: {covered}/{len(code)}"
    if expected_mnemonics is not None:
        got = [f"{m} {o}".strip() for _, _, m, o in insns]
        assert got == expected_mnemonics, f"at {addr:#x}: got {got}, expected {expected_mnemonics}"
    return insns


def encode_thumb_b(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -2048 <= diff <= 2046, f"b out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))


def encode_thumb_bcc(pc_addr: int, cond: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -256 <= diff <= 254, f"bcc out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF))


def encode_thumb2_branch(pc_addr: int, target: int, link: bool) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -(1 << 24) <= diff < (1 << 24), f"b/bl out of range: {pc_addr:#x} -> {target:#x}"
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb2_b_w(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=False)


def encode_thumb2_bl(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=True)


def check_no_straddling_32bit(code: bytes, base_addr: int):
    for addr, b, mnem, op in disasm_list(code, base_addr):
        if len(b) == 4:
            assert addr % 4 == 0, f"32-bit Thumb-2 '{mnem} {op}' at {addr:#x} crosses 4-byte boundary"


def assemble_thumb2(zig_cc, asm_src: str, base_addr: int, syms: dict) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path = td_p / "cave.S"
        ld_path = td_p / "cave.ld"
        elf_path = td_p / "cave.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append(f"SECTIONS {{ . = {base_addr:#x}; .text : {{ *(.text*) }} }}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            zig_cc
            + [
                "-target",
                "arm-linux-gnueabihf",
                "-mthumb",
                "-mcpu=cortex_a9",
                "-mfpu=vfpv3-d16",
                "-nostdlib",
                f"-Wl,-T,{ld_path}",
                "-Wl,-e,0",
                str(s_path),
                "-o",
                str(elf_path),
            ],
            check=True,
        )
        elf = elf_path.read_bytes()

    e_shoff = struct.unpack_from("<I", elf, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
    shdrs = [struct.unpack_from("<10I", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    get_name = lambda toff, idx: elf[toff + idx : elf.find(b"\x00", toff + idx)].decode("ascii", "ignore")

    text_bytes = symtab = strtab_off = None
    for sh in shdrs:
        name = get_name(shstr_off, sh[0])
        if name == ".text":
            assert sh[3] == base_addr
            text_bytes = elf[sh[4] : sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif name == ".strtab":
            strtab_off = sh[4]
    assert text_bytes is not None and symtab is not None and strtab_off is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[get_name(strtab_off, st_name)] = st_value
    return text_bytes, sym_map


def build_hdmi32_fx3_v1(img: bytes):
    """Build 4B-aligned sites and 16B guards for hdmi32_fx3_v1 (zero overlap with lcd32dsq_fx3_v1)."""
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]

    # 1. picture_ratio (0x1df794): 0x1df7f8..0x1df810 (24 bytes = 6 aligned words; keep 0x1df80e `8ab2`).
    #    Completely disjoint from lcd32dsq_fx3_v1 (which patches 0x1df7b8..0x1df7bc).
    stock_pict = rd(0x1DF7F8, 24)
    assert_disasm_full(
        stock_pict[:-2],
        0x1DF7F8,
        [
            "movs r0, #0",
            "strh.w r1, [ip, #4]",
            "b #0x1df85c",
            "movs r0, #0",
            "strh.w r0, [ip]",
            "strh.w r0, [ip, #2]",
            "lsrs r0, r1, #0x10",
            "b #0x1df84a",
        ],
    )
    assert stock_pict[-2:] == bytes.fromhex("8ab2")
    assert_disasm_full(rd(0x1DF79C, 4), 0x1DF79C, ["cmp r3, #5", "bhi #0x1df800"])
    assert_disasm_full(rd(0x1DF7D6, 4), 0x1DF7D6, ["cmp r3, #2", "bne #0x1df800"])
    assert_disasm_full(
        rd(0x1DF840, 14),
        0x1DF840,
        ["movs r2, #0", "strh.w r2, [ip]", "strh.w r2, [ip, #2]", "strh.w r1, [ip, #4]"],
    )

    new_pict = (
        bytes.fromhex("080c")
        + encode_thumb_b(0x1DF7FA, 0x1DF840)
        + bytes.fromhex("0320")
        + encode_thumb_b(0x1DF7FE, 0x1DF7DA)
        + bytes.fromhex("022a")
        + encode_thumb_bcc(0x1DF802, 1, 0x1DF7F8)
        + bytes.fromhex("4ff0020e")
        + bytes.fromhex("002b")
        + encode_thumb_bcc(0x1DF80A, 0, 0x1DF7FC)
        + encode_thumb_b(0x1DF80C, 0x1DF7F8)
        + stock_pict[-2:]
    )
    assert len(new_pict) == 24
    assert_disasm_full(
        new_pict[:-2],
        0x1DF7F8,
        [
            "lsrs r0, r1, #0x10",
            "b #0x1df840",
            "movs r0, #3",
            "b #0x1df7da",
            "cmp r2, #2",
            "bne #0x1df7f8",
            "mov.w lr, #2",
            "cmp r3, #0",
            "beq #0x1df7fc",
            "b #0x1df7f8",
        ],
    )
    check_no_straddling_32bit(new_pict[:-2], 0x1DF7F8)
    # Two-phase 0x1df800 write so no intermediate state in 0x1df7f8..0x1df80f exposes a torn instruction:
    # phase 1 installs `lsrs r0, r1, #16; b #0x1df840` (stock-equivalent full-rect path), then 0x1df7f8..0x1df804
    # are written while dead, and phase 2 installs the final word at 0x1df800 last.
    phase1_0x1df800 = bytes.fromhex("080c") + encode_thumb_b(0x1DF802, 0x1DF840)
    assert phase1_0x1df800 == bytes.fromhex("080c1de0")
    assert_disasm_full(phase1_0x1df800, 0x1DF800, ["lsrs r0, r1, #0x10", "b #0x1df840"])
    pict_tail_order = [0x1DF7F8, 0x1DF7FC, 0x1DF80C, 0x1DF808, 0x1DF804]

    # 2. hdmi_desqueeze_ratio (0x1dfb18) — completely stock on FX3:
    #    1.5x (code 2): 0x1dfb68..0x1dfb74 (3 aligned words; keep 0x1dfb72 `tbb [pc, r0]` first halfword `dfe8`) + 0x1dfbcc
    stock_hd15 = rd(0x1DFB68, 12)
    assert_disasm_full(stock_hd15[:-2], 0x1DFB68, ["blx r1", "cmp r0, #7", "bhi #0x1dfbbc", "movs r5, #3", "movs r4, #8"])
    assert_disasm_full(rd(0x1DFB72, 4), 0x1DFB72, ["tbb [pc, r0]"])
    new_hd15 = (
        stock_hd15[:2]
        + bytes.fromhex("042509240728")
        + encode_thumb_bcc(0x1DFB70, 8, 0x1DFBBC)
        + stock_hd15[10:]
    )
    assert_disasm_full(new_hd15[:-2], 0x1DFB68, ["blx r1", "movs r5, #4", "movs r4, #9", "cmp r0, #7", "bhi #0x1dfbbc"])
    check_no_straddling_32bit(new_hd15[:-2], 0x1DFB68)

    stock_hd15b = rd(0x1DFBCC, 4)
    assert_disasm_full(stock_hd15b, 0x1DFBCC, ["beq #0x1dfbd8", "cmp r0, #5"])
    new_hd15b = encode_thumb_bcc(0x1DFBCC, 0, 0x1DFBFA) + stock_hd15b[2:]
    assert_disasm_full(new_hd15b, 0x1DFBCC, ["beq #0x1dfbfa", "cmp r0, #5"])

    #    2.0x (code 4): 0x1dfbd8..0x1dfbdc (3/8 -> 1/3)
    stock_hd20 = rd(0x1DFBD8, 4)
    assert_disasm_full(stock_hd20, 0x1DFBD8, ["movs r5, #3", "movs r4, #8"])
    new_hd20 = bytes.fromhex("01250324")
    assert_disasm_full(new_hd20, 0x1DFBD8, ["movs r5, #1", "movs r4, #3"])

    #    1.3x (code 1) & 1.65x (code 3) at 0x1dfc60..0x1dfc6c (45/104 -> 20/39, 15/44 -> 40/99)
    stock_hd13_165 = rd(0x1DFC60, 12)
    assert_disasm_full(
        stock_hd13_165,
        0x1DFC60,
        ["movs r5, #0x2d", "movs r4, #0x68", "b #0x1dfbfa", "movs r5, #0xf", "movs r4, #0x2c", "b #0x1dfbfa"],
    )
    new_hd13_165 = (
        bytes.fromhex("14252724")
        + stock_hd13_165[4:6]
        + bytes.fromhex("28256324")
        + stock_hd13_165[10:12]
    )
    assert_disasm_full(
        new_hd13_165,
        0x1DFC60,
        ["movs r5, #0x14", "movs r4, #0x27", "b #0x1dfbfa", "movs r5, #0x28", "movs r4, #0x63", "b #0x1dfbfa"],
    )

    # 3. Disable 2.0x 4:3 centre crop cleanly at unguarded 0x5faf18 (outside lcd32dsq_fx3_v1 guards 0x5faf04 & 0x5faf24)
    stock_crop = rd(0x5FAF18, 4)
    assert_disasm_full(stock_crop, 0x5FAF18, ["cmp r0, #1", "bne #0x5faff0"])
    new_crop = stock_crop[:2] + encode_thumb_b(0x5FAF1A, 0x5FAFF0)
    assert_disasm_full(new_crop, 0x5FAF18, ["cmp r0, #1", "b #0x5faff0"])

    sites = [
        {
            "ram_address": "0x1df800",
            "old": stock_pict[8:12].hex(),
            "new": phase1_0x1df800.hex(),
            "note": "picture_ratio 3:2 HDMI pillarbox phase-1 @ 0x1df800 (lsrs r0, r1, #16; b 0x1df840)",
        }
    ]
    for a in pict_tail_order:
        off = a - 0x1DF7F8
        sites.append({
            "ram_address": hex(a),
            "old": stock_pict[off : off + 4].hex(),
            "new": new_pict[off : off + 4].hex(),
            "note": f"picture_ratio 3:2 HDMI pillarbox word @ {a:#x} (4B aligned, phase-1 active)",
        })
    sites.append({
        "ram_address": "0x1df800",
        "old": phase1_0x1df800.hex(),
        "new": new_pict[8:12].hex(),
        "note": "picture_ratio 3:2 HDMI pillarbox phase-2 final word @ 0x1df800",
    })
    for base, stock_b, new_b, rev, label in (
        (0x1DFB68, stock_hd15, new_hd15, True, "hdmi_desqueeze_ratio 1.5x (code 2): set 4/9 before TBB (bhi before cmp)"),
        (0x1DFBCC, stock_hd15b, new_hd15b, False, "hdmi_desqueeze_ratio 1.5x 16:9 keep 4/9 (skip 2.0x branch)"),
        (0x1DFBD8, stock_hd20, new_hd20, False, "hdmi_desqueeze_ratio 2.0x (code 4) 3/8 -> 1/3 (3:1 whole frame)"),
        (0x1DFC60, stock_hd13_165, new_hd13_165, False, "hdmi_desqueeze_ratio 1.3x 20/39 & 1.65x 40/99 (16:9)"),
        (0x5FAF18, stock_crop, new_crop, False, "desqueeze 2.0x 4:3 centre crop disabled (0x5faf18, disjoint from S16)"),
    ):
        offs = range(len(stock_b) - 4, -1, -4) if rev else range(0, len(stock_b), 4)
        for off in offs:
            a = base + off
            sites.append({
                "ram_address": hex(a),
                "old": stock_b[off : off + 4].hex(),
                "new": new_b[off : off + 4].hex(),
                "note": f"{label} @ {a:#x}",
            })

    guard_specs = [
        (0x1DF7E8, "picture_ratio rounding before 0x1df7f8"),
        (0x1DF810, "picture_ratio letterbox branch after 0x1df810"),
        (0x1DFB58, "hdmi_desqueeze_ratio 1.3x TBB before 0x1dfb68"),
        (0x1DFBBC, "hdmi_desqueeze_ratio 1.5x 17:9 path before 0x1dfbcc"),
        (0x1DFBDC, "hdmi_desqueeze_ratio 1.65x handler after 0x1dfbd8"),
        (0x1DFC4C, "hdmi_desqueeze_ratio centering epilogue before 0x1dfc60"),
        (0x1DFC6C, "function after hdmi_desqueeze_ratio epilogue"),
        (0x5FAF04, "desqueeze 2.0x crop prologue before 0x5faf18"),
        (0x5FAF24, "desqueeze 2.0x crop vtable dispatch after 0x5faf18"),
    ]
    guards = [{"ram_address": hex(a), "bytes": rd(a, 16).hex(), "note": note} for a, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "hdmi32_fx3_v1",
        "build": "fx3_702",
        "kind": "ram_words",
        "camera": "FX3 7.02 / FX3A 2.02",
        "title": "Clean 3:2 pillarboxed HDMI (1620x1080 / 3240x2160) & uncropped 3:2 anamorphic HDMI de-squeeze (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/fx3/gen_fx3_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_fx3_v2",
            "outsz2560_fx3_v1",
            "ogfile2560_hs_s_fx3_v3",
            "ogfilesi2560_fx3_v2",
            "ogh2816_fx3_v1",
            "dmm7slot_fx3_v2",
            "outsz4224_fx3_v1",
            "ogfile4224_fx3_v1",
            "lcd32dsq_fx3_v1",
            "hdmi32_pro_fx3_v1",
        ],
        "summary": {
            "sites": len(sites),
            "unique_sites": len({s["ram_address"] for s in sites}),
            "bytes": len({s["ram_address"] for s in sites}) * 4,
            "guards": len(guards),
            "all_words_4byte_aligned": True,
            "zero_torn_thumb2_halfwords": True,
        },
        "sites": sites,
        "guards": guards,
    }


def build_hdmi32_pro_fx3_v1(img: bytes, zig_cc):
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]
    cave_addr = PRO_CAVE_WINDOW[0]
    drv_lo = DRV_GLOBAL & 0xFFFF
    drv_hi = (DRV_GLOBAL >> 16) & 0xFFFF

    syms_in = {
        "fn_is_dsq": 0x60EB6E + 1,
        "ret_vdf_dsq": 0x1DF9AA + 1,
        "ret_vdf_stock": 0x1DF9A0 + 1,
        "ret_vdf_end": 0x1DF9C6 + 1,
    }
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* pillarbox_rect_3x2(u16 *rect = r0): enforce 3:2 aspect inside rect {{x, y, w, h}} without upscaling */
.global pillarbox_rect_3x2
.thumb_func
pillarbox_rect_3x2:
    ldrh r1, [r0, #4]
    ldrh r2, [r0, #6]
    cbz r1, 9f
    cbz r2, 9f
    lsls r3, r1, #1
    add.w ip, r2, r2, lsl #1
    cmp r3, ip
    beq 9f
    bhi 1f
    movw ip, #0xaaab
    movt ip, #0xaaaa
    umull ip, r3, r3, ip
    lsrs r3, r3, #1
    bic r3, r3, #1
    subs.w ip, r2, r3
    ldrh r2, [r0, #2]
    add.w r2, r2, ip, lsr #1
    bic r2, r2, #1
    strh r2, [r0, #2]
    strh r3, [r0, #6]
9:
    bx lr
1:
    lsrs.w r3, ip, #1
    bic r3, r3, #3
    subs.w ip, r1, r3
    ldrh r1, [r0]
    add.w r1, r1, ip, lsr #1
    bic r1, r1, #1
    strh r1, [r0]
    strh r3, [r0, #4]
    bx lr

/* should_apply_3x2() -> r0 in {{0, 1}}: checks *(u8*)0x1df800 == 0x02 (hdmi32_fx3_v1), else drive mode 0x8c0/0x820 */
.global should_apply_3x2
.thumb_func
should_apply_3x2:
    push {{lr}}
    movw r0, #0xf800
    movt r0, #0x001d
    ldrb r0, [r0]
    cmp r0, #2
    beq 2f
    bl is_open_gate_drive_mode
    pop {{pc}}
2:
    movs r0, #1
    pop {{pc}}

/* Hook 1 @ 0x1df994 (cmp.w sl, #4): HDMI VDF OSD rect preservation at orig_sp + 0x38 */
.global h1_vdf_osd
.thumb_func
h1_vdf_osd:
    push {{r0, r1, r2, r3, lr}}
    cmp.w sl, #4
    bne 2f
    ldrh.w r0, [sp, #0x44]
    cbnz r0, 2f
    bl should_apply_3x2
    cbz r0, 3f
    mov r0, sb
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    add r0, sp, #0x4c
    bl pillarbox_rect_3x2
2:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_end
1:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_dsq
3:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_stock

/* Hook 2a @ 0x5f935c (mov r8, r0; ldr r0, [r4]): save panel_aspect into unused stack slot [sp, #0x38] */
.global h2_save_aspect
.thumb_func
h2_save_aspect:
    str r0, [sp, #0x38]
    mov r8, r0
    ldr r0, [r4]
    bx lr

/* Hook 2b @ 0x5f9478 (ldrh.w r0, [sp, #0x34]): chunk 0x17 HDMI OSD rect preservation when panel_aspect == 2 */
.global h2_chunk17_osd
.thumb_func
h2_chunk17_osd:
    push {{r1, r2, r3, lr}}
    ldr r1, [sp, #0x48]
    cmp r1, #2
    bne 1f
    bl should_apply_3x2
    cbz r0, 1f
    mov r0, r4
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    add r0, sp, #0x40
    bl pillarbox_rect_3x2
1:
    ldrh.w r0, [sp, #0x44]
    pop {{r1, r2, r3, pc}}

/* is_open_gate_drive_mode(): *(u16*)DRV_GLOBAL & 0x1fff in {{0x8c0, 0x820}} */
.global is_open_gate_drive_mode
.thumb_func
is_open_gate_drive_mode:
    movw r0, #{drv_lo:#x}
    movt r0, #{drv_hi:#x}
    ldrh r0, [r0]
    ubfx r0, r0, #0, #13
    cmp.w r0, #0x8c0
    it ne
    cmpne.w r0, #0x820
    ite eq
    moveq r0, #1
    movne r0, #0
    bx lr
.balign 4
"""
    cave, syms = assemble_thumb2(zig_cc, asm, cave_addr, syms_in)
    assert len(cave) % 4 == 0
    assert cave_addr + len(cave) <= PRO_CAVE_WINDOW[1], f"cave overflow: {len(cave)}"
    assert rd(PRO_PRE_GUARD, 16 + len(cave) + 16) == b"\x00" * (16 + len(cave) + 16), "cave region not dead zeros"
    assert_disasm_full(cave, cave_addr)

    old_h1 = rd(0x1DF994, 4)
    assert_disasm_full(old_h1, 0x1DF994, ["cmp.w sl, #4"])
    new_h1 = encode_thumb2_b_w(0x1DF994, syms["h1_vdf_osd"] & ~1)
    assert_disasm_full(new_h1, 0x1DF994, [f"b.w #{syms['h1_vdf_osd'] & ~1:#x}"])

    old_h2a = rd(0x5F935C, 4)
    assert_disasm_full(old_h2a, 0x5F935C, ["mov r8, r0", "ldr r0, [r4]"])
    new_h2a = encode_thumb2_bl(0x5F935C, syms["h2_save_aspect"] & ~1)
    assert_disasm_full(new_h2a, 0x5F935C, [f"bl #{syms['h2_save_aspect'] & ~1:#x}"])

    old_h2b = rd(0x5F9478, 4)
    assert_disasm_full(old_h2b, 0x5F9478, ["ldrh.w r0, [sp, #0x34]"])
    new_h2b = encode_thumb2_bl(0x5F9478, syms["h2_chunk17_osd"] & ~1)
    assert_disasm_full(new_h2b, 0x5F9478, [f"bl #{syms['h2_chunk17_osd'] & ~1:#x}"])

    assert_disasm_full(rd(0x60EB6E, 12), 0x60EB6E, ["push {r4, r6, r7, lr}", "add r7, sp, #8", "mov r4, r0", "ldr r0, [r4]", "ldr.w r1, [r0, #0x758]"])
    assert_disasm_full(rd(0x1DF9A0, 6), 0x1DF9A0, ["mov r0, sb", "bl #0x60eb6e"])
    assert_disasm_full(rd(0x1DF9C6, 6), 0x1DF9C6, ["ldr.w r0, [sb]", "movs r1, #1"])

    sites = [
        {
            "ram_address": hex(cave_addr + off),
            "old": "00000000",
            "new": cave[off : off + 4].hex(),
            "note": f"hdmi32_pro_fx3_v1 cave word +{off:#x}",
        }
        for off in range(0, len(cave), 4)
    ]
    sites.append({"ram_address": "0x5f935c", "old": old_h2a.hex(), "new": new_h2a.hex(), "note": "Hook 2a chunk 0x17: save panel_aspect into [sp, #0x38]"})
    sites.append({"ram_address": "0x5f9478", "old": old_h2b.hex(), "new": new_h2b.hex(), "note": "Hook 2b chunk 0x17: preserve 3:2 HDMI OSD rect when panel_aspect==2 & !dsq"})
    sites.append({"ram_address": "0x1df994", "old": old_h1.hex(), "new": new_h1.hex(), "note": "Hook 1 VDF HDMI OSD: preserve 3:2 rect when !dsq, else allow de-squeeze"})

    guard_specs = [
        (PRO_PRE_GUARD, "zero guard immediately before pro cave"),
        (cave_addr + len(cave), "zero guard immediately after pro cave"),
        (0x1DF984, "VDF HDMI OSD call before 0x1df994 hook"),
        (0x1DF998, "VDF HDMI OSD branch + stack check after 0x1df994 hook"),
        (0x5F934C, "chunk 0x17 panel_aspect computation before 0x5f935c hook"),
        (0x5F9360, "chunk 0x17 panel_type vtable load after 0x5f935c hook"),
        (0x5F9468, "chunk 0x17 osd x adjust before 0x5f9478 hook"),
        (0x5F947C, "chunk 0x17 osd even-align after 0x5f9478 hook"),
        (0x60EB6E, "is_desqueeze_enabled entry called by pro cave"),
    ]
    guards = [{"ram_address": hex(a), "bytes": rd(a, 16).hex(), "note": note} for a, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "hdmi32_pro_fx3_v1",
        "build": "fx3_702",
        "kind": "ram_words",
        "camera": "FX3 7.02 / FX3A 2.02",
        "title": "HDMI Cinema OSD / VDF & chunk 0x17 3:2 OSD rect preservation (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/fx3/gen_fx3_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_fx3_v2",
            "outsz2560_fx3_v1",
            "ogfile2560_hs_s_fx3_v3",
            "ogfilesi2560_fx3_v2",
            "ogh2816_fx3_v1",
            "dmm7slot_fx3_v2",
            "outsz4224_fx3_v1",
            "ogfile4224_fx3_v1",
            "lcd32dsq_fx3_v1",
            "hdmi32_fx3_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "cave_range": [hex(cave_addr), hex(cave_addr + len(cave))],
            "cave_bytes": len(cave),
            "hook_1_vdf": "0x1df994",
            "hook_2a_chunk17_save": "0x5f935c",
            "hook_2b_chunk17": "0x5f9478",
        },
        "sites": sites,
        "guards": guards,
    }


def write_expected_header(design: dict, out_path: Path):
    name = design["design"]
    sites = design["sites"]
    guards = design["guards"]
    lines = [
        f"/* Auto-generated by {design['generated_by']} for {name}. DO NOT EDIT. */",
        f"/* Status: {design['status']} */",
        "",
        f'#define WORDS_DESIGN "{name}"',
        "#define WORDS_ORDERED 1",
        "",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "",
        "static const struct ram_word ram_words[] = {",
    ]
    first_val = {}
    last_val = {}
    for s in sites:
        a = int(s["ram_address"], 16)
        old_b = bytes.fromhex(s["old"])
        new_b = bytes.fromhex(s["new"])
        assert a % 4 == 0 and len(old_b) == 4 and len(new_b) == 4 and old_b != new_b
        if a in last_val:
            assert old_b == last_val[a], f"Unchained write at {a:#x}: old {old_b.hex()} != prev new {last_val[a].hex()}"
        else:
            first_val[a] = old_b
        last_val[a] = new_b
        lines.append(f"    {{ 0x{a:08x}U, {{ {hx(old_b)} }}, {{ {hx(new_b)} }} }}, /* {s['note']} */")
    for a in first_val:
        assert first_val[a] != last_val[a], f"Chained writes cancel out at {a:#x}"
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for g in guards:
        a = int(g["ram_address"], 16)
        gb = bytes.fromhex(g["bytes"])
        assert len(gb) <= 16
        pad = gb + b"\x00" * (16 - len(gb))
        lines.append(f"    {{ 0x{a:08x}U, {len(gb)}U, {{ {hx(pad)} }} }}, /* {g['note']} */")
    lines += ["};", ""]
    out_path.write_text("\n".join(lines), encoding="utf8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp())
    a = ap.parse_args()

    img = a.cpapp.read_bytes()
    assert hashlib.sha256(img).hexdigest() == CP_SHA256, f"cpapp-b.bin sha256 mismatch: {a.cpapp}"
    zig_cc = find_zig_cc()

    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    for design in (build_hdmi32_fx3_v1(img), build_hdmi32_pro_fx3_v1(img, zig_cc)):
        seen_stock = {}
        for s in design["sites"]:
            a = int(s["ram_address"], 16)
            if a not in seen_stock:
                seen_stock[a] = bytes.fromhex(s["old"])
                assert img[a - CP_BASE : a - CP_BASE + 4] == seen_stock[a], f"Stock mismatch at {a:#x}"
        out_json = DESIGNS_DIR / f"{design['design']}.json"
        out_h = HELPER_DIR / f"expected_words_{design['design']}.h"
        out_json.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
        write_expected_header(design, out_h)
        print(f"Wrote {out_json} ({design['summary']['sites']} sites, {design['summary']['guards']} guards) and {out_h}")


if __name__ == "__main__":
    main()

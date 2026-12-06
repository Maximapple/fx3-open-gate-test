"""Generate verified 4-byte-aligned FX3/FX3A De-Squeeze AF/Tracking Fix & 1.7x/1.8x Ratios (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/desqueeze_af_fx3_v1.json (d43 check, d44 apply, d45 putback)
  - windows/tools/modding/designs/anamorphic_17_18x_fx3_v1.json (d46 check, d47 apply, d48 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_desqueeze_af_fx3_v1.h
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_anamorphic_17_18x_fx3_v1.h

Status: OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
FX3 7.02 and FX3A 2.02 share identical cpapp-b.bin at all code and data sites
(FX3A 2.02 differs only on page 0x4a8000, untouched here).
FX3 already has stock codes 1..4 (1.3x, 1.5x, 1.65x, 2.0x), so anamorphic_17_18x_fx3_v1
expands SetDeSqueeze (0x5f5454: cmp r1,#5 -> #7) and adds codes 5 (1.7x) & 6 (1.8x) with
zero overlap against lcd32dsq_fx3_v1 (S16) or hdmi32_fx3_v1 (m44).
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

LOAD_BASE = 0x108000
CPAPP_SHA256 = "c90d00d807874a5309dc1b65b203287e83608ceee513cc57b53409333fb6bcba"

# Verified dead-zero .text tail (< 0xacb000 .rodata); hdmi32_pro_fx3_v1 uses 0xaca950..0xacaa90, hfr-fallback uses 0xacae10..0xacaf20, ddxbase uses 0xacaf40..0xacafdc.
D_PRE_GUARD_VA = 0x00ACAAA0
D_CODE_VA = 0x00ACAAB0
X_PRE_GUARD_VA = 0x00ACAC70
X_CODE_VA = 0x00ACAC80
CAVE_LIMIT = 0x00ACADF0

DRV_GLOBAL = 0x0127B520  # sensor control (0x127aff0) + 0x530: current drive mode ID

REPO = Path(__file__).resolve().parents[4]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"


def default_cpapp() -> Path:
    env = os.environ.get("FX3_CPAPP")
    if env:
        return Path(env)
    return Path.home() / ".paradev/fw_new/k1/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"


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
            return [exe, "cc"]
    raise RuntimeError("No zig / python-zig compiler found")


def read_cp(cp: bytes, va: int, n: int) -> bytes:
    off = va - LOAD_BASE
    assert 0 <= off and off + n <= len(cp)
    return cp[off : off + n]


def encode_thumb2_bl(src: int, dst: int) -> bytes:
    assert src % 2 == 0 and dst % 2 == 0
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24)
    imm = off & 0x1FFFFFF
    s = (imm >> 24) & 1
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    j1 = (i1 ^ 1) ^ s
    j2 = (i2 ^ 1) ^ s
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)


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


def build_desqueeze_af_fx3(cp: bytes, zig_cc) -> tuple:
    assert all(b == 0 for b in read_cp(cp, D_PRE_GUARD_VA, X_PRE_GUARD_VA - D_PRE_GUARD_VA)), "D_CODE_VA cave not zero"
    assert [struct.unpack_from("<I", read_cp(cp, 0xB363A0 + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 4]
    assert struct.unpack("<d", read_cp(cp, 0x1285F8, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x128600, 8))[0] == 640.0
    assert struct.unpack("<d", read_cp(cp, 0x129570, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x129578, 8))[0] == 640.0

    asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* 0x128510 (cpActAfWindow): r0 = panel_idx, r1 = dsq (1-based), lr = 0x128515, exit = lr + 0xd4 = 0x1285e9 (r0 = result) */
.global d_hook_af
.thumb_func
d_hook_af:
    push {r4, r5, r6, lr}
    add lr, lr, #0xd4
    str lr, [sp, #12]
    mov r6, r0
    subs r1, r1, #1
    movw r2, #0xe510
    movt r2, #0xd2
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d11
    vmul.f64 d4, d7, d12
    vmul.f64 d5, d9, d8
    vmul.f64 d6, d7, d13
    vmov.f64 d0, d10
    vmov.f64 d2, d6
    vmov.f64 d1, d5
    vmov.f64 d3, d4
    bl d_check_common_m1
    pop {r4, r5, r6, pc}

/* 0x129490 (cpActTrackingFrame): r0 = dsq (1-based), r5 = panel_idx, lr = 0x129495, exit = lr + 0xd0 = 0x129565 (r0 = result) */
.global d_hook_trk
.thumb_func
d_hook_trk:
    push {r4, r5, r6, lr}
    add lr, lr, #0xd0
    str lr, [sp, #12]
    mov r6, r5
    subs r1, r0, #1
    mov r0, r6
    movw r2, #0xe600
    movt r2, #0xd2
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d11
    vmul.f64 d4, d7, d14
    vmul.f64 d5, d10, d8
    vmul.f64 d6, d7, d12
    vmov.f64 d0, d15
    vmov.f64 d2, d6
    vmov.f64 d1, d5
    vmov.f64 d3, d4
    bl d_check_common_m1
    pop {r4, r5, r6, pc}

d_check_common_m1:
    push {lr}
    cmp r1, #7
    bhi 1f
    movw r3, #0x63a0
    movt r3, #0xb3
    ldr r1, [r3, r1, lsl #2]
    b 2f
1:
    movs r1, #0
2:
    add.w r0, r0, r0, lsl #2
    add.w r0, r2, r0, lsl #3
    add.w r0, r0, r1, lsl #3

    vcvtr.s32.f64 s0, d0
    vcvtr.s32.f64 s2, d2
    vcvtr.s32.f64 s4, d1
    vcvtr.s32.f64 s6, d3
    vmov r1, s0
    vmov r2, s2
    vmov r3, s4
    vmov ip, s6

    cmp r6, #2
    beq fx3_check_hdmi

    ldrsh r4, [r0, #0]
    subs r4, r1, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi fx3_check_2b

    ldrsh r4, [r0, #4]
    subs r4, r3, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi fx3_check_2b

    cmn r2, #5
    blt fx3_fail
    cmp ip, #160
    blt fx3_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble fx3_ok
    b fx3_fail

fx3_check_hdmi:
    cmn r1, #5
    blt fx3_fail
    cmn r2, #5
    blt fx3_fail
    cmp r3, #160
    blt fx3_fail
    cmp ip, #160
    blt fx3_fail
    add r4, r1, r3
    movw r5, #645
    cmp r4, r5
    bgt fx3_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble fx3_ok
    b fx3_fail

fx3_check_2b:
    subs r4, r1, #60
    cmp r4, #60
    bhi fx3_fail
    movw r5, #430
    subs r4, r3, r5
    cmp r4, #70
    bhi fx3_fail
    add r4, r3, r1, lsl #1
    subw r4, r4, #632
    cmp r4, #16
    bhi fx3_fail
    cmp r2, #100
    blt fx3_fail
    cmp ip, #200
    blt fx3_fail
    add r4, r2, ip
    movw r5, #380
    cmp r4, r5
    bgt fx3_fail

fx3_ok:
    movs r0, #1
    pop {pc}
fx3_fail:
    movs r0, #0
    pop {pc}
.balign 4
"""
    cave_code, syms = assemble_thumb2(zig_cc, asm, D_CODE_VA, {})
    assert len(cave_code) % 4 == 0 and D_CODE_VA + len(cave_code) <= X_PRE_GUARD_VA

    hook_specs = [
        ("d44-af-hook", 0x128510, bytes.fromhex("09ee0e0b"), "d_hook_af", "cpActAfWindow de-squeeze + HDMI r0==2 rect gate"),
        ("d44-trk-hook", 0x129490, bytes.fromhex("01380728"), "d_hook_trk", "cpActTrackingFrame de-squeeze + HDMI r0==2 rect gate"),
    ]
    guard_specs = [
        (D_PRE_GUARD_VA, 16, "zero padding before D cave"),
        (D_CODE_VA + len(cave_code), 16, "zero padding after D cave"),
        (0x128500, 16, "cpActAfWindow instructions before 0x128510"),
        (0x128514, 16, "cpActAfWindow instructions after 0x128510"),
        (0x129480, 16, "cpActTrackingFrame instructions before 0x129490"),
        (0x129494, 16, "cpActTrackingFrame instructions after 0x129490"),
    ]

    words = [(D_CODE_VA + off, b"\x00" * 4, cave_code[off : off + 4]) for off in range(0, len(cave_code), 4)]
    for pid, va, expected_old, sym, note in hook_specs:
        assert va % 4 == 0
        actual = read_cp(cp, va, 4)
        assert actual == expected_old, f"{pid} @ {va:#x}: {actual.hex()} != {expected_old.hex()}"
        ch = encode_thumb2_bl(va, syms[sym] & ~1)
        words.append((va, actual, ch))

    guards = [(ga, read_cp(cp, ga, glen)) for ga, glen, _ in guard_specs]
    doc = {
        "schema_version": 1,
        "design": "desqueeze_af_fx3_v1",
        "kind": "ram_words",
        "ordered": True,
        "build": "fx3_702",
        "camera": "FX3 7.02 / FX3A 2.02",
        "title": "De-Squeeze AF & Tracking Box Fix + HDMI r0==2 Overlays (d43/d44/d45)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "persistent_writes": False,
        "artifact_sha256": CPAPP_SHA256,
        "generated_by": "windows/tools/modding/fx3/gen_fx3_desqueeze_osd.py",
        "step_check": "d43",
        "step_apply": "d44",
        "step_putback": "d45",
        "cave_range": [f"{D_CODE_VA:#x}", f"{D_CODE_VA + len(cave_code):#x}"],
        "sites": [
            {"ram_address": hex(a), "old": o.hex(), "new": n.hex(), "note": ("d44-af-hook" if a == 0x128510 else "d44-trk-hook" if a == 0x129490 else f"cave +{a - D_CODE_VA:#x}")}
            for a, o, n in words
        ],
        "guards": [{"ram_address": hex(ga), "bytes": gb.hex(), "note": gnote} for (ga, _, gnote), (_, gb) in zip(guard_specs, guards)],
    }
    return words, guards, doc


def build_anamorphic_17_18x_fx3(cp: bytes, zig_cc) -> tuple:
    assert all(b == 0 for b in read_cp(cp, X_PRE_GUARD_VA, CAVE_LIMIT - X_PRE_GUARD_VA)), "X_CODE_VA cave not zero"
    assert read_cp(cp, 0x1DF7B8, 4) == bytes.fromhex("4ff0090e")
    assert read_cp(cp, 0x1DF800, 2) == bytes.fromhex("0020")

    drv_lo = DRV_GLOBAL & 0xFFFF
    drv_hi = (DRV_GLOBAL >> 16) & 0xFFFF
    syms_in = {
        "ret_lcd_calc": 0x1DF716 + 1,
        "ret_lcd_none": 0x1DF6EA + 1,
        "ret_hdmi_calc": 0x1DFBFA + 1,
        "ret_hdmi_none": 0x1DFC5A + 1,
    }
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* Hooked via BL from 0x1df6a4 (cmp r0,#3; bhi 0x1df6ea): r0 = code - 1 (4=1.7x [code 5], 5=1.8x [code 6]) */
.global x_hook_lcd
.thumb_func
x_hook_lcd:
    cmp r0, #4
    beq x_lcd_new
    cmp r0, #5
    beq x_lcd_new
    cmp r0, #3
    bhi 8f
    bx lr
8:
    add sp, #0
    b.w ret_lcd_none
x_lcd_new:
    push {{r0}}
    cmp r6, #2
    beq 1f
    cmp r6, #5
    beq 50f
    pop {{r0}}
    b.w ret_lcd_none
50:
    pop {{r2}}
    cmp r2, #4
    beq 53f
    mov.w sl, #5
    movs r5, #17
    b.w ret_lcd_calc
53:
    mov.w sl, #90
    movw r5, #289
    b.w ret_lcd_calc
1:
    bl x_is_lcd_3x2
    pop {{r2}}
    cmp r2, #4
    beq 23f
    /* code 6 -> 1.8x (FX3 uses sl=num, r5=den, keeping sb=obj & r6=aspect) */
    cbnz r0, 28f
    mov.w sl, #5
    movs r5, #16
    b.w ret_lcd_calc
28:
    mov.w sl, #10
    movs r5, #27
    b.w ret_lcd_calc
23:
    /* code 5 -> 1.7x */
    cbnz r0, 27f
    mov.w sl, #45
    movs r5, #136
    b.w ret_lcd_calc
27:
    mov.w sl, #20
    movs r5, #51
    b.w ret_lcd_calc

/* Hooked via BL from 0x1dfb2c (mov r0, r6; blx r1): handles code 5 (1.7x) & 6 (1.8x), returns to 0x1dfb30 for 0..4 */
.global x_hook_hdmi
.thumb_func
x_hook_hdmi:
    push {{lr}}
    mov r0, r6
    blx r1
    ldrb r2, [r0]
    cmp r2, #5
    beq x_hdmi_new
    cmp r2, #6
    beq x_hdmi_new
    pop {{pc}}
x_hdmi_new:
    add sp, #4
    mov r5, r2
    ldr r0, [r6]
    ldr.w r1, [r0, #0x468]
    mov r0, r6
    blx r1
    cmp r0, #2
    beq 2f
    cmp r0, #5
    beq 4f
    cmp r0, #0x16
    beq 4f
    ldr r0, [r6]
    ldr.w r1, [r0, #0x428]
    mov r0, r6
    blx r1
    cmp r0, #5
    beq 4f
    cmp r0, #2
    it ne
    bne.w ret_hdmi_none
2:
    bl x_is_hdmi_3x2
    cmp r5, #5
    beq 23f
    /* 1.8x (FX3 0x1dfb18 uses r5 = num, r4 = den!) */
    cbnz r0, 28f
    movs r5, #5
    movs r4, #16
    b.w ret_hdmi_calc
28:
    movs r5, #10
    movs r4, #27
    b.w ret_hdmi_calc
23:
    /* 1.7x */
    cbnz r0, 27f
    movs r5, #45
    movs r4, #136
    b.w ret_hdmi_calc
27:
    movs r5, #20
    movs r4, #51
    b.w ret_hdmi_calc
4:
    cmp r5, #6
    beq 43f
    movs r5, #90
    movw r4, #289
    b.w ret_hdmi_calc
43:
    movs r5, #5
    movs r4, #17
    b.w ret_hdmi_calc

/* x_is_lcd_3x2(): checks *(u8*)0x1df7ba == 0x02 (lcd32dsq_fx3_v1 applied), else drive mode 0x8c0/0x820 */
x_is_lcd_3x2:
    push {{lr}}
    movw r0, #0xf7ba
    movt r0, #0x001d
    ldrb r0, [r0]
    cmp r0, #2
    beq 9f
    bl is_drv_3x2
    pop {{pc}}
9:
    movs r0, #1
    pop {{pc}}

/* x_is_hdmi_3x2(): checks *(u8*)0x1df800 == 0x02 (hdmi32_fx3_v1 applied), else drive mode 0x8c0/0x820 */
x_is_hdmi_3x2:
    push {{lr}}
    movw r0, #0xf800
    movt r0, #0x001d
    ldrb r0, [r0]
    cmp r0, #2
    beq 9f
    bl is_drv_3x2
    pop {{pc}}
9:
    movs r0, #1
    pop {{pc}}

is_drv_3x2:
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
    cave_code, syms = assemble_thumb2(zig_cc, asm, X_CODE_VA, syms_in)
    assert len(cave_code) % 4 == 0 and X_CODE_VA + len(cave_code) <= CAVE_LIMIT

    words = [(X_CODE_VA + off, b"\x00" * 4, cave_code[off : off + 4]) for off in range(0, len(cave_code), 4)]
    hook_specs = [
        ("d47-SetDeSqueeze-56", 0x5F5454, bytes.fromhex("052938bf"), bytes.fromhex("072938bf"), None, "SetDeSqueeze cmp r1,#5->#7 (adds 5=1.7x & 6=1.8x alongside stock 1..4)"),
        ("d47-lcd-hook", 0x1DF6A4, bytes.fromhex("032820d8"), None, "x_hook_lcd", "desqueeze_ratio codes 5 (1.7x) & 6 (1.8x) at 0x1df6a4 (disjoint from S16)"),
        ("d47-hdmi-hook", 0x1DFB2C, bytes.fromhex("30468847"), None, "x_hook_hdmi", "hdmi_desqueeze_ratio codes 5 (1.7x) & 6 (1.8x)"),
    ]
    for pid, va, expected_old, fixed_new, sym, note in hook_specs:
        assert va % 4 == 0
        actual = read_cp(cp, va, 4)
        assert actual == expected_old, f"{pid} @ {va:#x}: {actual.hex()} != {expected_old.hex()}"
        ch = fixed_new if fixed_new is not None else encode_thumb2_bl(va, syms[sym] & ~1)
        words.append((va, actual, ch))

    guard_specs = [
        (X_PRE_GUARD_VA, 16, "zero padding before X cave"),
        (X_CODE_VA + len(cave_code), 16, "zero padding after X cave"),
        (0x1DFB1C, 16, "hdmi_desqueeze_ratio prologue before 0x1dfb2c"),
        (0x1DFB30, 16, "hdmi_desqueeze_ratio body after 0x1dfb2c"),
        (0x1DF690, 16, "desqueeze_ratio vtable call before 0x1df6a4"),
        (0x1DF6B0, 16, "desqueeze_ratio TBB after 0x1df6a4"),
        (0x5F5444, 16, "SetDeSqueeze prologue before 0x5f5454"),
        (0x5F5458, 16, "SetDeSqueeze body after 0x5f5454"),
    ]
    guards = [(ga, read_cp(cp, ga, glen)) for ga, glen, _ in guard_specs]
    doc = {
        "schema_version": 1,
        "design": "anamorphic_17_18x_fx3_v1",
        "kind": "ram_words",
        "ordered": True,
        "build": "fx3_702",
        "camera": "FX3 7.02 / FX3A 2.02",
        "title": "Add 1.7x (code 5) & 1.8x (code 6) Anamorphic De-Squeeze Ratios on LCD & HDMI (d46/d47/d48)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "persistent_writes": False,
        "artifact_sha256": CPAPP_SHA256,
        "generated_by": "windows/tools/modding/fx3/gen_fx3_desqueeze_osd.py",
        "step_check": "d46",
        "step_apply": "d47",
        "step_putback": "d48",
        "cave_range": [f"{X_CODE_VA:#x}", f"{X_CODE_VA + len(cave_code):#x}"],
        "sites": [
            {"ram_address": hex(a), "old": o.hex(), "new": n.hex(), "note": (
                "d47-SetDeSqueeze-56" if a == 0x5F5454 else
                "d47-lcd-hook" if a == 0x1DF6A4 else
                "d47-hdmi-hook" if a == 0x1DFB2C else
                f"cave +{a - X_CODE_VA:#x}"
            )}
            for a, o, n in words
        ],
        "guards": [{"ram_address": hex(ga), "bytes": gb.hex(), "note": gnote} for (ga, _, gnote), (_, gb) in zip(guard_specs, guards)],
    }
    return words, guards, doc


def write_words_header(out_path: Path, design_name: str, words: list, guards: list, status: str):
    lines = [
        f"/* Auto-generated by windows/tools/modding/fx3/gen_fx3_desqueeze_osd.py ({design_name}) -- DO NOT EDIT */",
        f"/* Status: {status} */",
        "",
        f'#define WORDS_DESIGN "{design_name}"',
        "#define WORDS_ORDERED 1",
        "",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "",
        "static const struct ram_word ram_words[] = {",
    ]
    for va, old_b, new_b in words:
        assert va % 4 == 0
        lines.append(
            f"    {{ 0x{va:08x}U, {{ {', '.join(f'0x{x:02x}' for x in old_b)} }}, {{ {', '.join(f'0x{x:02x}' for x in new_b)} }} }},"
        )
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for ga, gb in guards:
        pad = gb + b"\x00" * (16 - len(gb))
        lines.append(f"    {{ 0x{ga:08x}U, {len(gb)}U, {{ {', '.join(f'0x{x:02x}' for x in pad)} }} }},")
    lines += ["};", ""]
    out_path.write_text("\n".join(lines), encoding="utf8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp())
    a = ap.parse_args()
    cp = a.cpapp.read_bytes()
    assert hashlib.sha256(cp).hexdigest() == CPAPP_SHA256
    zig_cc = find_zig_cc()

    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    for words, guards, doc in (
        build_desqueeze_af_fx3(cp, zig_cc),
        build_anamorphic_17_18x_fx3(cp, zig_cc),
    ):
        name = doc["design"]
        out_json = DESIGNS_DIR / f"{name}.json"
        out_h = HELPER_DIR / f"expected_words_{name}.h"
        out_json.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf8")
        write_words_header(out_h, name, words, guards, doc["status"])
        print(f"Wrote {out_json} ({len(words)} sites, {len(guards)} guards) and {out_h}")


if __name__ == "__main__":
    main()

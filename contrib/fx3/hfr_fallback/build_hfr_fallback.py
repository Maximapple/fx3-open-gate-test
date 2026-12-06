"""Build and emulate the eight hfr_fallback_fx3_v3 libraries for FX3 7.02 / FX3A 2.02:

  libJit_fx3_h15.so  read-only probe_127b520 + cpapp-b.bin guard/site check (0 writes)
  libJit_fx3_h16.so  cpapp-b.bin step 1 apply: dead zero cave at 0xacae10 (disjoint from fx3#32/fx3#35/ddxbase)
  libJit_fx3_h17.so  cpapp-b.bin step 2 putback: zero cave at 0xacae10 back to stock
  libJit_fx3_hfrk16.so  cpapp-b.bin step 2 apply: 4 single 4-byte-aligned atomic branch hooks
                       (0x41c20c CP-size3, 0x1df484 CP-lcdfill, 0x407d74 CP-25p30p-mode, 0x9d0fe0 CP-50p60p-mode)
  libJit_fx3_hfrk17.so  cpapp-b.bin step 1 putback: restore 4 atomic branch hooks back to stock
  libJit_fx3_h36.so  libmpr.so level 36: read-only check (17 guards + 33 write sites, 0 writes)
  libJit_fx3_h37.so  libmpr.so level 37: apply (.rela.dyn cave 0x6eb10 FIRST, L2-lvl-avc, MPR-sq-norm,
                       MPR-comb-1/2, MPR-clip-info, MPR-l2-mp4, and scoped FPS+S&Q-gated NRT XML hook 0x25027c LAST)
  libJit_fx3_h38.so  libmpr.so level 38: putback (hooks FIRST in reverse order, cave LAST)

Ported from ZV-E1 hfr_fallback_zv_v3 (f7d442e) to real FX3 7.02 binaries:
  - cpapp-b.bin Fr enum is at [r6, #0x68], Imager drive_mode is at 0x127b520 (0x127aff0 + 0x530).
  - CP-25p30p-mode (0x407d74) uses r5 for drive_mode (keeps 0x0820/0x2820 when [0xc53588]==1 for 25p/29.97p L5 open gate;
    redirects to 0x0824 when only 0x08c0 [0xc53598]==1 is patched). CP-50p60p-mode (0x9d0fe0) uses r6 and sets r0=0x127ab68.
  - libmpr.so supports 23.98p, 24p, 25p, and 29.97p (FrameRate <= 3, fps <= 30) matching ogfile2560_hs_s_fx3_v3 (L19) and
    ogsq_fx3_v2 (L5); 50p/59.94p/100p/119.88p and S&Q >30fps capture rates fall back cleanly to 3840x2160 16:9.
  - MPR-sq-norm (0x11d578) reads 1-byte is_sq at [x20, #0x134] (ldrb) and [x20, #0x136] sq_capture_fps.
  - MPR-clip-info (0xd51c4) loads height in w1 ([x0,#6]) and width in w0 ([x0,#4]) with FrameRate at [x22, #0x1d0].

Usage:
  python build_hfr_fallback.py [FW_DEV_DIR] [OUT_DIR]

Offline Unicorn emulation only (ARM32 Thumb-2 + AArch64 + compiled ELF execution). NOT YET RUN ON PHYSICAL HARDWARE.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_ARCH_ARM64, UC_MODE_ARM,
    UC_HOOK_CODE, UC_HOOK_INTR, UC_PROT_ALL, UC_PROT_READ,
)
from unicorn import arm_const as A32
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"

NAME = "hfr_fallback_fx3_v3"
CP_BASE = 0x108000
CP_SHA256 = "c90d00d807874a5309dc1b65b203287e83608ceee513cc57b53409333fb6bcba"
LM_SHA256 = "9aeef3b9edb3d011c0c90cd2387b3a47bd3b506ebfa57be39ad1a9729771b57c"
LM_LOAD0 = 0x2E192C

# cpapp-b.bin addresses (FX3 7.02; .text ends < 0xacb000; disjoint from fx3#32, fx3#35, ddxbase 0xacaf40)
CP_CAVE = 0xACAE10
CP_HOOK_SIZE3 = 0x41C20C
CP_SIZE3_JOIN = 0x41C288
CP_HOOK_LCDFILL = 0x1DF484
CP_LCDFILL_TBL = 0x1DF4A8
CP_HOOK_25P30P_MODE = 0x407D74
CP_HOOK_50P60P_MODE = 0x9D0FE0
CP_IMAGER_PTR = 0x127AB68
CP_IMAGER_DM = 0x127B520     # Imager 0x127aff0 + 0x530
CP_COL_820 = 0xC53588        # 0x0820 C-column map: 11 stock, 1 when L5 (25p/29.97p open gate) is applied
CP_COL_8C0 = 0xC53598        # 0x08c0 C-column map: 11 stock, 1 when L5/O5 (24p open gate) is applied

# libmpr.so addresses (FX3 7.02; .rela.dyn ABS64 addend==0 cave at 0x6eb10)
LM_CAVE = 0x6EB10
LM_HOOK_COMB1 = 0xD1524
LM_HOOK_COMB1_RET = 0xD1528
LM_HOOK_COMB2 = 0xD179C
LM_HOOK_COMB2_RET = 0xD17A0
LM_HOOK_CLIPINFO = 0xD51C4
LM_HOOK_CLIPINFO_RET = 0xD51CC
LM_HOOK_SQNORM = 0x11D578
LM_HOOK_SQNORM_RET = 0x11D57C
LM_SITE_LVL_AVC = 0x21FB0C
LM_HOOK_L2MP4 = 0x21FF9C
LM_HOOK_L2MP4_RET = 0x21FFA0
LM_HOOK_NRT = 0x25027C
LM_HOOK_NRT_RET = 0x250294

MAX_FR_ENUM = 3              # 0=23.98p, 1=24p, 2=25p, 3=29.97p (matches ogsq_fx3_v2 + ogfile2560_hs_s_fx3_v3)
MAX_FPS_INT = 30             # reject 50p/59.94p/100p/119.88p and S&Q >30fps

MD32 = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
MD64 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

X64 = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")
W64 = lambda n: getattr(A64, f"UC_ARM64_REG_W{n}")


def hx(b: bytes) -> str:
    return ", ".join("0x%02x" % x for x in b)


# ==============================================================================
# Thumb-2 encoders (verified via Capstone)
# ==============================================================================
def t2_bw(src: int, dst: int) -> bytes:
    off = dst - (src + 4)
    assert off % 2 == 0 and -(1 << 24) <= off < (1 << 24)
    imm = (off >> 1) & 0xFFFFFF
    s = (imm >> 23) & 1
    i1 = (imm >> 22) & 1
    i2 = (imm >> 21) & 1
    imm10 = (imm >> 11) & 0x3FF
    imm11 = imm & 0x7FF
    j1 = (1 - i1) ^ s
    j2 = (1 - i2) ^ s
    b = struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0x9000 | (j1 << 13) | (j2 << 11) | imm11)
    d = next(MD32.disasm(b, src, 1))
    assert d.mnemonic == "b.w" and int(d.op_str[1:], 16) == dst, (d.mnemonic, d.op_str, hex(dst))
    return b


def t2_bcond16(src: int, dst: int, cond: int) -> bytes:
    off = dst - (src + 4)
    assert off % 2 == 0 and -256 <= off <= 254, f"bcond16 out of range: {off}"
    b = struct.pack("<H", 0xD000 | ((cond & 0xF) << 8) | ((off >> 1) & 0xFF))
    d = next(MD32.disasm(b, src, 1))
    assert int(d.op_str[1:], 16) == dst, (d.mnemonic, d.op_str, hex(dst))
    return b


def t2_b16(src: int, dst: int) -> bytes:
    off = dst - (src + 4)
    assert off % 2 == 0 and -2048 <= off <= 2046, f"b16 out of range: {off}"
    b = struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))
    d = next(MD32.disasm(b, src, 1))
    assert d.mnemonic == "b" and int(d.op_str[1:], 16) == dst, (d.mnemonic, d.op_str, hex(dst))
    return b


def t2_movw(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    hw1 = 0xF240 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    b = struct.pack("<HH", hw1, hw2)
    d = next(MD32.disasm(b, 0, 1))
    assert d.mnemonic == "movw", (d.mnemonic, d.op_str)
    return b


def t2_movt(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    hw1 = 0xF2C0 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    b = struct.pack("<HH", hw1, hw2)
    d = next(MD32.disasm(b, 0, 1))
    assert d.mnemonic == "movt", (d.mnemonic, d.op_str)
    return b


def build_cp_cave() -> tuple[bytes, dict]:
    """Assemble the Thumb-2 cpapp-b.bin cave at 0xacae10 and the 4 single-word atomic hooks."""
    buf = bytearray()
    def pc(): return CP_CAVE + len(buf)
    def pad4():
        if len(buf) % 4:
            buf.extend(b"\x00\xbf")

    def emit_dm_col_check(fb_target: int, og_target: int):
        """Assuming r0 holds (drive_mode & 0x1fff): jump to og_target iff (0x820 and [CP_COL_820]==1) or (0x8c0 and [CP_COL_8C0]==1), else fb_target."""
        chk_8c0 = pc() + 0x1C
        assert pc() + 42 == fb_target, f"layout mismatch: {pc()+42:#x} != {fb_target:#x}"
        buf.extend(bytes.fromhex("b0f50c6f"))                 # cmp.w r0, #0x8c0
        buf.extend(t2_bcond16(pc(), chk_8c0, 0))              # beq chk_8c0
        buf.extend(bytes.fromhex("b0f5026f"))                 # cmp.w r0, #0x820
        buf.extend(t2_bcond16(pc(), fb_target, 1))            # bne fb_target
        buf.extend(t2_movw(0, CP_COL_820 & 0xFFFF))           # movw r0, #0x3588
        buf.extend(t2_movt(0, CP_COL_820 >> 16))              # movt r0, #0xc5
        buf.extend(bytes.fromhex("0068"))                     # ldr r0, [r0]
        buf.extend(bytes.fromhex("0128"))                     # cmp r0, #1
        buf.extend(t2_bcond16(pc(), og_target, 0))            # beq og_target
        buf.extend(t2_b16(pc(), fb_target))                   # b fb_target
        assert pc() == chk_8c0
        buf.extend(t2_movw(0, CP_COL_8C0 & 0xFFFF))           # movw r0, #0x3598
        buf.extend(t2_movt(0, CP_COL_8C0 >> 16))              # movt r0, #0xc5
        buf.extend(bytes.fromhex("0068"))                     # ldr r0, [r0]
        buf.extend(bytes.fromhex("0128"))                     # cmp r0, #1
        buf.extend(t2_bcond16(pc(), og_target, 0))            # beq og_target

    # 1. CP-size3 (hook at 0x41c20c -> 0xacae10; uses ONLY r0!)
    # Fr enum at [r6, #0x68]: 0=50i/60i, 1=50p/60p, 2=25p/30p, 3=23.98p, 4=24p, 5=100p/120p, 6=200p/240p
    off_size3 = pc()
    assert off_size3 == CP_CAVE
    fb_size3 = off_size3 + 60
    og_size3 = fb_size3 + 12
    buf.extend(bytes.fromhex("966e"))                         # ldr r0, [r6, #0x68]
    buf.extend(bytes.fromhex("00bf"))                         # nop (keep 2B+2B alignment for 18B prefix -> exact 4B parity)
    # Wait: let's use ldr.w r0, [r6, #0x68] (d6f86800 = 4B) directly for exact 18B prefix!
    buf.clear()
    buf.extend(bytes.fromhex("d6f86800"))                     # ldr.w r0, [r6, #0x68]
    buf.extend(bytes.fromhex("0128"))                         # cmp r0, #1 (0=50i/60i, 1=50p/60p)
    buf.extend(t2_bcond16(pc(), fb_size3, 9))                 # bls fb_size3
    buf.extend(bytes.fromhex("0528"))                         # cmp r0, #5 (5=100p/120p, 6=200p/240p)
    buf.extend(t2_bcond16(pc(), fb_size3, 2))                 # bhs fb_size3
    buf.extend(bytes.fromhex("3068"))                         # ldr r0, [r6]
    buf.extend(bytes.fromhex("c0f30c00"))                     # ubfx r0, r0, #0, #0xd
    emit_dm_col_check(fb_size3, og_size3)
    assert pc() == fb_size3
    buf.extend(bytes.fromhex("40f60070"))                     # movw r0, #0xf00 (3840)
    buf.extend(bytes.fromhex("c0f67000"))                     # movt r0, #0x870 (2160)
    buf.extend(t2_bw(pc(), CP_SIZE3_JOIN))                    # b.w 0x41c288
    assert pc() == og_size3
    buf.extend(bytes.fromhex("40f60070"))                     # movw r0, #0xf00 (3840)
    buf.extend(bytes.fromhex("c0f60020"))                     # movt r0, #0xa00 (2560)
    buf.extend(t2_bw(pc(), CP_SIZE3_JOIN))                    # b.w 0x41c288
    pad4()

    # 2. CP-lcdfill (atomic 4B-aligned hook at 0x1df484)
    off_lcdfill = pc()
    lcdfill_fb = off_lcdfill + 62
    lcdfill_og = lcdfill_fb + 4
    lcdfill_stock = lcdfill_og + 4
    buf.extend(bytes.fromhex("012a"))                         # cmp r2, #1
    buf.extend(t2_bcond16(pc(), lcdfill_stock, 1))            # bne lcdfill_stock
    buf.extend(t2_movw(0, CP_IMAGER_DM & 0xFFFF))             # movw r0, #0xb520
    buf.extend(t2_movt(0, CP_IMAGER_DM >> 16))                # movt r0, #0x127
    buf.extend(bytes.fromhex("b0f80000"))                     # ldrh.w r0, [r0]
    buf.extend(bytes.fromhex("c0f30c00"))                     # ubfx r0, r0, #0, #0xd
    emit_dm_col_check(lcdfill_fb, lcdfill_og)
    assert pc() == lcdfill_fb
    buf.extend(bytes.fromhex("0320"))                         # movs r0, #3
    buf.extend(bytes.fromhex("7047"))                         # bx lr
    assert pc() == lcdfill_og
    buf.extend(bytes.fromhex("0020"))                         # movs r0, #0
    buf.extend(bytes.fromhex("7047"))                         # bx lr
    assert pc() == lcdfill_stock
    buf.extend(t2_movw(0, CP_LCDFILL_TBL & 0xFFFF))           # movw r0, #0xf4a8
    buf.extend(t2_movt(0, CP_LCDFILL_TBL >> 16))              # movt r0, #0x1d
    buf.extend(bytes.fromhex("50f82200"))                     # ldr.w r0, [r0, r2, lsl #2]
    buf.extend(bytes.fromhex("7047"))                         # bx lr
    pad4()

    # 3. CP-25p30p-mode (atomic 4B-aligned hook at 0x407d74 inside 0x407c48 4K 25p/30p [Fr==2] dispatch)
    # CRITICAL: in 0x407c48, r5 (and r1) holds the drive mode (`mov r0, r5` at 0x407e0c), while r6 is size_class!
    # r0 already holds GetImager(0) from 0x407d70 and MUST be preserved for bl 0x8562c6.
    # If L5 patched 0x820 ([0xc53588]==1), keep stock 0x0820/0x2820 (25p/29.97p open gate!).
    # If ONLY 0x8c0 is patched ([0xc53588]!=1 and [0xc53598]==1, e.g. O5 --only-24p), route to 0x0824.
    off_25p30pmode = pc()
    use_824_30p = off_25p30pmode + 28
    stock_25p30p = use_824_30p + 12
    buf.extend(t2_movw(5, CP_COL_820 & 0xFFFF))               # movw r5, #0x3588
    buf.extend(t2_movt(5, CP_COL_820 >> 16))                  # movt r5, #0xc5
    buf.extend(bytes.fromhex("2d68"))                         # ldr r5, [r5]
    buf.extend(bytes.fromhex("012d"))                         # cmp r5, #1
    buf.extend(t2_bcond16(pc(), stock_25p30p, 0))             # beq stock_25p30p
    buf.extend(t2_movw(5, CP_COL_8C0 & 0xFFFF))               # movw r5, #0x3598
    buf.extend(t2_movt(5, CP_COL_8C0 >> 16))                  # movt r5, #0xc5
    buf.extend(bytes.fromhex("2d68"))                         # ldr r5, [r5]
    buf.extend(bytes.fromhex("012d"))                         # cmp r5, #1
    buf.extend(t2_bcond16(pc(), stock_25p30p, 1))             # bne stock_25p30p
    assert pc() == use_824_30p
    buf.extend(bytes.fromhex("40f62405"))                     # movw r5, #0x824
    buf.extend(bytes.fromhex("40f62401"))                     # movw r1, #0x824
    buf.extend(t2_bw(pc(), 0x407DEA))                         # b.w 0x407dea
    assert pc() == stock_25p30p
    buf.extend(bytes.fromhex("b8f1020f"))                     # cmp.w r8, #2 (stock 0x407d74)
    buf.extend(t2_bw(pc(), 0x407D78))                         # b.w 0x407d78
    pad4()

    # 4. CP-50p60p-mode (atomic 4B-aligned hook at 0x9d0fe0 inside 0x9d0f08 4K 50p/60p [Fr==0/1] dispatch)
    # 0x9d0fe0 is `movs r0, #0; bl 0x85617e` (0x9d0fe6 is `cmp.w r8, #2`, mod4==2).
    # In 0x9d0f08, r6 (and r1) holds the drive mode (`mov r0, r6` at 0x9d1030).
    # Load r0 = CP_IMAGER_PTR (0x127ab68, what GetImager(0) returns) once at top and preserve r0 on both exits!
    off_50p60pmode = pc()
    use_824_50p60p = off_50p60pmode + 36
    stock_50p60p = use_824_50p60p + 12
    buf.extend(t2_movw(0, CP_IMAGER_PTR & 0xFFFF))            # movw r0, #0xab68
    buf.extend(t2_movt(0, CP_IMAGER_PTR >> 16))               # movt r0, #0x127
    buf.extend(t2_movw(6, CP_COL_820 & 0xFFFF))               # movw r6, #0x3588
    buf.extend(t2_movt(6, CP_COL_820 >> 16))                  # movt r6, #0xc5
    buf.extend(bytes.fromhex("3668"))                         # ldr r6, [r6]
    buf.extend(bytes.fromhex("012e"))                         # cmp r6, #1
    buf.extend(t2_bcond16(pc(), use_824_50p60p, 0))           # beq use_824_50p60p
    buf.extend(t2_movw(6, CP_COL_8C0 & 0xFFFF))               # movw r6, #0x3598
    buf.extend(t2_movt(6, CP_COL_8C0 >> 16))                  # movt r6, #0xc5
    buf.extend(bytes.fromhex("3668"))                         # ldr r6, [r6]
    buf.extend(bytes.fromhex("012e"))                         # cmp r6, #1
    buf.extend(t2_bcond16(pc(), stock_50p60p, 1))             # bne stock_50p60p
    assert pc() == use_824_50p60p
    buf.extend(bytes.fromhex("40f62406"))                     # movw r6, #0x824
    buf.extend(bytes.fromhex("40f62401"))                     # movw r1, #0x824
    buf.extend(t2_bw(pc(), 0x9D100E))                         # b.w 0x9d100e (bl 0x8562c6 -> returns 0x0824)
    assert pc() == stock_50p60p
    buf.extend(bytes.fromhex("b8f1020f"))                     # cmp.w r8, #2 (stock 0x9d0fe6)
    buf.extend(t2_bw(pc(), 0x9D0FEA))                         # b.w 0x9d0fea
    pad4()

    cave = bytes(buf)
    # Disjoint from fx3#35 (ends 0xacae00) + 16B pre-guard (0xacae00..0xacae10), and ddxbase pre-guard (0xacaf30..0xacaf40) + post-guard
    assert len(cave) % 4 == 0 and CP_CAVE + len(cave) <= 0xACAF20, f"cp cave too large: {len(cave)} (end {CP_CAVE+len(cave):#x})"

    dis = list(MD32.disasm(cave, CP_CAVE))
    assert sum(i.size for i in dis) == len(cave), "un-decoded bytes in cp cave!"
    for i in dis:
        assert i.mnemonic not in ("bl", "blx", "svc", "push", "pop"), f"forbidden cp insn: {i.mnemonic}"

    hooks = {
        "CP-size3": (CP_HOOK_SIZE3, t2_bw(CP_HOOK_SIZE3, off_size3)),
        "CP-lcdfill": (CP_HOOK_LCDFILL, t2_bw(CP_HOOK_LCDFILL, off_lcdfill)),
        "CP-25p30p-mode": (CP_HOOK_25P30P_MODE, t2_bw(CP_HOOK_25P30P_MODE, off_25p30pmode)),
        "CP-50p60p-mode": (CP_HOOK_50P60P_MODE, t2_bw(CP_HOOK_50P60P_MODE, off_50p60pmode)),
    }
    return cave, hooks


# ==============================================================================
# AArch64 encoders (verified via Capstone)
# ==============================================================================
def a64_b(pc: int, target: int) -> bytes:
    d = target - pc
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27)
    return struct.pack("<I", 0x14000000 | ((d >> 2) & 0x03FFFFFF))


def a64_bcond(pc: int, target: int, cond: int) -> bytes:
    d = target - pc
    assert d % 4 == 0 and -(1 << 20) <= d < (1 << 20)
    return struct.pack("<I", 0x54000000 | (((d >> 2) & 0x7FFFF) << 5) | (cond & 0xF))


def a64_cbz32(pc: int, target: int, rt: int) -> bytes:
    d = target - pc
    assert d % 4 == 0 and -(1 << 20) <= d < (1 << 20)
    return struct.pack("<I", 0x34000000 | (((d >> 2) & 0x7FFFF) << 5) | (rt & 0x1F))


def a64_ldr32(rt: int, rn: int, off: int) -> bytes:
    assert off % 4 == 0 and 0 <= off < 16384
    return struct.pack("<I", 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt)


def a64_ldrh(rt: int, rn: int, off: int) -> bytes:
    assert off % 2 == 0 and 0 <= off < 8192
    return struct.pack("<I", 0x79400000 | ((off // 2) << 10) | (rn << 5) | rt)


def a64_ldrb(rt: int, rn: int, off: int) -> bytes:
    assert 0 <= off < 4096
    return struct.pack("<I", 0x39400000 | (off << 10) | (rn << 5) | rt)


def a64_cmp_imm32(rn: int, imm: int) -> bytes:
    assert 0 <= imm < 4096
    return struct.pack("<I", 0x7100001F | (imm << 10) | (rn << 5))


def a64_movz32(rd: int, imm: int) -> bytes:
    assert 0 <= imm < 65536
    return struct.pack("<I", 0x52800000 | (imm << 5) | rd)


def a64_csel32(rd: int, rn: int, rm: int, cond: int) -> bytes:
    return struct.pack("<I", 0x1A800000 | (rm << 16) | ((cond & 0xF) << 12) | (rn << 5) | rd)


def a64_umull(xd: int, wn: int, wm: int) -> bytes:
    return struct.pack("<I", 0x9BA07C00 | (wm << 16) | (wn << 5) | xd)


def a64_cmp_reg64(xn: int, xm: int) -> bytes:
    return struct.pack("<I", 0xEB00001F | (xm << 16) | (xn << 5))


def build_lm_cave() -> tuple[bytes, dict]:
    """Assemble the AArch64 libmpr.so cave at 0x6eb10 (.rela.dyn) and its 6 branch hooks."""
    insns = []
    def pc(): return LM_CAVE + 4 * len(insns)

    def emit_comb(fps_off: int, ret_va: int) -> int:
        base = pc()
        chk = base + 8 * 4
        fb = base + 16 * 4
        done = base + 17 * 4
        insns.extend([
            a64_ldrh(9, 27, 4),
            a64_ldrh(0, 27, 6),
            a64_cmp_imm32(9, 0xF00),
            a64_bcond(base + 3 * 4, done, 1),
            a64_cmp_imm32(0, 0x870),
            a64_bcond(base + 5 * 4, chk, 0),
            a64_cmp_imm32(0, 0xA00),
            a64_bcond(base + 7 * 4, done, 1),
            a64_ldr32(9, 20, fps_off),
            a64_cmp_imm32(9, MAX_FR_ENUM),
            a64_bcond(base + 10 * 4, fb, 8),
            a64_ldrh(9, 19, 0x86),
            a64_cmp_imm32(9, MAX_FPS_INT),
            a64_bcond(base + 13 * 4, fb, 8),
            a64_movz32(0, 0xA00),
            a64_b(base + 15 * 4, done),
            a64_movz32(0, 0x870),
            a64_b(base + 17 * 4, ret_va),
        ])
        return base

    off_comb1 = emit_comb(0x76C, LM_HOOK_COMB1_RET)
    off_comb2 = emit_comb(0x788, LM_HOOK_COMB2_RET)

    # 2b. MPR-clip-info (hook at 0xd51c4 inside SetMediaProfileClipInfoParam -> ret 0xd51cc)
    # CRITICAL FX3 difference: 0xd51c4 loads height into w1 ([x0,#6]) and 0xd51c8 loads width into w0 ([x0,#4]);
    # 0xd51cc stores w1 to [x19,#0x112] and w0 to [x19,#0x110]. [x22,#0x1d0] holds FrameRate (0..3 <=30p).
    off_clipinfo = pc()
    ci_chk = off_clipinfo + 8 * 4
    ci_fb = off_clipinfo + 13 * 4
    ci_done = off_clipinfo + 14 * 4
    insns.extend([
        a64_ldrh(1, 0, 6),                            # 0: ldrh w1, [x0, #6] (height)
        a64_ldrh(0, 0, 4),                            # 1: ldrh w0, [x0, #4] (width)
        a64_cmp_imm32(0, 0xF00),                      # 2: cmp w0, #0xf00
        a64_bcond(off_clipinfo + 3 * 4, ci_done, 1),  # 3: b.ne done
        a64_cmp_imm32(1, 0x870),                      # 4: cmp w1, #0x870
        a64_bcond(off_clipinfo + 5 * 4, ci_chk, 0),   # 5: b.eq chk
        a64_cmp_imm32(1, 0xA00),                      # 6: cmp w1, #0xa00
        a64_bcond(off_clipinfo + 7 * 4, ci_done, 1),  # 7: b.ne done
        a64_ldr32(9, 22, 0x1D0),                      # 8 (chk): ldr w9, [x22, #0x1d0]
        a64_cmp_imm32(9, MAX_FR_ENUM),                # 9: cmp w9, #3
        a64_bcond(off_clipinfo + 10 * 4, ci_fb, 8),   # 10: b.hi fb
        a64_movz32(1, 0xA00),                         # 11: mov w1, #0xa00
        a64_b(off_clipinfo + 12 * 4, ci_done),        # 12: b done
        a64_movz32(1, 0x870),                         # 13 (fb): mov w1, #0x870
        a64_b(off_clipinfo + 14 * 4, LM_HOOK_CLIPINFO_RET),  # 14 (done): b 0xd51cc
    ])

    # 3. MPR-sq-norm (hook at 0x11d578: ldrb [x20, #0x134] is_sq; ldrh w2, [x20, #0x136] sq_capture_fps -> ret 0x11d57c)
    off_sqnorm = pc()
    insns.extend([
        a64_ldrb(9, 20, 0x134),                       # ldrb w9, [x20, #0x134] (is_sq)
        a64_ldrh(2, 20, 0x136),                       # ldrh w2, [x20, #0x136] (sq_capture_fps)
        a64_cmp_imm32(9, 1),                          # cmp w9, #1
        a64_csel32(2, 2, 31, 0),                      # csel w2, w2, wzr, eq
        a64_b(off_sqnorm + 4 * 4, LM_HOOK_SQNORM_RET),
    ])

    # 4. MPR-l2-mp4 (hook at 0x21ff9c: strh w6, [x0, #0x40] -> ret 0x21ffa0)
    off_l2mp4 = pc()
    m_chk = off_l2mp4 + 6 * 4
    m_fb = off_l2mp4 + 14 * 4
    m_done = off_l2mp4 + 15 * 4
    insns.extend([
        a64_cmp_imm32(7, 0xF00),
        a64_bcond(off_l2mp4 + 1 * 4, m_done, 1),
        a64_cmp_imm32(6, 0x870),
        a64_bcond(off_l2mp4 + 3 * 4, m_chk, 0),
        a64_cmp_imm32(6, 0xA00),
        a64_bcond(off_l2mp4 + 5 * 4, m_done, 1),
        a64_ldr32(9, 1, 0x18),
        a64_cmp_imm32(9, MAX_FR_ENUM),
        a64_bcond(off_l2mp4 + 8 * 4, m_fb, 8),
        a64_ldr32(9, 1, 0x28),
        a64_cmp_imm32(9, MAX_FPS_INT),
        a64_bcond(off_l2mp4 + 11 * 4, m_fb, 8),
        a64_movz32(6, 0xA00),
        a64_b(off_l2mp4 + 13 * 4, m_done),
        a64_movz32(6, 0x870),
        bytes.fromhex("06800079"),                    # strh w6, [x0, #0x40]
        a64_b(off_l2mp4 + 16 * 4, LM_HOOK_L2MP4_RET),
    ])

    # 5. MPR-nrt-xml (post-SetVideoFrame hook at 0x25027c -> ret 0x250294)
    off_nrt = pc()
    n_setog = off_nrt + 20 * 4
    n_done = off_nrt + 22 * 4
    insns.extend([
        a64_ldrh(0, 20, 0x5E),                        # 0: ldrh w0, [x20, #0x5e]
        a64_movz32(9, 1),                             # 1: mov w9, #1
        a64_cmp_imm32(0, 0x870),                      # 2: cmp w0, #0x870
        a64_bcond(off_nrt + 3 * 4, n_done, 1),        # 3: b.ne done
        a64_ldrh(8, 20, 0x5C),                        # 4: ldrh w8, [x20, #0x5c]
        a64_cmp_imm32(8, 0xF00),                      # 5: cmp w8, #0xf00
        a64_bcond(off_nrt + 6 * 4, n_done, 1),        # 6: b.ne done
        a64_ldr32(10, 20, 0x58),                      # 7: ldr w10, [x20, #0x58]
        a64_cbz32(off_nrt + 8 * 4, n_done, 10),       # 8: cbz w10, done
        a64_movz32(11, MAX_FPS_INT),                  # 9: mov w11, #30 (23.98p/24p/25p/29.97p)
        a64_ldr32(8, 20, 0x54),                       # 10: ldr w8, [x20, #0x54]
        a64_umull(10, 10, 11),                        # 11: umull x10, w10, w11
        a64_cmp_reg64(8, 10),                         # 12: cmp x8, x10
        a64_bcond(off_nrt + 13 * 4, n_done, 8),       # 13: b.hi done
        a64_ldr32(10, 20, 0x50),                      # 14: ldr w10, [x20, #0x50]
        a64_cbz32(off_nrt + 15 * 4, n_setog, 10),     # 15: cbz w10, set_og
        a64_ldr32(8, 20, 0x4C),                       # 16: ldr w8, [x20, #0x4c]
        a64_umull(10, 10, 11),                        # 17: umull x10, w10, w11
        a64_cmp_reg64(8, 10),                         # 18: cmp x8, x10
        a64_bcond(off_nrt + 19 * 4, n_done, 8),       # 19: b.hi done
        a64_movz32(0, 0xA00),                         # 20: mov w0, #0xa00
        a64_movz32(9, 0),                             # 21: mov w9, #0
        bytes.fromhex("bf030239"),                    # 22: strb wzr, [x29, #0x80]
        bytes.fromhex("a07700b9"),                    # 23: str w0, [x29, #0x74]
        bytes.fromhex("bfa30239"),                    # 24: strb wzr, [x29, #0xa8]
        struct.pack("<I", 0x3901E3A9),                # 25: strb w9, [x29, #0x78]
        a64_b(off_nrt + 26 * 4, LM_HOOK_NRT_RET),     # 26: b 0x250294
    ])

    cave = b"".join(insns)
    assert len(cave) == 100 * 4  # 400 bytes -> 17 ABS64 records (408 bytes: 0x6eb10..0x6eca8)
    dis = list(MD64.disasm(cave, LM_CAVE))
    assert len(dis) == 100, f"decoded {len(dis)} != 100"
    for d in dis:
        assert d.mnemonic not in ("bl", "blr", "br", "ret", "svc", "msr", "mrs", "stp", "ldp"), d
        if d.mnemonic not in ("str", "strh", "strb", "b", "b.ne", "b.eq", "b.hi", "cbz", "cmp"):
            dst = d.op_str.split(",")[0].strip()
            assert dst in ("w0", "w1", "w2", "w6", "w8", "w9", "w10", "w11", "x8", "x9", "x10", "x11"), f"bad dst: {d.mnemonic} {d.op_str}"

    hooks = {
        "MPR-comb-1": (LM_HOOK_COMB1, a64_b(LM_HOOK_COMB1, off_comb1)),
        "MPR-comb-2": (LM_HOOK_COMB2, a64_b(LM_HOOK_COMB2, off_comb2)),
        "MPR-clip-info": (LM_HOOK_CLIPINFO, a64_b(LM_HOOK_CLIPINFO, off_clipinfo)),
        "MPR-sq-norm": (LM_HOOK_SQNORM, a64_b(LM_HOOK_SQNORM, off_sqnorm)),
        "MPR-l2-mp4": (LM_HOOK_L2MP4, a64_b(LM_HOOK_L2MP4, off_l2mp4)),
        "MPR-nrt-xml": (LM_HOOK_NRT, a64_b(LM_HOOK_NRT, off_nrt)),
    }
    return cave, hooks


# ==============================================================================
# Header & JSON generation
# ==============================================================================
def gen_headers_and_json(cp: bytes, lm: bytes, lm_path: Path, out_dir: Path):
    cp_cave, cp_hooks = build_cp_cave()
    lm_cave, lm_hooks = build_lm_cave()

    lm_recs = (len(lm_cave) + 23) // 24
    lm_win = lm_recs * 24
    with open(lm_path, "rb") as f:
        ef = ELFFile(f)
        sec = ef.get_section_by_name(".rela.dyn")
        sh_off, sh_sz = sec["sh_offset"], sec["sh_size"]
    assert sh_off <= LM_CAVE and LM_CAVE + lm_win <= sh_off + sh_sz
    assert (LM_CAVE - sh_off) % 24 == 0
    for k in range(lm_recs):
        _off, info, add = struct.unpack_from("<QQq", lm, LM_CAVE + 24 * k)
        assert (info & 0xFFFFFFFF) == 0x101 and add == 0, f"non-ABS64 at rec {k}"

    # Verify stock bytes in cpapp-b.bin
    assert not any(cp[0xACAE00 - CP_BASE : 0xACAF30 - CP_BASE])
    assert cp[CP_HOOK_SIZE3 - CP_BASE : CP_HOOK_SIZE3 - CP_BASE + 4] == bytes.fromhex("43f24410")
    assert cp[CP_HOOK_LCDFILL - CP_BASE : CP_HOOK_LCDFILL - CP_BASE + 4] == bytes.fromhex("08a050f8")
    assert cp[CP_HOOK_25P30P_MODE - CP_BASE : CP_HOOK_25P30P_MODE - CP_BASE + 4] == bytes.fromhex("b8f1020f")
    assert cp[CP_HOOK_50P60P_MODE - CP_BASE : CP_HOOK_50P60P_MODE - CP_BASE + 4] == bytes.fromhex("002085f6")

    # Verify stock bytes in libmpr.so
    assert lm[LM_HOOK_COMB1 : LM_HOOK_COMB1 + 4] == bytes.fromhex("600f4079")
    assert lm[LM_HOOK_COMB2 : LM_HOOK_COMB2 + 4] == bytes.fromhex("600f4079")
    assert lm[LM_HOOK_CLIPINFO : LM_HOOK_CLIPINFO + 4] == bytes.fromhex("010c4079")
    assert lm[LM_HOOK_SQNORM : LM_HOOK_SQNORM + 4] == bytes.fromhex("826e4279")
    assert lm[LM_SITE_LVL_AVC : LM_SITE_LVL_AVC + 4] == bytes.fromhex("20040054")
    assert lm[LM_HOOK_L2MP4 : LM_HOOK_L2MP4 + 4] == bytes.fromhex("06800079")
    assert lm[LM_HOOK_NRT : LM_HOOK_NRT + 4] == bytes.fromhex("80be4079")

    # --- CP headers (h16/h17 cave, k16/k17 main, h15 probe+check) ---
    rows_cp_cave = [
        (CP_CAVE + 4 * k, bytes(4), cp_cave[4 * k : 4 * k + 4], f"CP-cave word {k}")
        for k in range(len(cp_cave) // 4)
    ]
    rows_cp_main = [
        (va, cp[va - CP_BASE : va - CP_BASE + 4], new_b, f"COMMIT {name} (4B atomic)")
        for name, (va, new_b) in cp_hooks.items()
    ]
    g_cp_cave = [0xACAE00, CP_CAVE + len(cp_cave)]
    g_cp_main = [
        0x41C1FC, 0x41C210,
        0x1DF474, 0x1DF488,
        0x407D64, 0x407D78,
        0x9D0FD0, 0x9D0FE4,
    ]
    for g in g_cp_cave + g_cp_main:
        for a, *_ in rows_cp_cave + rows_cp_main:
            assert not (g < a + 4 and a < g + 16), f"cp guard {g:#x} overlaps site {a:#x}"

    def write_words_h(fname: str, design_name: str, rows, guards, note: str):
        out = [
            f"/* Generated by build_hfr_fallback.py from cpapp-b.bin sha256 {CP_SHA256[:16]}. {note} */",
            f'#define WORDS_DESIGN "{design_name}"',
            "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
            "static const struct ram_word ram_words[] = {",
        ]
        out += [f"    {{ 0x{a:x}, {{ {hx(s)} }}, {{ {hx(c)} }} }},   /* {why} */" for a, s, c, why in rows]
        out += [
            "};",
            "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
            "static const struct ram_guard ram_guards[] = {",
        ]
        out += [f"    {{ 0x{a:x}, 16, {{ {hx(cp[a - CP_BASE : a - CP_BASE + 16])} }} }}," for a in guards]
        (out_dir / fname).write_text("\n".join(out + ["};"]) + "\n", encoding="ascii")

    write_words_h("expected_words_hfr_cp_cave_fx3_v3.h", f"{NAME}_cp_cave", rows_cp_cave, g_cp_cave, "Step 1: dead Thumb-2 cave at 0xacae10.")
    write_words_h("expected_words_hfr_cp_main_fx3_v3.h", f"{NAME}_cp_main", rows_cp_main, g_cp_main, "Step 2: 4 atomic 4B-aligned branch commits.")

    # h15 probe + check header
    probe_code_pages = [
        (0x857000, hashlib.sha256(cp[0x857000 - CP_BASE : 0x857000 - CP_BASE + 4096]).digest()),
        (0x859000, hashlib.sha256(cp[0x859000 - CP_BASE : 0x859000 - CP_BASE + 4096]).digest()),
    ]
    chk = [
        f"/* Generated by build_hfr_fallback.py from cpapp-b.bin sha256 {CP_SHA256[:16]}. Read-only h15 probe + check table. */",
        "struct code_page { u32 address; u8 sha256[32]; };",
        "static const struct code_page code_pages[] = {",
    ]
    chk += [f"    {{ 0x{a:x}, {{ {hx(d)} }} }}," for a, d in probe_code_pages]
    chk += [
        "};",
        "struct chk_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct chk_word chk_words[] = {",
    ]
    chk += [f"    {{ 0x{a:x}, {{ {hx(s)} }}, {{ {hx(c)} }} }},   /* {why} */" for a, s, c, why in rows_cp_cave + rows_cp_main]
    chk += [
        "};",
        "struct chk_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct chk_guard chk_guards[] = {",
    ]
    chk += [f"    {{ 0x{a:x}, 16, {{ {hx(cp[a - CP_BASE : a - CP_BASE + 16])} }} }}," for a in g_cp_cave + g_cp_main]
    (out_dir / "expected_hfr_probe_check_fx3_v3.h").write_text("\n".join(chk + ["};"]) + "\n", encoding="ascii")

    # --- libmpr.so PB header (h36/h37/h38) ---
    lm_guards = [
        (0x0, 16, 0, lm[0:16], b""),
        (LM_CAVE - 16, 16, 0, lm[LM_CAVE - 16 : LM_CAVE], b""),
        (LM_CAVE + lm_win, 16, 0, lm[LM_CAVE + lm_win : LM_CAVE + lm_win + 16], b""),
        (LM_HOOK_COMB1 - 16, 16, 0, lm[LM_HOOK_COMB1 - 16 : LM_HOOK_COMB1], b""),
        (LM_HOOK_COMB1 + 4, 16, 0, lm[LM_HOOK_COMB1 + 4 : LM_HOOK_COMB1 + 20], b""),
        (LM_HOOK_COMB2 - 16, 16, 0, lm[LM_HOOK_COMB2 - 16 : LM_HOOK_COMB2], b""),
        (LM_HOOK_COMB2 + 4, 16, 0, lm[LM_HOOK_COMB2 + 4 : LM_HOOK_COMB2 + 20], b""),
        (LM_HOOK_CLIPINFO - 16, 16, 0, lm[LM_HOOK_CLIPINFO - 16 : LM_HOOK_CLIPINFO], b""),
        (LM_HOOK_CLIPINFO + 4, 16, 0, lm[LM_HOOK_CLIPINFO + 4 : LM_HOOK_CLIPINFO + 20], b""),
        (LM_HOOK_SQNORM - 16, 16, 0, lm[LM_HOOK_SQNORM - 16 : LM_HOOK_SQNORM], b""),
        (LM_HOOK_SQNORM + 4, 16, 0, lm[LM_HOOK_SQNORM + 4 : LM_HOOK_SQNORM + 20], b""),
        (LM_SITE_LVL_AVC - 16, 16, 0, lm[LM_SITE_LVL_AVC - 16 : LM_SITE_LVL_AVC], b""),
        (LM_SITE_LVL_AVC + 4, 16, 0, lm[LM_SITE_LVL_AVC + 4 : LM_SITE_LVL_AVC + 20], b""),
        (LM_HOOK_L2MP4 - 16, 16, 0, lm[LM_HOOK_L2MP4 - 16 : LM_HOOK_L2MP4], b""),
        (LM_HOOK_L2MP4 + 4, 16, 0, lm[LM_HOOK_L2MP4 + 4 : LM_HOOK_L2MP4 + 20], b""),
        (LM_HOOK_NRT - 16, 16, 0, lm[LM_HOOK_NRT - 16 : LM_HOOK_NRT], b""),
        (LM_HOOK_NRT + 4, 16, 0, lm[LM_HOOK_NRT + 4 : LM_HOOK_NRT + 20], b""),
    ]

    lm_sites = []
    lm_patch_json = []
    for o in range(0, len(lm_cave), 16):
        n = min(16, len(lm_cave) - o)
        s = lm[LM_CAVE + o : LM_CAVE + o + n]
        c = lm_cave[o : o + n]
        lm_sites.append((LM_CAVE + o, n, 1, s, c))
        lm_patch_json.append(dict(
            binary="libmpr.so", id=f"MPR-cave-{o//16:02d}", file_off=hex(LM_CAVE + o), va=hex(LM_CAVE + o),
            old=s.hex(), new=c.hex(), code=True, note="AArch64 cave chunk in post-relocation .rela.dyn",
        ))

    ordered_hooks = [
        ("L2-lvl-avc", LM_SITE_LVL_AVC, bytes.fromhex("22040054"), "Long-GOP AVC level b.eq -> b.hs (h >= 2160)"),
        ("MPR-sq-norm", LM_HOOK_SQNORM, lm_hooks["MPR-sq-norm"][1], "Normalize RecAttributeParam+0x28 sq_capture_fps to 0 when is_sq != 1"),
        ("MPR-comb-1", LM_HOOK_COMB1, lm_hooks["MPR-comb-1"][1], "g_videoParamComb height consumer 1 (FrameRate<=3 & sq_fps<=30 -> 2560 else 2160)"),
        ("MPR-comb-2", LM_HOOK_COMB2, lm_hooks["MPR-comb-2"][1], "g_videoParamComb height consumer 2 (FrameRate<=3 & sq_fps<=30 -> 2560 else 2160)"),
        ("MPR-clip-info", LM_HOOK_CLIPINFO, lm_hooks["MPR-clip-info"][1], "SetMediaProfileClipInfoParam height consumer (FrameRate<=3 -> 2560 else 2160)"),
        ("MPR-l2-mp4", LM_HOOK_L2MP4, lm_hooks["MPR-l2-mp4"][1], "RecAttribute MP4 height (FramePerSec<=3 & norm sq_fps<=30 -> 2560 else 2160)"),
        ("MPR-nrt-xml", LM_HOOK_NRT, lm_hooks["MPR-nrt-xml"][1], "NrtMetaWrapper::Init post-SetVideoFrame hook (formatFps<=30 & captureFps<=30 -> 2560/noasp)"),
    ]
    for hid, va, new_b, note in ordered_hooks:
        old_b = lm[va : va + 4]
        lm_sites.append((va, 4, 1, old_b, new_b))
        lm_patch_json.append(dict(binary="libmpr.so", id=hid, file_off=hex(va), va=hex(va), old=old_b.hex(), new=new_b.hex(), code=True, note=note))

    for gv, gn, _, _, _ in lm_guards:
        for sv, sn, _, _, _ in lm_sites:
            assert not (gv < sv + sn and sv < gv + gn), f"lm guard {gv:#x} overlaps site {sv:#x}"

    all_lm = lm_guards + lm_sites
    assert len(all_lm) <= 64
    h = [
        f"/* Generated by build_hfr_fallback.py {NAME}, verified against libmpr.so {LM_SHA256[:16]}... (FX3 7.02). */",
        "/* Guards first, then .rela.dyn cave chunks, L2-lvl-avc, MPR-sq-norm, and live hooks LAST (putback restores hooks FIRST). */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB "libmpr.so"',
        f"#define PB_N_S0 {len(all_lm)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 64",
        f"static const struct pb_site pb_s0[{len(all_lm)}] = {{",
    ]
    h += [f"    {{ 0x{v:x}, {n}, {k}, {{ {hx(s)} }}, {{ {hx(c)} }} }}," for v, n, k, s, c in all_lm]
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    (out_dir / f"expected_pb_{NAME}.h").write_text("\n".join(h) + "\n", encoding="ascii")

    # Design JSON
    cp_patch_json = [
        dict(binary="cpapp-b.bin", id="CP-cave", file_off=hex(CP_CAVE - CP_BASE), ram_address=hex(CP_CAVE),
             length=len(cp_cave), old=bytes(len(cp_cave)).hex(), new=cp_cave.hex(), code=False, cave_code=True,
             note="Step 1 (h16/h17): Thumb-2 trampolines in verified .text-tail zero cave (disjoint from fx3#32, fx3#35, and ddxbase 0xacaf40)")
    ] + [
        dict(binary="cpapp-b.bin", id=name, file_off=hex(va - CP_BASE), ram_address=hex(va),
             length=4, old=cp[va - CP_BASE : va - CP_BASE + 4].hex(), new=new_b.hex(), code=True,
             note="Step 2 (k16/k17): single 4-byte-aligned atomic Thumb-2 branch commit")
        for name, (va, new_b) in cp_hooks.items()
    ]
    design = dict(
        schema_version=2,
        design=NAME,
        build="fx3_702",
        camera="ILME-FX3, firmware 7.02 (and ILME-FX3A 2.02)",
        title="Seamless 50p/60p/120p 16:9 Auto-Fallback (atomic cpapp-b.bin + S&Q/XML-fixed libmpr.so)",
        status="offline-emulated only (ARM32 Thumb-2 + AArch64 + ELF); NOT YET RUN ON PHYSICAL HARDWARE",
        persistent_writes=False,
        artifact_sha256={"cpapp-b.bin": CP_SHA256, "libmpr.so": LM_SHA256},
        replaces=["outsz2560_fx3_v1", "lcdfill_fx3"],
        stacking_notes=[
            "Run read-only probe h15 first to confirm live *(uint16_t*)0x127b520 values across 24p/25p/30p/50p/60p/120p/stills/playback.",
            "Pair with L5 (ogsq_fx3_v2) + L19 (ogfile2560_hs_s_fx3_v3) + I19 (ogfilesi2560_fx3_v2) for 23.98p/24p/25p/29.97p 3:2 open gate and automatic 50p/60p/100p/120p 16:9 fallback.",
            "Zero byte/guard overlap with ddxbase (0xacaf40), lcd32dsq_fx3_v1, fx3#32 (0xaca960), fx3#35 (0xacaa80), outsz4224, avdec32, nrvoff/nrsoff/lim28off.",
        ],
        patches=cp_patch_json + lm_patch_json,
        not_checked=["on a physical camera (live 0x127b520 probe h15 required first)"],
    )
    (out_dir / f"{NAME}.json").write_text(json.dumps(design, indent=1) + "\n", encoding="utf-8")

    return cp_cave, cp_hooks, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_cave, lm_guards, lm_sites


# ==============================================================================
# Compilation (ziglang -> aarch64-linux-gnu freestanding shared objects)
# ==============================================================================
def compile_libs(sen_path: Path, out_dir: Path) -> dict[str, Path]:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}

    h15 = out_dir / "libJit_fx3_h15.so"
    subprocess.run(
        base_flags + [
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-unused-variable",
            "-DDUMP=0", "-I", str(out_dir), "-I", str(HERE), "-I", str(CT6 / "helper_fx3"),
            str(HERE / "hfr_probe_check.c"), str(sen_path), "-o", str(h15),
        ],
        check=True, cwd=HERE, capture_output=True,
    )
    built["h15"] = h15

    for key, fname, lvl, hdr in (
        ("h16", "libJit_fx3_h16.so", 16, "expected_words_hfr_cp_cave_fx3_v3.h"),
        ("h17", "libJit_fx3_h17.so", 17, "expected_words_hfr_cp_cave_fx3_v3.h"),
        ("k16", "libJit_fx3_hfrk16.so", 16, "expected_words_hfr_cp_main_fx3_v3.h"),
        ("k17", "libJit_fx3_hfrk17.so", 17, "expected_words_hfr_cp_main_fx3_v3.h"),
    ):
        so = out_dir / fname
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}", f'-DWORDS_H="{out_dir / hdr}"',
                "-I", str(out_dir), str(CT6 / "helper/readcheck.c"), str(sen_path), "-o", str(so),
            ],
            check=True, cwd=HERE, capture_output=True,
        )
        built[key] = so

    for key, lvl in (("h36", 36), ("h37", 37), ("h38", 38)):
        so = out_dir / f"libJit_fx3_{key}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}", f'-DPB_H="{out_dir / f"expected_pb_{NAME}.h"}"',
                "-I", str(out_dir), str(CT6 / "helper/readcheck.c"), "-o", str(so),
            ],
            check=True, cwd=HERE, capture_output=True,
        )
        built[key] = so

    return built


# ==============================================================================
# ELF Emulation Helpers (AArch64 Unicorn)
# ==============================================================================
def _load_cp_elf(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2] : p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o : elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if (info & 0xFFFFFFFF) == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def run_h15_elf(so_path: Path, cp_ram: bytearray, extra_pages: dict[int, bytes]):
    """Run read-only h15 ELF; enforces O_RDONLY /dev/mem and DMA direction 0 ONLY."""
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_cp_elf(so_path)
    st = {"out": bytearray(), "dma_reads": [], "opens": [], "alloc": 0}

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X64(1)), struct.pack("<I", 0x42))
            uc.reg_write(X64(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X64(0)) == 0x42
            uc.reg_write(X64(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X64(i)) for i in range(4))
            assert d == 0, "READ-ONLY h15 attempted DMA write!"
            assert dst == PHYS and n == 4096 and src % 4096 == 0 and src >= 0x100000
            if src in extra_pages:
                chunk = extra_pages[src]
            else:
                chunk = bytearray(n)
                lo = max(src, CP_BASE)
                hi = min(src + n, CP_BASE + len(cp_ram))
                if hi > lo:
                    chunk[lo - src : hi - src] = cp_ram[lo - CP_BASE : hi - CP_BASE]
            uc.mem_write(BUF, bytes(chunk))
            st["dma_reads"].append(src)
            uc.reg_write(X64(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X64(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[: raw.index(0)].decode()
            st["opens"].append((path, a2))
            if path == "/dev/mem":
                assert (a2 & 3) == 0, "h15 must open /dev/mem O_RDONLY!"
                r = 4
            else:
                r = 3
        elif nr == 64:
            assert a0 == 3
            st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            r = 0
        elif nr == 222:
            assert a2 == 1 and a4 == 4 and a5 == PHYS
            r = BUF
        elif nr == 215:
            r = 0
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X64(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


def run_cp_write_elf(so_path: Path, cp_ram: bytearray, fail_readback_after=None):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_cp_elf(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next_read": False, "fds": {}}

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X64(1)), struct.pack("<I", 0x42))
            uc.reg_write(X64(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X64(0)) == 0x42
            uc.reg_write(X64(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X64(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and src >= CP_BASE and src + n <= CP_BASE + len(cp_ram)
                data = bytearray(cp_ram[src - CP_BASE : src - CP_BASE + n])
                if st["corrupt_next_read"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next_read"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                old_line = bytes(cp_ram[dst - CP_BASE : dst - CP_BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                cp_ram[dst - CP_BASE : dst - CP_BASE + 64] = new_line
                st["writes"].append((dst, diffs))
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    st["corrupt_next_read"] = True
            else:
                raise AssertionError(f"bad DMA dir {d}")
            uc.reg_write(X64(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X64(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[: raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/"):
                r = 5
                st["fds"][5] = [b"im.elf\x00", 0]
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos : pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 222:
            assert a4 == 4 and a5 == PHYS
            r = BUF
        elif nr in (61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X64(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


def run_pb_elf(so_path: Path, lib_mem: bytearray, fail_write_no=None):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, LIB_LO, STACK, STOP = 0x10000000, 0x7000000000, 0x40000000, 0x50000000
    LIB_END = LIB_LO + ((LM_LOAD0 + 0xFFF) & ~0xFFF)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2] : p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    assert not needed, f"PB helper should have zero DT_NEEDED, got {needed}"
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))

    maps_text = (
        f"{LIB_LO:x}-{LIB_END:x} r-xp 00000000 00:01 100 /usr/lib/libmpr.so\n"
        f"{LIB_LO + 0x2f2000:x}-{LIB_LO + 0x457000:x} rw-p 002e2000 00:01 100 /usr/lib/libmpr.so\n"
    ).encode()
    st = {"out": bytearray(), "writes": [], "fds": {}, "n_writes": 0, "pm_flags": None}

    def svc(uc, _i, _):
        nr = uc.reg_read(X64(8))
        a = [uc.reg_read(X64(i)) for i in range(6)]
        if nr == 56:
            raw = uc.mem_read(a[1], 128)
            path = raw[: raw.index(0)].decode()
            if path.endswith("readcheck_result.txt"):
                r = 3
            elif path == "/proc/self/maps":
                r = 5
                st["fds"][5] = [maps_text, 0]
            elif path == "/proc/self/mem":
                st["pm_flags"] = a[2]
                r = 6
            elif path.startswith("/proc/"):
                r = 7
                st["fds"][7] = [b"im.elf\x00", 0]
            else:
                r = -2
        elif nr == 63:
            if a[0] in st["fds"]:
                buf, pos = st["fds"][a[0]]
                chunk = buf[pos : pos + a[2]]
                if chunk:
                    uc.mem_write(a[1], chunk)
                st["fds"][a[0]][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a[0] == 3:
                st["out"].extend(uc.mem_read(a[1], a[2]))
            r = a[2]
        elif nr == 67:
            assert a[0] == 6
            at, n = a[3], a[2]
            assert LIB_LO <= at and at + n <= LIB_LO + len(lib_mem)
            uc.mem_write(a[1], bytes(lib_mem[at - LIB_LO : at - LIB_LO + n]))
            r = n
        elif nr == 68:
            assert a[0] == 6 and (st["pm_flags"] & 3) != 0
            at, n = a[3], a[2]
            assert LIB_LO <= at and at + n <= LIB_LO + len(lib_mem)
            data = bytes(uc.mem_read(a[1], n))
            st["n_writes"] += 1
            st["writes"].append((at - LIB_LO, n))
            if fail_write_no is not None and st["n_writes"] == fail_write_no:
                r = n
            else:
                lib_mem[at - LIB_LO : at - LIB_LO + n] = data
                r = n
        elif nr == 57:
            st["fds"].pop(a[0], None)
            r = 0
        elif nr in (61, 78, 160, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X64(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    ctor = struct.unpack("<Q", mu.mem_read(SOB + tags[25], 8))[0]
    assert tags[27] == 8
    mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A64.UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP)
    return st["out"].decode(), st


# ==============================================================================
# Behavioral Emulation (ARM32 Thumb-2 on real cpapp-b.bin + AArch64 on real libmpr.so)
# ==============================================================================
def emulate_cpapp_behavior(cp_img: bytes, expect_stock: bool = False) -> int:
    """Run full Thumb-2 verification on a cpapp-b.bin image with .rodata mapped UC_PROT_READ. Returns assertion count."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_sz = (len(cp_img) + 0xFFF) & ~0xFFF
    # Enforce FX3 7.02 .rodata XN boundary: 0x108000..0xACB000 exec, 0xACB000..0xED4000 RO-only, >=0xED4000 RW.
    ro_start = 0xACB000
    data_start = 0xED4000
    mu.mem_map(CP_BASE, ro_start - CP_BASE, UC_PROT_ALL)
    mu.mem_map(ro_start, data_start - ro_start, UC_PROT_READ)
    mu.mem_map(data_start, (CP_BASE + img_sz) - data_start, UC_PROT_ALL)
    mu.mem_write(CP_BASE, cp_img)
    mu.mem_map(0x1270000, 0x10000, UC_PROT_ALL)
    mu.mem_map(0x13C0000, 0x10000, UC_PROT_ALL)
    mu.mem_map(0x3000000, 0x20000, UC_PROT_ALL)
    mu.mem_write(0x13C3144 + 0x84, struct.pack("<HH", 3840, 2160))
    RET_TRAP = 0x3018000
    mu.mem_write(RET_TRAP, b"\x00\xbf\x00\xbf")
    n = 0

    # 1. CP-size3 (with [r6,#0x68] FPS enum + live C-column map 0xc53588 / 0xc53598!)
    R6, SL = 0x3001000, 0x3002000
    def set_cols(c820, c8c0):
        mu.mem_write(CP_COL_820, struct.pack("<I", c820))
        mu.mem_write(CP_COL_8C0, struct.pack("<I", c8c0))

    def run_size3(dm, fps_enum=0):
        mu.mem_write(R6, struct.pack("<I", dm))
        mu.mem_write(R6 + 0x68, struct.pack("<I", fps_enum))
        mu.mem_write(SL + 0x48, b"\x00\x00\x00\x00")
        mu.reg_write(A32.UC_ARM_REG_R6, R6)
        mu.reg_write(A32.UC_ARM_REG_R10, SL)
        mu.reg_write(A32.UC_ARM_REG_R4, 0x44444444)
        mu.reg_write(A32.UC_ARM_REG_R5, 0x55555555)
        mu.reg_write(A32.UC_ARM_REG_R7, 0x77777777)
        mu.reg_write(A32.UC_ARM_REG_SP, 0x3010000)
        mu.emu_start(CP_HOOK_SIZE3 | 1, 0x41C292)
        assert mu.reg_read(A32.UC_ARM_REG_R4) == 0x44444444
        assert mu.reg_read(A32.UC_ARM_REG_R5) == 0x55555555
        assert mu.reg_read(A32.UC_ARM_REG_R7) == 0x77777777
        return struct.unpack("<HH", mu.mem_read(SL + 0x48, 4))

    # L5 (25p/29.97p + 24p open gate active: 0xc53588=1, 0xc53598=1)
    set_cols(1, 1)
    for dm, fe, og in (
        (0x0820, 2, True), (0x2820, 2, True),     # 25p/29.97p Std/Active (Fr==2) -> 2560
        (0x0820, 0, False), (0x2820, 0, False),   # 50i/60i enum=0 -> 2160
        (0x0820, 1, False), (0x2820, 1, False),   # Defense-in-depth: 50p/60p enum=1 -> 2160
        (0x0820, 5, False), (0x0820, 6, False),   # Defense-in-depth: 100p/200p -> 2160
        (0x0824, 1, False), (0x07E0, 5, False),   # 50p 0x0824 & 100p 0x07e0 -> 2160
        (0x08C0, 3, True), (0x28C0, 3, True),     # 23.98p Std/Active -> 2560
        (0x08C0, 4, True),                        # 24p -> 2560
        (0x0AE0, 5, False), (0x0B20, 0, False), (0x5000, 0, False),
    ):
        want = (3840, 2160) if (expect_stock or not og) else (3840, 2560)
        got = run_size3(dm, fe)
        assert got == want, f"CP-size3 L5 dm={dm:#x} fe={fe}: got {got} != {want}"
        n += 1

    # O5 (24p-only open gate: 0xc53588=11, 0xc53598=1): 0x820 -> 2160, 0x8c0 -> 2560
    set_cols(11, 1)
    for dm, fe, og in (
        (0x08C0, 3, True), (0x28C0, 3, True),
        (0x08C0, 4, True),
        (0x0820, 2, False), (0x2820, 2, False),
        (0x0820, 1, False), (0x07E0, 5, False),
    ):
        want = (3840, 2160) if (expect_stock or not og) else (3840, 2560)
        got = run_size3(dm, fe)
        assert got == want, f"CP-size3 O5 dm={dm:#x} fe={fe}: got {got} != {want}"
        n += 1

    # Stock sensor tables (0xc53588=11, 0xc53598=11) -> EVERY mode stays 2160!
    set_cols(11, 11)
    for dm, fe in ((0x0820, 2), (0x2820, 2), (0x08C0, 3), (0x28C0, 3), (0x0824, 2), (0x07E0, 5)):
        assert run_size3(dm, fe) == (3840, 2160), f"CP-size3 stock-cols dm={dm:#x}"
        n += 1

    # 2. Picture-ratio & HDMI rectangle stay 100% stock (no CP-pict / CP-hdmi hooks!)
    set_cols(1, 1)
    def run_pict(dm, pw, ph, pt, pa, fm):
        mu.mem_write(CP_IMAGER_DM, struct.pack("<H", dm))
        out_rect = 0x3003000
        mu.mem_write(out_rect, b"\xff" * 8)
        sp = 0x3010000
        # FX3 0x1df794 pushes {r7, lr} (sp-=8) -> [r7,#8] = sp_in+0 (fm), [r7,#0xc] = sp_in+4 (out_rect)
        mu.mem_write(sp, struct.pack("<II", fm, out_rect))
        mu.reg_write(A32.UC_ARM_REG_R0, 0x3004000)
        mu.reg_write(A32.UC_ARM_REG_R1, (ph << 16) | pw)
        mu.reg_write(A32.UC_ARM_REG_R2, pt)
        mu.reg_write(A32.UC_ARM_REG_R3, pa)
        mu.reg_write(A32.UC_ARM_REG_SP, sp)
        mu.reg_write(A32.UC_ARM_REG_LR, RET_TRAP | 1)
        mu.emu_start(0x1DF794 | 1, RET_TRAP)
        return struct.unpack("<HHHH", mu.mem_read(out_rect, 8))

    pict_cases = [
        (0x0820, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x2820, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x08C0, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x28C0, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x0824, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x07E0, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x0AE0, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x0BC0, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x5000, 960, 640, 1, 2, 3, (0, 50, 960, 540)),
        (0x0820, 1920, 1080, 2, 2, 0, (0, 0, 1920, 1080)),
        (0x28C0, 1920, 1080, 2, 2, 0, (0, 0, 1920, 1080)),
        (0x0824, 1920, 1080, 2, 2, 0, (0, 0, 1920, 1080)),
        (0x07E0, 1920, 1080, 2, 2, 0, (0, 0, 1920, 1080)),
        (0x0820, 960, 640, 1, 1, 0, (0, 0, 960, 640)),
        (0x0820, 1920, 1080, 2, 2, 1, (0, 0, 1920, 1080)),
    ]
    for dm, pw, ph, pt, pa, fm, exp_stk in pict_cases:
        got = run_pict(dm, pw, ph, pt, pa, fm)
        assert got == exp_stk, f"CP-pict dm={dm:#x}: got {got} != {exp_stk}"
        n += 1

    # 3. CP-lcdfill (entry 0x1df458)
    set_cols(1, 1)
    def run_lcdfill(dm, pt, pa):
        mu.mem_write(CP_IMAGER_DM, struct.pack("<H", dm))
        mu.reg_write(A32.UC_ARM_REG_R0, pt)
        mu.reg_write(A32.UC_ARM_REG_R1, pa)
        mu.reg_write(A32.UC_ARM_REG_SP, 0x3010000)
        mu.reg_write(A32.UC_ARM_REG_LR, RET_TRAP | 1)
        mu.emu_start(0x1DF458 | 1, RET_TRAP)
        return mu.reg_read(A32.UC_ARM_REG_R0)

    lcdfill_cases = [
        (0x0820, 1, 2, 0, 3),
        (0x2820, 1, 2, 0, 3),
        (0x08C0, 1, 2, 0, 3),
        (0x28C0, 1, 2, 0, 3),
        (0x0824, 1, 2, 3, 3),
        (0x07E0, 1, 2, 3, 3),
        (0x0AE0, 1, 2, 3, 3),
        (0x0BC0, 1, 2, 3, 3),
        (0x5000, 1, 2, 3, 3),
        (0x0820, 0, 2, 3, 3),
        (0x0820, 2, 2, 0, 0),
        (0x0820, 5, 2, 2, 2),
        (0x0AE0, 1, 1, 0, 0),
    ]
    for dm, pt, pa, exp_app, exp_stk in lcdfill_cases:
        want = exp_stk if expect_stock else exp_app
        got = run_lcdfill(dm, pt, pa)
        assert got == want, f"CP-lcdfill dm={dm:#x} pt={pt} pa={pa}: got {got} != {want}"
        n += 1
    set_cols(11, 1)
    assert run_lcdfill(0x0820, 1, 2) == 3
    n += 1

    # 4. CP-25p30p-mode (0x407c48 4K 25p/30p [Fr==2] dispatch with real 40-mode table 0xc53790!)
    supported_modes = {struct.unpack_from("<I", cp_img, (0xC53790 - CP_BASE) + 4 * i)[0] for i in range(40)}
    assert 0x0824 in supported_modes and 0x0820 in supported_modes and 0x2820 in supported_modes
    assert 0x0880 not in supported_modes and 0x2880 not in supported_modes

    def hook_code_dm(uc, addr, _sz, _ud):
        if addr == 0x85617E:
            uc.reg_write(A32.UC_ARM_REG_R0, CP_IMAGER_PTR)
            uc.reg_write(A32.UC_ARM_REG_PC, uc.reg_read(A32.UC_ARM_REG_LR))
        elif addr == 0x8562C6:
            assert uc.reg_read(A32.UC_ARM_REG_R0) == CP_IMAGER_PTR
            dm = uc.reg_read(A32.UC_ARM_REG_R1)
            uc.reg_write(A32.UC_ARM_REG_R0, 1 if dm in supported_modes else 0)
            uc.reg_write(A32.UC_ARM_REG_PC, uc.reg_read(A32.UC_ARM_REG_LR))

    hh = mu.hook_add(UC_HOOK_CODE, hook_code_dm, begin=0x85617E, end=0x8562C6)
    def run_25p30p_dispatch(r5_aps, r4_size, r2_breath, r8_active):
        mu.reg_write(A32.UC_ARM_REG_R0, r5_aps)
        mu.reg_write(A32.UC_ARM_REG_R1, r4_size)
        mu.reg_write(A32.UC_ARM_REG_R2, r2_breath)
        mu.reg_write(A32.UC_ARM_REG_R3, r8_active)
        mu.reg_write(A32.UC_ARM_REG_SP, 0x3010000)
        mu.reg_write(A32.UC_ARM_REG_LR, RET_TRAP | 1)
        mu.emu_start(0x407C48 | 1, RET_TRAP)
        return mu.reg_read(A32.UC_ARM_REG_R0)

    # L5 ([0xc53588]=1, [0xc53598]=1): 25p/29.97p stay in 0x0820/0x2820 for open gate!
    set_cols(1, 1)
    assert run_25p30p_dispatch(0, 3, 0, 0) == 0x0820
    assert run_25p30p_dispatch(0, 3, 0, 1) == 0x0820
    assert run_25p30p_dispatch(0, 3, 0, 2) == 0x2820
    assert run_25p30p_dispatch(0, 3, 1, 0) == 0x0824
    n += 4
    # O5 ([0xc53588]=11, [0xc53598]=1): 25p/29.97p route to untouched 0x0824!
    set_cols(11, 1)
    for r8_act, stk_dm in ((0, 0x0820), (2, 0x2820)):
        got = run_25p30p_dispatch(0, 3, 0, r8_act)
        want = stk_dm if expect_stock else 0x0824
        assert got == want, f"CP-25p30p-mode O5 r8={r8_act}: got {got:#x} != {want:#x}"
        n += 1
    # Pure stock ([0xc53588]=11, [0xc53598]=11): stays 0x0820 / 0x2820!
    set_cols(11, 11)
    assert run_25p30p_dispatch(0, 3, 0, 0) == 0x0820
    assert run_25p30p_dispatch(0, 3, 0, 2) == 0x2820
    n += 2

    # 5. CP-50p60p-mode (0x9d0f08 4K 50p/60p [Fr==0/1] dispatch!)
    def run_50p60p_dispatch(r5_aps, r4_size, r2_breath, r8_active):
        mu.reg_write(A32.UC_ARM_REG_R0, r5_aps)
        mu.reg_write(A32.UC_ARM_REG_R1, r4_size)
        mu.reg_write(A32.UC_ARM_REG_R2, r2_breath)
        mu.reg_write(A32.UC_ARM_REG_R3, r8_active)
        mu.reg_write(A32.UC_ARM_REG_SP, 0x3010000)
        mu.reg_write(A32.UC_ARM_REG_LR, RET_TRAP | 1)
        mu.emu_start(0x9D0F08 | 1, RET_TRAP)
        return mu.reg_read(A32.UC_ARM_REG_R0)

    for cols in ((1, 1), (1, 11), (11, 1)):
        set_cols(*cols)
        for r8_act, stk_dm in ((0, 0x0820), (1, 0x0820), (2, 0x2820)):
            got = run_50p60p_dispatch(0, 3, 0, r8_act)
            want = stk_dm if expect_stock else 0x0824
            assert got == want, f"CP-50p60p-mode cols={cols} r8={r8_act}: got {got:#x} != {want:#x}"
            n += 1
    assert run_50p60p_dispatch(0, 3, 1, 0) == 0x0824
    set_cols(11, 11)
    assert run_50p60p_dispatch(0, 3, 0, 0) == 0x0820
    assert run_50p60p_dispatch(0, 3, 0, 2) == 0x2820
    n += 3
    mu.hook_del(hh)

    set_cols(11, 11)
    return n


def emulate_libmpr_behavior(lm_img: bytes) -> int:
    """Run full AArch64 verification on an ELF-patched FX3 libmpr.so image. Returns assertion count."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    img_sz = (len(lm_img) + 0xFFF) & ~0xFFF
    mu.mem_map(0, max(img_sz, 0x460000), UC_PROT_ALL)
    mu.mem_write(0, lm_img)
    mu.mem_map(0x4000000, 0x40000, UC_PROT_ALL)
    STOP = 0x4038000
    n = 0

    # 1. MPR-comb-1 & MPR-comb-2
    def run_comb(hook_va, ret_va, fps_off, row_w, row_h, fps_enum, sq_cap_fps):
        x27, x19, x20 = 0x4001000, 0x4002000, 0x4003000
        mu.mem_write(x27 + 4, struct.pack("<HH", row_w, row_h))
        mu.mem_write(x20 + fps_off, struct.pack("<I", fps_enum))
        mu.mem_write(x19 + 0x68, struct.pack("<HH", row_w, 0xFFFF))
        mu.mem_write(x19 + 0x86, struct.pack("<H", sq_cap_fps))
        mu.reg_write(X64(27), x27)
        mu.reg_write(X64(19), x19)
        mu.reg_write(X64(20), x20)
        mu.reg_write(X64(21), 0x12345678)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.emu_start(hook_va, ret_va)
        assert mu.reg_read(X64(21)) == 0x12345678
        return struct.unpack("<H", mu.mem_read(x19 + 0x6A, 2))[0]

    for hva, rva, foff in ((LM_HOOK_COMB1, 0xD152C, 0x76C), (LM_HOOK_COMB2, 0xD17A4, 0x788)):
        for row_h in (2160, 2560):
            for fe in range(12):
                for sq_fps in (0, 24, 25, 30, 48, 50, 60, 100, 120):
                    want = 2560 if (fe <= MAX_FR_ENUM and sq_fps <= MAX_FPS_INT) else 2160
                    got = run_comb(hva, rva, foff, 3840, row_h, fe, sq_fps)
                    assert got == want, f"comb@{hva:#x} row={row_h} fe={fe} sq={sq_fps}: got {got} != {want}"
                    n += 1
        assert run_comb(hva, rva, foff, 1920, 1080, 2, 0) == 1080
        assert run_comb(hva, rva, foff, 1920, 1080, 2, 100) == 1080
        n += 2

    # 1b. MPR-clip-info (0xd51c4 -> stop at 0xd51d4)
    def run_clipinfo(row_w, row_h, fps_enum):
        x0, x19, x22 = 0x4001100, 0x4002100, 0x4003100
        mu.mem_write(x0 + 4, struct.pack("<HH", row_w, row_h))
        mu.mem_write(x22 + 0x1D0, struct.pack("<I", fps_enum))
        mu.mem_write(x19 + 0x110, b"\xff" * 4)
        mu.reg_write(X64(0), x0)
        mu.reg_write(X64(19), x19)
        mu.reg_write(X64(22), x22)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.emu_start(LM_HOOK_CLIPINFO, 0xD51D4)
        return struct.unpack("<HH", mu.mem_read(x19 + 0x110, 4))

    for row_h in (2160, 2560):
        for fe in range(12):
            want_h = 2560 if fe <= MAX_FR_ENUM else 2160
            got = run_clipinfo(3840, row_h, fe)
            assert got == (3840, want_h), f"clipinfo row={row_h} fe={fe}: got {got}"
            n += 1
    assert run_clipinfo(1920, 1080, 2) == (1920, 1080)
    assert run_clipinfo(4096, 2160, 2) == (4096, 2160)
    n += 2

    # 2. MPR-sq-norm (0x11d578) -> MPR-l2-mp4 (0x21fec4..0x21ffac) end-to-end!
    def run_sqnorm_and_l2mp4(vpc, fps_enum, is_sq, raw_cap_fps):
        x20, x29 = 0x4004000, 0x4005000
        mu.mem_write(x20, b"\x00" * 0x150)
        # Keep non-zero high bytes at +0x135..+0x137 when testing is_sq=0 to prove 1B ldrb semantics!
        mu.mem_write(x20 + 0x134, struct.pack("<BBH", is_sq & 0xFF, 0xAB, raw_cap_fps))
        mu.mem_write(x29 + 0xC20, b"\x00" * 0x60)
        mu.reg_write(X64(20), x20)
        mu.reg_write(X64(29), x29)
        mu.reg_write(X64(0), vpc)
        mu.reg_write(X64(1), 0x1122334455667788)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.emu_start(LM_HOOK_SQNORM, 0x11D588)
        norm_sq = struct.unpack("<I", mu.mem_read(x29 + 0xC48, 4))[0]
        assert norm_sq == (raw_cap_fps if is_sq == 1 else 0), f"sqnorm is_sq={is_sq} raw={raw_cap_fps} -> {norm_sq}"

        x0, x1 = 0x4006000, 0x4007000
        mu.mem_write(x0, b"\x00" * 0x90)
        mu.mem_write(x1, b"\x00" * 0x50)
        mu.mem_write(x1 + 0x0C, struct.pack("<I", vpc))
        mu.mem_write(x1 + 0x10, struct.pack("<I", 100000))
        mu.mem_write(x1 + 0x14, struct.pack("<I", 5))
        mu.mem_write(x1 + 0x18, struct.pack("<I", fps_enum))
        mu.mem_write(x1 + 0x28, struct.pack("<I", norm_sq))
        mu.reg_write(X64(0), x0)
        mu.reg_write(X64(1), x1)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.emu_start(0x21FEC4, 0x21FFAC)
        h, w = struct.unpack("<HH", mu.mem_read(x0 + 0x40, 4))
        fcc = mu.mem_read(x0 + 0x24, 4)[::-1].decode("ascii", errors="replace")
        return w, h, fcc

    for vpc, exp_fcc in ((2, "avc1"), (5, "hvc1"), (7, "hvc1"), (9, "avc1")):
        for fe in range(12):
            w, h, fcc = run_sqnorm_and_l2mp4(vpc, fe, 0, 60)
            want_h = 2560 if fe <= MAX_FR_ENUM else 2160
            assert (w, h, fcc) == (3840, want_h, exp_fcc), f"normal stale60 vpc={vpc} fe={fe}: {(w,h,fcc)}"
            n += 1
        for fe in (0, 2, 3, 5):
            for cap_fps in (1, 15, 24, 25, 30, 48, 50, 60, 100, 120):
                w, h, fcc = run_sqnorm_and_l2mp4(vpc, fe, 1, cap_fps)
                want_h = 2560 if (fe <= MAX_FR_ENUM and cap_fps <= MAX_FPS_INT) else 2160
                assert (w, h, fcc) == (3840, want_h, exp_fcc), f"S&Q vpc={vpc} fe={fe} cap={cap_fps}: {(w,h,fcc)}"
                n += 1
    assert run_sqnorm_and_l2mp4(1, 2, 0, 60) == (1920, 1080, "avc1")
    assert run_sqnorm_and_l2mp4(12, 2, 0, 60) == (4096, 2160, "avc1")
    n += 2

    # 3. ConvertFrameRateToNumerAndDenom (0x2c0de8) + codec key checks + MPR-nrt-xml (0x25027c)
    mu.reg_write(X64(0), (1 << 32) | (2160 << 16) | 3840)
    mu.reg_write(X64(1), 7)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(0x242B84, STOP)
    assert mu.reg_read(X64(0)) != 0xFFFFFFFFFFFFFFFF
    buf = 0x4008000
    mu.mem_write(buf, struct.pack("<HHIIIII", 3840, 2160, 1, 3, 2, 0xC350, 5))
    mu.reg_write(X64(0), buf)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(0x242E60, STOP)
    assert mu.reg_read(X64(0)) != 0xFFFFFFFFFFFFFFFF
    mu.mem_write(buf, struct.pack("<HHIIIIII", 3840, 2160, 2, 4, 1, 0x36330, 5, 1))
    mu.reg_write(X64(0), buf)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(0x242C4C, STOP)
    assert mu.reg_read(X64(0)) != 0xFFFFFFFFFFFFFFFF
    n += 3

    def get_fmt_fps(fe):
        mu.mem_write(0x4009000, b"\x00" * 16)
        mu.reg_write(X64(0), fe)
        mu.reg_write(X64(1), 0x4009000)
        mu.reg_write(X64(2), 0x4009004)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(0x2C0DE8, STOP)
        return struct.unpack("<II", mu.mem_read(0x4009000, 8))

    def run_nrt(rec_w, rec_h, fmt_num, fmt_den, cap_num, cap_den):
        x20, x29, x22 = 0x400A000, 0x400B000, 0x400C000
        mu.mem_write(x20, b"\x00" * 0x80)
        mu.mem_write(x20 + 0x48, struct.pack("<I", 9))
        mu.mem_write(x20 + 0x4C, struct.pack("<II", cap_num, cap_den))
        mu.mem_write(x20 + 0x54, struct.pack("<II", fmt_num, fmt_den))
        mu.mem_write(x20 + 0x5C, struct.pack("<HH", rec_w, rec_h))
        mu.mem_write(x22, struct.pack("<QQ", 0, 0xCAFEBABE))
        mu.mem_write(x29 + 0x70, b"\xaa" * 0x40)
        mu.reg_write(X64(20), x20)
        mu.reg_write(X64(29), x29)
        mu.reg_write(X64(22), x22)
        for r, v in ((2, 0x2222), (3, 0x3333)):
            mu.reg_write(X64(r), v)
        mu.emu_start(0x25026C, 0x2502A4)
        assert mu.reg_read(X64(0)) == 0xCAFEBABE
        assert mu.reg_read(W64(1)) == 0xFFFFFFFF
        assert mu.reg_read(X64(2)) == 0x2222 and mu.reg_read(X64(3)) == 0x3333
        pix, vline = struct.unpack("<II", mu.mem_read(x29 + 0x70, 8))
        asp_valid = mu.mem_read(x29 + 0x78, 1)[0]
        return pix, vline, asp_valid

    for fe in range(12):
        fn, fd = get_fmt_fps(fe)
        got = run_nrt(3840, 2160, fn, fd, fn, fd)
        want = (3840, 2560, 0) if fe <= MAX_FR_ENUM else (3840, 2160, 1)
        assert got == want, f"NRT normal fe={fe} ({fn}/{fd}): got {got} != {want}"
        n += 1

    sq_rationals = [
        (1, 100, 100), (15, 1498, 100), (24, 2398, 100), (25, 2500, 100), (30, 2997, 100),
        (48, 4800, 100), (50, 5000, 100), (60, 5994, 100), (100, 10000, 100), (120, 11988, 100), (240, 23976, 100),
    ]
    for fe in (0, 2, 3, 5):
        fn, fd = get_fmt_fps(fe)
        for cap_label, cn, cd in sq_rationals:
            got = run_nrt(3840, 2160, fn, fd, cn, cd)
            want = (3840, 2560, 0) if (fe <= MAX_FR_ENUM and cap_label <= MAX_FPS_INT) else (3840, 2160, 1)
            assert got == want, f"NRT S&Q fe={fe} cap={cap_label}: got {got} != {want}"
            n += 1

    fn25, fd25 = get_fmt_fps(2)
    for rw, rh in ((1280, 720), (1920, 1080), (4096, 2160), (7680, 4320)):
        assert run_nrt(rw, rh, fn25, fd25, fn25, fd25) == (rw, rh, 1)
        n += 1
    assert run_nrt(3840, 2160, 25, 0, 25, 1) == (3840, 2160, 1)
    assert run_nrt(3840, 2160, fn25, fd25, 0, 0) == (3840, 2560, 0)
    n += 2

    # 4. CalcCodecLevel (L2-lvl-avc @ 0x21fb0c)
    for h, fps_q16, want_lvl in (
        (2560, 0x0017F9DC, 0x33),
        (2560, 0x00190000, 0x33),
        (2560, 0x001DF853, 0x33),
        (2160, 0x00320000, 0x34),
        (2160, 0x003BF0A6, 0x34),
        (2160, 0x00640000, 0x3C),
        (2160, 0x0077E14F, 0x3C),
        (1080, 0x00190000, 0x28),
    ):
        x1 = 0x400D000
        mu.mem_write(x1, b"\x00" * 0x80)
        mu.mem_write(x1 + 0x0C, struct.pack("<I", int.from_bytes(b"avc1", "big")))
        mu.mem_write(x1 + 0x10, struct.pack("<I", 100000))
        mu.mem_write(x1 + 0x20, struct.pack("<I", fps_q16))
        mu.mem_write(x1 + 0x28, struct.pack("<HH", h, 1920 if h == 1080 else 3840))
        mu.mem_write(x1 + 0x34, struct.pack("<I", 0))
        mu.reg_write(X64(0), 0x400E000)
        mu.reg_write(X64(1), x1)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x4030000)
        mu.reg_write(A64.UC_ARM64_REG_LR, STOP)
        mu.emu_start(0x21FAD0, STOP)
        assert mu.reg_read(W64(0)) == want_lvl, f"L2-lvl-avc h={h} fps={fps_q16:#x}: got {mu.reg_read(W64(0)):#x}"
        n += 1

    return n


# ==============================================================================
# Full End-to-End ELF + Behavioral Test Suite
# ==============================================================================
def emulate_all(cp, lm, built, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_guards, lm_sites):
    p_imager = bytearray(4096)
    struct.pack_into("<H", p_imager, 0x520, 0x2820)  # 0x127b520 = 25p/30p Active sentinel
    p_cols = bytearray(4096)
    struct.pack_into("<II", p_cols, 0x588, 11, 4)
    struct.pack_into("<II", p_cols, 0x598, 11, 4)
    extra_pages = {0x127B000: bytes(p_imager), 0x127A000: bytes(4096), 0x100D000: bytes(4096), 0xC53000: bytes(p_cols)}

    # --- PART 1: cpapp-b.bin ELFs (h15, h16/h17, k16/k17) ---
    cp_ram = bytearray(cp)
    out, st = run_h15_elf(built["h15"], cp_ram, extra_pages)
    assert out.startswith("readcheck 1 level 15\n")
    assert "probe val_127b520=0x2820 masked=0x0820 col_820=11 col_8c0=11" in out, out
    assert "== level 15 verdict: READY: all guards and sites stock" in out, out
    assert bytes(cp_ram) == cp
    print("[1/12] h15 probe_127b520 on stock: READY, val_127b520=0x2820 decoded, 0 writes, O_RDONLY")

    bad_cp = bytearray(cp)
    bad_cp[0x857000 - CP_BASE] ^= 0xFF
    out_bad, _ = run_h15_elf(built["h15"], bad_cp, extra_pages)
    assert "code 0x00857000 DIFFERS" in out_bad and "NOT READY: code page mismatch" in out_bad, out_bad
    print("[2/12] h15 code-page mismatch refusal: PASS (0 data read)")

    out, st = run_cp_write_elf(built["h16"], cp_ram)
    assert "DONE: every site holds the target bytes (apply)" in out and len(st["writes"]) == len(rows_cp_cave), out
    n_stk = emulate_cpapp_behavior(bytes(cp_ram), expect_stock=True)
    out_p, _ = run_h15_elf(built["h15"], cp_ram, extra_pages)
    assert "NOT READY: partial or foreign state" in out_p, out_p
    print(f"[3/12] h16 cave apply: {len(rows_cp_cave)} words written, Thumb-2 still 100% stock ({n_stk}/{n_stk}), h15 flags partial")

    for k in range(1, len(rows_cp_main) + 1):
        prefix_img = bytearray(cp_ram)
        for a, _s, c, _w in rows_cp_main[:k]:
            assert a % 4 == 0
            prefix_img[a - CP_BASE : a - CP_BASE + 4] = c
        mu_chk = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu_chk.mem_map(CP_BASE, (len(prefix_img) + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        mu_chk.mem_write(CP_BASE, bytes(prefix_img))
        mu_chk.mem_map(0x1270000, 0x10000, UC_PROT_ALL)
        mu_chk.mem_map(0x3000000, 0x20000, UC_PROT_ALL)
        mu_chk.mem_write(0x3018000, b"\x00\xbf\x00\xbf")
        for dm in (0x0820, 0x0AE0):
            mu_chk.mem_write(CP_IMAGER_DM, struct.pack("<H", dm))
            mu_chk.mem_write(0x3010000, struct.pack("<II", 0, 0x3003000))
            mu_chk.reg_write(A32.UC_ARM_REG_R0, 0x3004000)
            mu_chk.reg_write(A32.UC_ARM_REG_R1, (1080 << 16) | 1920)
            mu_chk.reg_write(A32.UC_ARM_REG_R2, 2)
            mu_chk.reg_write(A32.UC_ARM_REG_R3, 2)
            mu_chk.reg_write(A32.UC_ARM_REG_SP, 0x3010000)
            mu_chk.reg_write(A32.UC_ARM_REG_LR, 0x3018001)
            mu_chk.emu_start(0x1DF794 | 1, 0x3018000)
            rect = struct.unpack("<HHHH", mu_chk.mem_read(0x3003000, 8))
            assert rect == (0, 0, 1920, 1080)

    out, st = run_cp_write_elf(built["k16"], cp_ram)
    assert "DONE: every site holds the target bytes (apply)" in out and len(st["writes"]) == 4, out
    out_a, _ = run_h15_elf(built["h15"], cp_ram, extra_pages)
    assert "== level 15 verdict: APPLIED: all guards and sites target" in out_a, out_a
    n_cp = emulate_cpapp_behavior(bytes(cp_ram), expect_stock=False)
    print(f"[4/12] k16 commit apply: 4 atomic 4B words written, h15 APPLIED, Thumb-2 suite {n_cp}/{n_cp} PASS")

    out_h, st_h = run_cp_write_elf(built["h16"], cp_ram)
    out_k, st_k = run_cp_write_elf(built["k16"], cp_ram)
    assert "NOTHING TO DO" in out_h and not st_h["writes"] and "NOTHING TO DO" in out_k and not st_k["writes"]
    print("[5/12] cpapp idempotency: re-running h16 + k16 writes 0 bytes")

    cp_applied_snap = bytes(cp_ram)
    out, st = run_cp_write_elf(built["k17"], cp_ram)
    assert "DONE: every site holds the target bytes (put back)" in out and len(st["writes"]) == 4, out
    assert emulate_cpapp_behavior(bytes(cp_ram), expect_stock=True) == n_stk
    out, st = run_cp_write_elf(built["h17"], cp_ram)
    assert "DONE: every site holds the target bytes (put back)" in out and len(st["writes"]) == len(rows_cp_cave), out
    assert bytes(cp_ram) == cp, "cpapp putback not bit-exact stock!"
    print("[6/12] cpapp putback (k17 FIRST, h17 SECOND): bit-exact stock restored")

    cp_refusals = 0
    for key, guards, rows, base_img in (
        ("h16", g_cp_cave, rows_cp_cave, cp),
        ("k16", g_cp_main, rows_cp_main, cp),
        ("k17", g_cp_main, rows_cp_main, cp_applied_snap),
        ("h17", g_cp_cave, rows_cp_cave, cp_applied_snap),
    ):
        for ga in guards:
            for off in (0, 7, 15):
                bad = bytearray(base_img)
                bad[ga - CP_BASE + off] ^= 0x01
                snap = bytes(bad)
                o, s = run_cp_write_elf(built[key], bad)
                assert not s["writes"] and bytes(bad) == snap and "nothing is written" in o
                cp_refusals += 1
        for a, *_ in rows:
            bad = bytearray(base_img)
            bad[a - CP_BASE] ^= 0xFF
            snap = bytes(bad)
            o, s = run_cp_write_elf(built[key], bad)
            assert not s["writes"] and bytes(bad) == snap and "nothing is written" in o
            cp_refusals += 1
    cp_rollbacks = 0
    for key, base_img, pts in (
        ("h16", cp, (1, len(rows_cp_cave) // 2, len(rows_cp_cave))),
        ("k16", cp, (1, 2, 3, 4)),
        ("k17", cp_applied_snap, (1, 2, 3, 4)),
        ("h17", cp_applied_snap, (1, len(rows_cp_cave) // 2, len(rows_cp_cave))),
    ):
        for k in pts:
            bad = bytearray(base_img)
            o, _ = run_cp_write_elf(built[key], bad, fail_readback_after=k)
            assert bytes(bad) == base_img and ("put back" in o or "did not stick" in o), o
            cp_rollbacks += 1
    print(f"[7/12] cpapp refusals ({cp_refusals}/{cp_refusals}) & rollbacks ({cp_rollbacks}/{cp_rollbacks}): PASS")

    # --- PART 2: libmpr.so ELFs (h36/h37/h38) ---
    lm_stock = bytearray(lm[:LM_LOAD0])
    out, st = run_pb_elf(built["h36"], lm_stock)
    assert "== level 36 verdict: READY:" in out and not st["writes"] and (st["pm_flags"] & 3) == 0, out
    print("[8/12] h36 check on stock: READY (0 writes, O_RDONLY)")

    lm_mem = bytearray(lm_stock)
    out, st = run_pb_elf(built["h37"], lm_mem)
    assert "DONE: every site holds the target bytes (apply)" in out and len(st["writes"]) == len(lm_sites), out
    write_vas = [w[0] for w in st["writes"]]
    assert write_vas[-7:] == [LM_SITE_LVL_AVC, LM_HOOK_SQNORM, LM_HOOK_COMB1, LM_HOOK_COMB2, LM_HOOK_CLIPINFO, LM_HOOK_L2MP4, LM_HOOK_NRT], write_vas[-7:]
    print(f"[9/12] h37 apply: {len(lm_sites)} sites written in strict atomic order (cave -> L2-lvl -> sq-norm -> comb/clip/mp4/nrt)")

    out, st = run_pb_elf(built["h36"], lm_mem)
    assert "== level 36 verdict: APPLIED:" in out and not st["writes"], out
    lm_full_patched = bytes(lm_mem) + lm[LM_LOAD0:]
    n_lm = emulate_libmpr_behavior(lm_full_patched)
    print(f"[10/12] h36 APPLIED + Unicorn AArch64 full matrix (comb1/2 + clip-info + sq-norm->l2-mp4 + NRT/Gyroflow + L2-lvl-avc): {n_lm}/{n_lm} PASS")

    out_id, st_id = run_pb_elf(built["h37"], lm_mem)
    assert "NOTHING TO DO" in out_id and not st_id["writes"]
    lm_applied_snap = bytes(lm_mem)
    out, st = run_pb_elf(built["h38"], lm_mem)
    assert "DONE: every site holds the target bytes (put back)" in out, out
    pb_vas = [w[0] for w in st["writes"]]
    assert pb_vas[:7] == [LM_HOOK_NRT, LM_HOOK_L2MP4, LM_HOOK_CLIPINFO, LM_HOOK_COMB2, LM_HOOK_COMB1, LM_HOOK_SQNORM, LM_SITE_LVL_AVC], pb_vas[:7]
    assert bytes(lm_mem) == lm[:LM_LOAD0], "h38 putback not bit-exact stock!"
    out_r, _ = run_pb_elf(built["h36"], lm_mem)
    assert "== level 36 verdict: READY:" in out_r
    print("[11/12] h37 idempotency (0 writes) + h38 putback (reverse hook order, bit-exact stock): PASS")

    lm_refusals = 0
    for key, base_img in (("h37", bytes(lm_stock)), ("h38", lm_applied_snap)):
        for gv, gn, _, _, _ in lm_guards:
            for off in (0, gn // 2, gn - 1):
                bad = bytearray(base_img)
                bad[gv + off] ^= 0x01
                snap = bytes(bad)
                o, s = run_pb_elf(built[key], bad)
                assert not s["writes"] and bytes(bad) == snap and "refused" in o
                lm_refusals += 1
        for sv, sn, _, _, _ in lm_sites:
            bad = bytearray(base_img)
            bad[sv] ^= 0xFF
            snap = bytes(bad)
            o, s = run_pb_elf(built[key], bad)
            assert not s["writes"] and bytes(bad) == snap and "refused" in o
            lm_refusals += 1
    lm_rollbacks = 0
    for key, base_img in (("h37", bytes(lm_stock)), ("h38", lm_applied_snap)):
        for k in range(1, len(lm_sites) + 1):
            bad = bytearray(base_img)
            o, _ = run_pb_elf(built[key], bad, fail_write_no=k)
            assert bytes(bad) == base_img and "did not hold" in o, o
            lm_rollbacks += 1
    print(f"[12/12] libmpr refusals ({lm_refusals}/{lm_refusals}) & rollbacks ({lm_rollbacks}/{lm_rollbacks}): PASS")
    return n_cp, n_lm, cp_refusals, cp_rollbacks, lm_refusals, lm_rollbacks


def main():
    fw_dev = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(os.environ.get("FX3_FW_DEV", ""))
    if not fw_dev.is_dir():
        raise SystemExit("Pass unpacked FX3 7.02 firmware dev/ directory as argv[1] or FX3_FW_DEV env var.")
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "built"
    out_dir.mkdir(parents=True, exist_ok=True)

    cp_path = fw_dev / "nflasha8_unpacked/cpapp-b.bin"
    lm_path = fw_dev / "nflasha15_unpacked/lib/libmpr.so"
    sen_path = fw_dev / "nflasha15_unpacked/lib/libsencore.so"

    cp = cp_path.read_bytes()
    lm = lm_path.read_bytes()
    assert hashlib.sha256(cp).hexdigest() == CP_SHA256, "cpapp-b.bin SHA-256 mismatch"
    assert hashlib.sha256(lm).hexdigest() == LM_SHA256, "libmpr.so SHA-256 mismatch"

    cp_cave, cp_hooks, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_cave, lm_guards, lm_sites = gen_headers_and_json(cp, lm, lm_path, out_dir)
    built = compile_libs(sen_path, out_dir)
    n_cp, n_lm, cp_ref, cp_rb, lm_ref, lm_rb = emulate_all(
        cp, lm, built, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_guards, lm_sites
    )
    print("\nBuilt libraries:")
    for key in ("h15", "h16", "h17", "k16", "k17", "h36", "h37", "h38"):
        p = built[key]
        print(f"  {p.name:18s}  {p.stat().st_size:6d} B  sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")
    print(f"\nSUMMARY: 12/12 ELF stages PASS | Thumb-2: {n_cp}/{n_cp} PASS | AArch64: {n_lm}/{n_lm} PASS | Refusals: {cp_ref+lm_ref}/{cp_ref+lm_ref} | Rollbacks: {cp_rb+lm_rb}/{cp_rb+lm_rb} | 0 failed")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Dual Base ISO One-Button Toggle for Sony FX3 7.02 (dualbaseiso_fx3_v1).

OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.

Purely volatile RAM-only patch in appFw.so:
  - Uses dead ABS64 .rela.dyn cave at 0x01588000..0x01588800 and 64 B RW state
    at 0x09DC5800..0x09DC5840 (inside PT_LOAD[1] zero-BSS page < 0x09DC6000).
  - Hooks process_input_event post-remap dispatch (0x02192214: bl 0x016EBB8C).
  - In Movie mode (*appfw_system_mode() == 3) when NOT in Cine EI
    (*get_log_on() == 1 && *get_log_mv_on() == 1 && *get_log_mode() in (2, 3)):
      * Pressing Trash/Delete C4 (0x00090000) OR a Custom Key mapped to Switch Base ISO
        (EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON 0x00200052) toggles live Movie ISO
        between Low Base ISO 800 (enum 0x0E) and High Base ISO 12800 (enum 0x1A).
        Any other starting ISO snaps to Low Base ISO 800 first, then toggles 12800 <-> 800.
      * Swallows trigger ON/OFF/REPEAT with KEY_NONE (0x00000005).
  - Strict volatile-RAM / zero-NVRAM guarantee:
      * Skips write_backup_shadow (0x027AD010 at 0x027E21B0 / 0x027E21F0) while
        state.in_toggle == 1.
      * Hooks Backup_write thread/wrapper sites (0x02EBF5E0 / 0x02EBF62C, disjoint from
        Backup_write@PLT 0x01592F80) to suppress BKID_ISO (0x02CF032D) and
        BKID_MOVIE_ISO (0x02CF138C) once state.active == 1.
  - Emits helper/expected_pb_dualbaseiso_fx3_v1.h + designs/dualbaseiso_fx3_v1.json,
    compiles libJit_fx3_q36/q37/q38.so (all <= 65520 B, NEEDED=[]), and runs full
    AArch64 Unicorn verification (logic + compiled ELF check/apply/putback/rollback).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn import arm64_const as A

REPO = Path(__file__).resolve().parents[3]
HELPER = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"
HELPER_FX3 = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_fx3"
DESIGNS = REPO / "windows/tools/modding/designs"
HERE = Path(__file__).resolve().parent

DEFAULT_FX3_APPFW = REPO / "work/extracted/fx3_702/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so"
FX3_SHA256 = "545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f"
NAME = "dualbaseiso_fx3_v1"

# Disjoint RX cave (dead .rela.dyn R_AARCH64_RELATIVE 0x101 records, 0-addend) & RW state
RX_CAVE_BASE = 0x01588000
RX_CAVE_LIMIT = 0x01588800
RW_STATE_BASE = 0x09DC5800  # inside PT_LOAD[1] zero-BSS page (0x09DC5778..0x09DC6000)
RW_STATE_SIZE = 64

STATE_MAGIC = 0x44424946    # "FBID"
OFF_MAGIC = 0x00
OFF_ACTIVE = 0x04
OFF_IN_TOGGLE = 0x08
OFF_LAST_TARGET = 0x0C
OFF_TOGGLE_CNT = 0x10
OFF_LAST_KEY = 0x14
OFF_LAST_CUR = 0x18

# Trigger / ISO / Backup constants (FX3 7.02)
EVENT_DELETE_ON = 0x00090000
EVENT_DELETE_OFF = 0x00090001
EVENT_DELETE_REPEAT = 0x00090002
EVENT_CUSTOM_BASE_ISO_ON = 0x00200052
EVENT_CUSTOM_BASE_ISO_OFF = 0x00200053
KEY_NONE = 0x00000005

ISO_LOW_ENUM = 0x0E         # ISO 800
ISO_HIGH_ENUM = 0x1A        # ISO 12800
BKID_ISO = 0x02CF032D
BKID_MOVIE_ISO = 0x02CF138C

# FX3 7.02 verified firmware addresses (appFw.so)
ADDR_HOOK_INPUT = 0x02192214
ADDR_KEY_FN_NEXT = 0x016EBB8C
ADDR_HOOK_SHADOW0 = 0x027E21B0
ADDR_HOOK_SHADOW1 = 0x027E21F0
ADDR_WRITE_BK_SHADOW = 0x027AD010
ADDR_HOOK_BK_TH = 0x02EBF5E0
ADDR_HOOK_BK_WR = 0x02EBF62C
ADDR_BK_WRITE_PLT = 0x01592F80

ADDR_SYSTEM_MODE = 0x0293019C       # leaf -> &system_mode; *ret == 3 is Movie
ADDR_LOG_ON = 0x0294D6BC            # leaf -> &log_on; *ret == 1 when Log Shooting active
ADDR_LOG_MV_ON = 0x0294D694         # leaf -> &log_mv_on; *ret == 1 when Movie Log active
ADDR_LOG_MODE = 0x0294D75C          # leaf -> &log_mode; 1=Flex ISO, 2=Cine EI Quick, 3=Cine EI
ADDR_IS_SEP_MOVIE_ISO = 0x0294D4B4
ADDR_GET_ISO_PROP = 0x02936FC4
ADDR_GET_MOVIE_ISO_PROP = 0x02936FEC
ADDR_CTRL_LOCK = 0x02767814
ADDR_CTRL_UNLOCK = 0x02767824
ADDR_SET_ISO_SENS = 0x027E220C

APPFW_MAPPED = 0x03D10000

COND = {
    "eq": 0x0, "ne": 0x1, "hs": 0x2, "cs": 0x2, "lo": 0x3, "cc": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}

X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")


def _reg(name: str) -> Tuple[int, int]:
    if name in ("sp", "xzr"):
        return 31, 1
    if name in ("wsp", "wzr"):
        return 31, 0
    if name[0] in ("x", "X"):
        return int(name[1:]), 1
    if name[0] in ("w", "W"):
        return int(name[1:]), 0
    raise ValueError(f"bad reg {name}")


class Asm:
    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str, dict]] = []

    def pc(self) -> int:
        return self.base + len(self.buf)

    def label(self, name: str) -> int:
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = self.pc()
        return self.labels[name]

    def emit32(self, word: int) -> None:
        self.buf += struct.pack("<I", word & 0xFFFFFFFF)

    def ret(self) -> None:
        self.emit32(0xD65F03C0)

    def b(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x14000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def bl(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "bl", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x94000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def b_cond(self, cond: str, target) -> None:
        c = COND[cond]
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b_cond", target, {"c": c}))
            self.emit32(0)
        else:
            self.emit32(0x54000000 | ((((target - self.pc()) >> 2) & 0x7FFFF) << 5) | c)

    def cbz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def cbnz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbnz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def adrp_add(self, rd: str, target: int) -> None:
        r, _ = _reg(rd)
        pc_page = self.pc() & ~0xFFF
        t_page = target & ~0xFFF
        delta = (t_page - pc_page) >> 12
        self.emit32(0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)
        lo = target & 0xFFF
        if lo:
            self.add_imm(rd, rd, lo)

    def mov_reg(self, rd: str, rm: str) -> None:
        d, sf = _reg(rd)
        m, _ = _reg(rm)
        if rd == "sp" or rm == "sp":
            self.add_imm(rd, rm, 0)
        else:
            self.emit32((sf << 31) | 0x2A0003E0 | (m << 16) | d)

    def movz(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x52800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def movk(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x72800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def mov_imm(self, rd: str, val: int) -> None:
        _, sf = _reg(rd)
        bits = 64 if sf else 32
        val &= (1 << bits) - 1
        self.movz(rd, val & 0xFFFF, 0)
        for sh in range(16, bits, 16):
            part = (val >> sh) & 0xFFFF
            if part:
                self.movk(rd, part, sh)

    def add_imm(self, rd: str, rn: str, imm12: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x11000000 | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def sub_reg(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x4B000000 | (m << 16) | (n << 5) | d)

    def cmp_imm(self, rn: str, imm12: int) -> None:
        n, sf = _reg(rn)
        self.emit32((sf << 31) | 0x7100001F | ((imm12 & 0xFFF) << 10) | (n << 5))

    def cmp_reg(self, rn: str, rm: str) -> None:
        n, sf = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x6B00001F | (m << 16) | (n << 5))

    def csel(self, rd: str, rn: str, rm: str, cond: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1A800000 | (m << 16) | (COND[cond] << 12) | (n << 5) | d)

    def ldr_uoff(self, rt: str, rn: str, imm: int = 0) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        self.emit32((0xF9400000 if sf else 0xB9400000) | ((imm >> sc) << 10) | (n << 5) | t)

    def str_uoff(self, rt: str, rn: str, imm: int = 0) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        self.emit32((0xF9000000 if sf else 0xB9000000) | ((imm >> sc) << 10) | (n << 5) | t)

    def stp_pre(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        imm7 = (imm >> sc) & 0x7F
        self.emit32((0xA9800000 if sf else 0x29800000) | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_post(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        imm7 = (imm >> sc) & 0x7F
        self.emit32((0xA8C00000 if sf else 0x28C00000) | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def stp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        imm7 = (imm >> sc) & 0x7F
        self.emit32((0xA9000000 if sf else 0x29000000) | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        imm7 = (imm >> sc) & 0x7F
        self.emit32((0xA9400000 if sf else 0x29400000) | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def link(self) -> bytes:
        for pos, kind, target, extra in self.fixups:
            t_addr = target if isinstance(target, int) else self.labels[target]
            pc = self.base + pos
            if kind == "b":
                word = 0x14000000 | (((t_addr - pc) >> 2) & 0x3FFFFFF)
            elif kind == "bl":
                word = 0x94000000 | (((t_addr - pc) >> 2) & 0x3FFFFFF)
            elif kind == "b_cond":
                word = 0x54000000 | ((((t_addr - pc) >> 2) & 0x7FFFF) << 5) | extra["c"]
            elif kind == "cbz":
                word = (extra["sf"] << 31) | 0x34000000 | ((((t_addr - pc) >> 2) & 0x7FFFF) << 5) | extra["r"]
            elif kind == "cbnz":
                word = (extra["sf"] << 31) | 0x35000000 | ((((t_addr - pc) >> 2) & 0x7FFFF) << 5) | extra["r"]
            else:
                raise AssertionError(kind)
            struct.pack_into("<I", self.buf, pos, word & 0xFFFFFFFF)
        return bytes(self.buf)


def encode_b(src: int, dst: int) -> bytes:
    return struct.pack("<I", 0x14000000 | (((dst - src) >> 2) & 0x3FFFFFF))


def encode_bl(src: int, dst: int) -> bytes:
    return struct.pack("<I", 0x94000000 | (((dst - src) >> 2) & 0x3FFFFFF))


def build_cave() -> Tuple[bytes, Dict[str, int]]:
    a = Asm(RX_CAVE_BASE)

    a.label("fn_get_state")
    a.adrp_add("x0", RW_STATE_BASE)
    a.ldr_uoff("w1", "x0", OFF_MAGIC)
    a.mov_imm("w2", STATE_MAGIC)
    a.cmp_reg("w1", "w2")
    a.b_cond("eq", "gs_done")
    a.str_uoff("w2", "x0", OFF_MAGIC)
    a.str_uoff("wzr", "x0", OFF_ACTIVE)
    a.str_uoff("wzr", "x0", OFF_IN_TOGGLE)
    a.mov_imm("w1", ISO_LOW_ENUM)
    a.str_uoff("w1", "x0", OFF_LAST_TARGET)
    a.str_uoff("wzr", "x0", OFF_TOGGLE_CNT)
    a.str_uoff("wzr", "x0", OFF_LAST_KEY)
    a.str_uoff("wzr", "x0", OFF_LAST_CUR)
    a.label("gs_done")
    a.ret()

    a.label("fn_is_movie")
    a.stp_pre("x29", "x30", "sp", -0x10)
    a.mov_reg("x29", "sp")
    a.bl(ADDR_SYSTEM_MODE)
    a.ldr_uoff("w1", "x0", 0)
    a.movz("w2", 1)
    a.cmp_imm("w1", 3)
    a.csel("w0", "w2", "wzr", "eq")
    a.ldp_post("x29", "x30", "sp", 0x10)
    a.ret()

    # FX3 Cine EI active IFF log_on == 1 && log_mv_on == 1 && log_mode in (2, 3)
    a.label("fn_is_cineei")
    a.stp_pre("x29", "x30", "sp", -0x10)
    a.mov_reg("x29", "sp")
    a.bl(ADDR_LOG_ON)
    a.ldr_uoff("w1", "x0", 0)
    a.cmp_imm("w1", 1)
    a.b_cond("ne", "ce_false")
    a.bl(ADDR_LOG_MV_ON)
    a.ldr_uoff("w1", "x0", 0)
    a.cmp_imm("w1", 1)
    a.b_cond("ne", "ce_false")
    a.bl(ADDR_LOG_MODE)
    a.ldr_uoff("w1", "x0", 0)
    a.movz("w0", 1)
    a.cmp_imm("w1", 2)
    a.b_cond("eq", "ce_ret")
    a.cmp_imm("w1", 3)
    a.b_cond("eq", "ce_ret")
    a.label("ce_false")
    a.movz("w0", 0)
    a.label("ce_ret")
    a.ldp_post("x29", "x30", "sp", 0x10)
    a.ret()

    a.label("fn_get_cur_iso")
    a.stp_pre("x29", "x30", "sp", -0x10)
    a.mov_reg("x29", "sp")
    a.bl(ADDR_IS_SEP_MOVIE_ISO)
    a.ldr_uoff("w0", "x0", 0)
    a.cbz("w0", "gci_shared")
    a.bl(ADDR_GET_MOVIE_ISO_PROP)
    a.b("gci_load")
    a.label("gci_shared")
    a.bl(ADDR_GET_ISO_PROP)
    a.label("gci_load")
    a.ldr_uoff("w0", "x0", 0)
    a.ldp_post("x29", "x30", "sp", 0x10)
    a.ret()

    a.label("fn_set_iso")
    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.mov_reg("w19", "w0")
    a.bl("fn_get_state")
    a.mov_reg("x20", "x0")
    a.movz("w1", 1)
    a.str_uoff("w1", "x20", OFF_IN_TOGGLE)
    a.add_imm("x0", "sp", 0x20)
    a.str_uoff("xzr", "x0", 0)
    a.str_uoff("xzr", "x0", 8)
    a.bl(ADDR_CTRL_LOCK)
    a.add_imm("x0", "sp", 0x20)
    a.mov_reg("w1", "w19")
    a.bl(ADDR_SET_ISO_SENS)
    a.add_imm("x0", "sp", 0x20)
    a.bl(ADDR_CTRL_UNLOCK)
    a.str_uoff("wzr", "x20", OFF_IN_TOGGLE)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    a.label("hook_shadow")
    a.adrp_add("x9", RW_STATE_BASE)
    a.ldr_uoff("w10", "x9", OFF_MAGIC)
    a.mov_imm("w11", STATE_MAGIC)
    a.cmp_reg("w10", "w11")
    a.b_cond("ne", "hs_pass")
    a.ldr_uoff("w10", "x9", OFF_IN_TOGGLE)
    a.cbz("w10", "hs_pass")
    a.ret()
    a.label("hs_pass")
    a.b(ADDR_WRITE_BK_SHADOW)

    a.label("hook_bk")
    a.adrp_add("x9", RW_STATE_BASE)
    a.ldr_uoff("w10", "x9", OFF_MAGIC)
    a.mov_imm("w11", STATE_MAGIC)
    a.cmp_reg("w10", "w11")
    a.b_cond("ne", "hb_pass")
    a.ldr_uoff("w10", "x9", OFF_ACTIVE)
    a.cbz("w10", "hb_pass")
    a.mov_imm("w10", BKID_ISO)
    a.cmp_reg("w1", "w10")
    a.b_cond("eq", "hb_suppress")
    a.mov_imm("w10", BKID_MOVIE_ISO)
    a.cmp_reg("w1", "w10")
    a.b_cond("eq", "hb_suppress")
    a.label("hb_pass")
    a.b(ADDR_BK_WRITE_PLT)
    a.label("hb_suppress")
    a.movz("w0", 0)
    a.ret()

    # Entry at 0x02192214: x0=x22, x1=x20 (remapped ds_event*), x23=raw ds_event*
    a.label("hook_input_post_remap")
    a.ldr_uoff("w9", "x1", 8)
    a.mov_imm("w10", EVENT_CUSTOM_BASE_ISO_ON)
    a.cmp_reg("w9", "w10")
    a.b_cond("eq", "hi_match_on_remap")
    a.mov_imm("w10", EVENT_CUSTOM_BASE_ISO_OFF)
    a.cmp_reg("w9", "w10")
    a.b_cond("eq", "hi_match_off_remap")

    a.ldr_uoff("w10", "x23", 8)
    a.mov_imm("w11", EVENT_DELETE_ON)
    a.sub_reg("w12", "w10", "w11")
    a.cmp_imm("w12", 2)
    a.b_cond("hi", "hi_pass_fast")

    a.movz("w13", 1)
    a.movz("w14", 2)
    a.cmp_imm("w12", 0)
    a.csel("w11", "w13", "w14", "eq")
    a.mov_reg("w12", "w10")
    a.b("hi_slow")

    a.label("hi_match_on_remap")
    a.movz("w11", 1)
    a.mov_reg("w12", "w9")
    a.b("hi_slow")

    a.label("hi_match_off_remap")
    a.movz("w11", 2)
    a.mov_reg("w12", "w9")

    a.label("hi_slow")
    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.mov_reg("x19", "x0")
    a.mov_reg("x20", "x1")
    a.mov_reg("w21", "w11")
    a.mov_reg("w22", "w12")

    a.bl("fn_is_movie")
    a.cbz("w0", "hi_restore_pass")
    a.bl("fn_is_cineei")
    a.cbnz("w0", "hi_restore_pass")

    a.mov_imm("w9", KEY_NONE)
    a.str_uoff("w9", "x20", 8)
    a.cmp_imm("w21", 1)
    a.b_cond("ne", "hi_restore_pass")

    a.bl("fn_get_cur_iso")
    a.mov_reg("w21", "w0")
    a.bl("fn_get_state")
    a.mov_imm("w9", ISO_LOW_ENUM)
    a.mov_imm("w10", ISO_HIGH_ENUM)
    a.cmp_reg("w21", "w9")
    a.csel("w9", "w10", "w9", "eq")
    a.str_uoff("w21", "x0", OFF_LAST_CUR)
    a.str_uoff("w9", "x0", OFF_LAST_TARGET)
    a.str_uoff("w22", "x0", OFF_LAST_KEY)
    a.movz("w10", 1)
    a.str_uoff("w10", "x0", OFF_ACTIVE)
    a.ldr_uoff("w11", "x0", OFF_TOGGLE_CNT)
    a.add_imm("w11", "w11", 1)
    a.str_uoff("w11", "x0", OFF_TOGGLE_CNT)
    a.mov_reg("w0", "w9")
    a.bl("fn_set_iso")

    a.label("hi_restore_pass")
    a.mov_reg("x0", "x19")
    a.mov_reg("x1", "x20")
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)

    a.label("hi_pass_fast")
    a.b(ADDR_KEY_FN_NEXT)

    return a.link(), a.labels


def build_artifacts(z: bytes):
    cave_bytes, labels = build_cave()
    cave_sz = (len(cave_bytes) + 15) & ~15
    assert RX_CAVE_BASE + cave_sz <= RX_CAVE_LIMIT, f"RX cave overflow: {cave_sz}"
    assert (RX_CAVE_BASE - 0xD288) % 24 == 0
    for k in range((cave_sz + 23) // 24):
        assert struct.unpack_from("<I", z, RX_CAVE_BASE + 8 + 24 * k)[0] == 0x101

    cave_new = cave_bytes.ljust(cave_sz, b"\x00")
    cave_old = z[RX_CAVE_BASE:RX_CAVE_BASE + cave_sz]

    hook_specs = [
        ("hook_input_post_remap", ADDR_HOOK_INPUT,   encode_bl(ADDR_HOOK_INPUT,   labels["hook_input_post_remap"])),
        ("hook_shadow_0",         ADDR_HOOK_SHADOW0, encode_bl(ADDR_HOOK_SHADOW0, labels["hook_shadow"])),
        ("hook_shadow_1",         ADDR_HOOK_SHADOW1, encode_bl(ADDR_HOOK_SHADOW1, labels["hook_shadow"])),
        ("hook_bk_th",            ADDR_HOOK_BK_TH,   encode_bl(ADDR_HOOK_BK_TH,   labels["hook_bk"])),
        ("hook_bk_wr",            ADDR_HOOK_BK_WR,   encode_b(ADDR_HOOK_BK_WR,    labels["hook_bk"])),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected_mnem = {
        "hook_input_post_remap": ("bl", f"#0x{ADDR_KEY_FN_NEXT:x}"),
        "hook_shadow_0":         ("bl", f"#0x{ADDR_WRITE_BK_SHADOW:x}"),
        "hook_shadow_1":         ("bl", f"#0x{ADDR_WRITE_BK_SHADOW:x}"),
        "hook_bk_th":            ("bl", f"#0x{ADDR_BK_WRITE_PLT:x}"),
        "hook_bk_wr":            ("b",  f"#0x{ADDR_BK_WRITE_PLT:x}"),
    }

    sites = [(0, 16, 0, z[0:16], b"")]
    patches = []

    for o in range(0, cave_sz, 16):
        n = min(16, cave_sz - o)
        s, c = cave_old[o:o + n], cave_new[o:o + n]
        sites.append((RX_CAVE_BASE + o, n, 1 if s != c else 0, s, c if s != c else b""))
        if s != c:
            patches.append({
                "binary": "appFw.so", "kind": "Q-cave",
                "file_off": hex(RX_CAVE_BASE + o), "va": hex(RX_CAVE_BASE + o),
                "old": s.hex(), "new": c.hex(), "code": True,
                "note": "code cave chunk (dead .rela.dyn ABS64 records)",
            })

    for name, va, new_b in hook_specs:
        old_b = z[va:va + 4]
        ins = list(md.disasm(old_b, va))
        assert len(ins) == 1 and (ins[0].mnemonic, ins[0].op_str) == expected_mnem[name], (name, ins)
        assert old_b != new_b and len(new_b) == 4
        sites.append((va, 4, 1, old_b, new_b))
        patches.append({
            "binary": "appFw.so", "kind": "Q-hook",
            "file_off": hex(va), "va": hex(va),
            "old": old_b.hex(), "new": new_b.hex(), "code": True,
            "note": name,
        })

    assert len(sites) <= 128, f"pb_s0 too large: {len(sites)} > 128"

    hx16 = lambda b: ", ".join("0x%02x" % x for x in b.ljust(16, b"\0"))
    h = [
        f"/* Generated by contrib/fx3/dualbaseiso/build_dualbaseiso.py ({NAME}). Do not edit. */",
        f"/* appFw.so {FX3_SHA256[:16]}... (FX3 7.02). kind 1: site, kind 0: guard. Cave chunks first, 5 hooks last. */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(sites)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 128",
        f"static const struct pb_site pb_s0[{len(sites)}] = {{",
    ]
    for v, n, k, s, c in sites:
        h.append(f"    {{ 0x{v:x}, {n}, {k}, {{ {hx16(s)} }}, {{ {hx16(c)} }} }},")
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    hdr_text = "\n".join(h) + "\n"

    design = {
        "design": NAME,
        "build": "fx3_702",
        "camera": "ILME-FX3, firmware 7.02",
        "title": "Dual Base ISO Toggle (OFFLINE-EMULATED ONLY): Trash/Delete C4 or Switch Base ISO custom key toggles 800 <-> 12800 in Movie",
        "generated_by": "contrib/fx3/dualbaseiso/build_dualbaseiso.py",
        "artifact_sha256": {"appFw.so": FX3_SHA256},
        "rx_cave": {"base": hex(RX_CAVE_BASE), "used_bytes": len(cave_bytes), "padded_bytes": cave_sz},
        "rw_state": {"base": hex(RW_STATE_BASE), "size": RW_STATE_SIZE},
        "hooks": len(hook_specs),
        "pb_entries": len(sites),
        "labels": {k: hex(v) for k, v in labels.items()},
        "patches": patches,
        "status": "OFFLINE-EMULATED ONLY -- not yet tested on physical hardware",
    }
    return cave_new, labels, hook_specs, sites, design, hdr_text


def compile_libs(hdr_path: Path):
    cc = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lv in (36, 37, 38):
        out = HELPER_FX3 / f"libJit_fx3_q{lv}.so"
        subprocess.run(
            cc + [f"-DLEVEL={lv}", f'-DPB_H="{hdr_path}"', "-I", str(HELPER), str(HELPER / "readcheck.c"), "-o", str(out)],
            check=True,
        )
        raw = out.read_bytes()
        assert len(raw) <= 65520, f"{out.name} too large: {len(raw)}"
        e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 0x36)
        dyn = next(
            struct.unpack_from("<IIQQQQQQ", raw, e_phoff + k * e_phentsize)
            for k in range(e_phnum)
            if struct.unpack_from("<I", raw, e_phoff + k * e_phentsize)[0] == 2
        )
        needed = []
        for o in range(dyn[2], dyn[2] + dyn[5], 16):
            tag, val = struct.unpack_from("<qQ", raw, o)
            if tag == 0:
                break
            if tag == 1:
                needed.append(val)
        assert needed == [], f"{out.name} has DT_NEEDED={needed}"
        built[f"q{lv}"] = (out, hashlib.sha256(raw).hexdigest(), len(raw))
    return built


def emu_logic(z: bytes, cave_new: bytes, hook_specs, log: List[str]):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))

    code_regions = [
        (0x01587000, 0x0000D000),  # cave + PLT (0x1592f80)
        (0x016EA000, 0x00003000),  # 0x16ea638, ADDR_KEY_FN_NEXT (0x16ebb8c)
        (0x0179D000, 0x00002000),  # 0x179d638
        (0x01E4C000, 0x00001000),  # 0x1e4c110 (update ISO prop)
        (0x02191000, 0x00002000),  # process_input_event hook
        (0x02759000, 0x00002000),  # 0x2759ee4 (MODEL_NOTIFY)
        (0x02763000, 0x00005000),  # 0x27639d0, CTRL_LOCK / CTRL_UNLOCK
        (0x027AD000, 0x00001000),  # ADDR_WRITE_BK_SHADOW
        (0x027E2000, 0x00001000),  # set_iso_inner / set_iso_sensitivity
        (0x02930000, 0x00008000),  # system_mode + iso props
        (0x0294D000, 0x00001000),  # is_sep + log_on / log_mv_on / log_mode
        (0x02A9E000, 0x00004000),  # lock acquire/release + 0x2a9ee64
        (0x02EBF000, 0x00001000),  # Backup_write TH & WR
        (0x02F6E000, 0x00004000),  # coprocessor / prop sync stubs
    ]
    for base, size in code_regions:
        mu.mem_map(base, size, UC_PROT_ALL)
        mu.mem_write(base, z[base:base + size])

    mu.mem_write(RX_CAVE_BASE, cave_new)
    for _, va, new_b in hook_specs:
        mu.mem_write(va, new_b)

    mu.mem_map(0x09DC5000, 0x1000, UC_PROT_ALL)
    mu.mem_map(0x40000000, 0x00040000, UC_PROT_ALL)
    SCRATCH = 0x50000000
    mu.mem_map(SCRATCH, 0x4000, UC_PROT_ALL)
    CTRL_OBJ = SCRATCH + 0x1000
    EVT_RAW = SCRATCH + 0x2000
    EVT_REM = SCRATCH + 0x2100
    CTX_X22 = SCRATCH + 0x2200
    STOP_ADDR = SCRATCH + 0x3F00
    mu.mem_write(STOP_ADDR, struct.pack("<I", 0xD503201F))

    def read_leaf_va(fn_addr: int) -> int:
        mu.reg_write(X(30), STOP_ADDR)
        mu.emu_start(fn_addr, STOP_ADDR, count=20)
        return mu.reg_read(X(0))

    VA_SYSMODE = read_leaf_va(ADDR_SYSTEM_MODE)
    VA_LOG_ON = read_leaf_va(ADDR_LOG_ON)
    VA_LOG_MV_ON = read_leaf_va(ADDR_LOG_MV_ON)
    VA_LOG_MODE = read_leaf_va(ADDR_LOG_MODE)
    VA_ISO_PROP = read_leaf_va(ADDR_GET_ISO_PROP)
    VA_MISO_PROP = read_leaf_va(ADDR_GET_MOVIE_ISO_PROP)
    VA_IS_SEP = read_leaf_va(ADDR_IS_SEP_MOVIE_ISO)
    for va in (VA_SYSMODE, VA_LOG_ON, VA_LOG_MV_ON, VA_LOG_MODE, VA_ISO_PROP, VA_MISO_PROP, VA_IS_SEP):
        page = va & ~0xFFF
        try:
            mu.mem_read(page, 4)
        except Exception:
            mu.mem_map(page, 0x2000, UC_PROT_ALL)

    stats = {
        "fn_next_calls": [],
        "shadow_calls": 0,
        "bk_plt_calls": [],
        "notifies": [],
        "lock_bal": 0,
    }

    NOOP_STUBS = {
        0x016EA638, 0x0179D638, 0x02AA1EA8, 0x02AA1AB4,
        0x02F6E7AC, 0x02F6E834, 0x02F6E918, 0x02F70C98,
        0x02F70EB4, 0x02A9EE64, 0x027E2070,
    }

    def hook_code(uc, addr, size, _ud):
        if addr == ADDR_KEY_FN_NEXT:
            x1 = uc.reg_read(X(1))
            rem_ev = struct.unpack("<I", uc.mem_read(x1 + 8, 4))[0]
            stats["fn_next_calls"].append(rem_ev)
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr == ADDR_WRITE_BK_SHADOW:
            stats["shadow_calls"] += 1
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr == ADDR_BK_WRITE_PLT:
            w0 = uc.reg_read(W(0))
            w1 = uc.reg_read(W(1))
            stats["bk_plt_calls"].append((w0, w1))
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr == ADDR_CTRL_LOCK:
            holder = uc.reg_read(X(0))
            uc.mem_write(holder, struct.pack("<Q", CTRL_OBJ))
            stats["lock_bal"] += 1
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr == ADDR_CTRL_UNLOCK:
            stats["lock_bal"] -= 1
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr == 0x02759EE4:  # MODEL_NOTIFY
            stats["notifies"].append(uc.reg_read(W(0)))
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))
        elif addr in NOOP_STUBS:
            uc.reg_write(X(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(X(30)))

    h = mu.hook_add(UC_HOOK_CODE, hook_code)

    def reset_stats():
        stats["fn_next_calls"].clear()
        stats["shadow_calls"] = 0
        stats["bk_plt_calls"].clear()
        stats["notifies"].clear()

    def set_env(sysmode: int, log_on: int, log_mv: int, log_mode: int, is_sep: int, iso: int, miso: int):
        mu.mem_write(VA_SYSMODE, struct.pack("<I", sysmode))
        mu.mem_write(VA_LOG_ON, struct.pack("<I", log_on))
        mu.mem_write(VA_LOG_MV_ON, struct.pack("<I", log_mv))
        mu.mem_write(VA_LOG_MODE, struct.pack("<I", log_mode))
        mu.mem_write(VA_IS_SEP, struct.pack("<I", is_sep))
        mu.mem_write(VA_ISO_PROP, struct.pack("<I", iso))
        mu.mem_write(VA_MISO_PROP, struct.pack("<I", miso))

    def get_isos():
        return (
            struct.unpack("<I", mu.mem_read(VA_ISO_PROP, 4))[0],
            struct.unpack("<I", mu.mem_read(VA_MISO_PROP, 4))[0],
        )

    def send_key(raw_code: int, rem_code: int) -> int:
        mu.mem_write(EVT_RAW + 8, struct.pack("<I", raw_code))
        mu.mem_write(EVT_REM + 8, struct.pack("<I", rem_code))
        mu.reg_write(A.UC_ARM64_REG_SP, 0x40030000)
        mu.reg_write(X(0), CTX_X22)
        mu.reg_write(X(1), EVT_REM)
        mu.reg_write(X(23), EVT_RAW)
        mu.reg_write(X(30), STOP_ADDR)
        mu.emu_start(ADDR_HOOK_INPUT, ADDR_HOOK_INPUT + 4, count=5000)
        assert stats["lock_bal"] == 0, f"unbalanced lock: {stats['lock_bal']}"
        return struct.unpack("<I", mu.mem_read(EVT_REM + 8, 4))[0]

    def call_bk(hook_addr: int, bkid: int):
        mu.reg_write(A.UC_ARM64_REG_SP, 0x40030000)
        mu.reg_write(W(0), bkid >> 16)
        mu.reg_write(W(1), bkid)
        mu.reg_write(X(2), SCRATCH + 0x100)
        mu.reg_write(X(30), STOP_ADDR)
        until = (hook_addr + 4) if hook_addr == ADDR_HOOK_BK_TH else STOP_ADDR
        mu.emu_start(hook_addr, until, count=200)
        return mu.reg_read(W(0))

    # 1) Pre-toggle Backup_write must pass ALL BKIDs untouched (active == 0)
    reset_stats()
    assert call_bk(ADDR_HOOK_BK_TH, BKID_ISO) == 0
    assert call_bk(ADDR_HOOK_BK_WR, BKID_MOVIE_ISO) == 0
    assert stats["bk_plt_calls"] == [(0x02CF, BKID_ISO), (0x02CF, BKID_MOVIE_ISO)]

    # 2) Non-Movie (Still=2, Playback=4) -> pass-through
    for mode in (2, 4):
        reset_stats()
        set_env(mode, 1, 1, 1, 0, ISO_LOW_ENUM, ISO_LOW_ENUM)
        out_ev = send_key(EVENT_DELETE_ON, EVENT_DELETE_ON)
        assert out_ev == EVENT_DELETE_ON and stats["fn_next_calls"] == [EVENT_DELETE_ON]
        assert get_isos() == (ISO_LOW_ENUM, ISO_LOW_ENUM)

    # 3) Movie + Cine EI (log_on=1, log_mv=1, log_mode in (2, 3)) -> pass-through
    for lm in (2, 3):
        reset_stats()
        set_env(3, 1, 1, lm, 0, ISO_LOW_ENUM, ISO_LOW_ENUM)
        out_ev = send_key(EVENT_DELETE_ON, EVENT_CUSTOM_BASE_ISO_ON)
        assert out_ev == EVENT_CUSTOM_BASE_ISO_ON
        assert stats["fn_next_calls"] == [EVENT_CUSTOM_BASE_ISO_ON]
        assert get_isos() == (ISO_LOW_ENUM, ISO_LOW_ENUM)

    # 4) Movie + Log OFF (log_on=0 even if stale log_mode=2!) -> MUST allow toggle!
    set_env(3, 0, 0, 2, 0, ISO_LOW_ENUM, ISO_LOW_ENUM)
    reset_stats()
    assert send_key(EVENT_DELETE_ON, EVENT_DELETE_ON) == KEY_NONE
    assert get_isos()[0] == ISO_HIGH_ENUM
    assert stats["shadow_calls"] == 0
    assert stats["notifies"] == [0x47A]

    # OFF & REPEAT must swallow without toggling
    assert send_key(EVENT_DELETE_OFF, EVENT_DELETE_OFF) == KEY_NONE
    assert send_key(EVENT_DELETE_REPEAT, EVENT_DELETE_REPEAT) == KEY_NONE
    assert get_isos()[0] == ISO_HIGH_ENUM

    # Second press toggles 12800 -> 800
    assert send_key(EVENT_DELETE_ON, 0x001C0001) == KEY_NONE
    assert get_isos()[0] == ISO_LOW_ENUM

    # 5) Flexible ISO (log_on=1, log_mv=1, log_mode=1) + odd ISO snaps -> 800 then 12800
    set_env(3, 1, 1, 1, 0, 0x14, ISO_LOW_ENUM)
    assert send_key(0x001B0000, EVENT_CUSTOM_BASE_ISO_ON) == KEY_NONE
    assert get_isos()[0] == ISO_LOW_ENUM
    assert send_key(0x001B0001, EVENT_CUSTOM_BASE_ISO_OFF) == KEY_NONE
    assert send_key(0x001B0000, EVENT_CUSTOM_BASE_ISO_ON) == KEY_NONE
    assert get_isos()[0] == ISO_HIGH_ENUM

    # 6) Separate Movie ISO (is_sep == 1)
    set_env(3, 1, 1, 1, 1, 0x0A, ISO_LOW_ENUM)
    reset_stats()
    assert send_key(EVENT_DELETE_ON, EVENT_DELETE_ON) == KEY_NONE
    assert get_isos() == (0x0A, ISO_HIGH_ENUM)
    assert stats["shadow_calls"] == 0
    assert send_key(EVENT_DELETE_ON, EVENT_DELETE_ON) == KEY_NONE
    assert get_isos() == (0x0A, ISO_LOW_ENUM)

    # 7) Post-toggle Backup_write suppression for ISO BKIDs, pass-through for others
    reset_stats()
    assert call_bk(ADDR_HOOK_BK_TH, BKID_ISO) == 0
    assert call_bk(ADDR_HOOK_BK_WR, BKID_MOVIE_ISO) == 0
    assert stats["bk_plt_calls"] == []
    assert call_bk(ADDR_HOOK_BK_TH, 0x02CF0010) == 0
    assert call_bk(ADDR_HOOK_BK_WR, 0x02CF0999) == 0
    assert stats["bk_plt_calls"] == [(0x02CF, 0x02CF0010), (0x02CF, 0x02CF0999)]

    # 8) Non-toggle direct set_iso_sensitivity calls still invoke write_backup_shadow
    reset_stats()
    mu.reg_write(A.UC_ARM64_REG_SP, 0x40030000)
    mu.mem_write(SCRATCH + 0x200, struct.pack("<Q", CTRL_OBJ))
    mu.reg_write(X(0), SCRATCH + 0x200)
    mu.reg_write(W(1), 0x10)
    mu.reg_write(X(30), STOP_ADDR)
    mu.emu_start(ADDR_SET_ISO_SENS, STOP_ADDR, count=5000)
    assert stats["shadow_calls"] == 1

    cnt = struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_TOGGLE_CNT, 4))[0]
    in_t = struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_IN_TOGGLE, 4))[0]
    active = struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ACTIVE, 4))[0]
    assert cnt == 6 and in_t == 0 and active == 1

    mu.hook_del(h)
    log.append(
        "PASS A1-A8 FX3 Unicorn logic: 800<->12800 shared/sep Movie toggle, log-off w/ stale mode-2, "
        "Still/Playback/CineEI pass-through, shadow skipped during toggle, BKID_ISO/MOVIE_ISO suppressed"
    )


def run_pb_so(so_path: Path, app_mem: bytearray, fail_write=None):
    elf = so_path.read_bytes()
    assert elf[:4] == b"\x7fELF" and struct.unpack_from("<H", elf, 0x12)[0] == 183 and len(elf) <= 65520
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SO, APP, STACK, STOP = 0x10000000, 0x7F00000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SO, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    mu.mem_map(APP, APPFW_MAPPED)
    mu.mem_write(APP, bytes(app_mem[:APPFW_MAPPED]))
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SO + p[3], elf[p[2]:p[2] + p[5]])
    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        assert t != 1
        tags[t] = v
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert info & 0xFFFFFFFF == 1027
            mu.mem_write(SO + where, struct.pack("<Q", SO + add))
    ctor = struct.unpack("<Q", mu.mem_read(SO + tags[25], 8))[0]

    st = {"out": bytearray(), "writes": [], "files": {}, "next": 10}
    maps = f"{APP:x}-{APP + APPFW_MAPPED:x} r-xp 00000000 fd:00 42 /usr/lib/appFw.so\n".encode()

    def cstr(va):
        out = bytearray()
        while (c := mu.mem_read(va + len(out), 1)[0]):
            out.append(c)
        return out.decode()

    def svc(uc, *_):
        nr, a = uc.reg_read(X(8)), [uc.reg_read(X(i)) for i in range(6)]
        ret = 0
        if nr == 56:
            ret = st["next"]
            st["next"] += 1
            st["files"][ret] = [cstr(a[1]), 0]
        elif nr == 57:
            st["files"].pop(a[0])
        elif nr == 63:
            name, pos = st["files"][a[0]]
            chunk = maps[pos:pos + a[2]] if name == "/proc/self/maps" else b""
            if chunk:
                uc.mem_write(a[1], chunk)
            st["files"][a[0]][1] += len(chunk)
            ret = len(chunk)
        elif nr == 64:
            st["out"] += uc.mem_read(a[1], a[2])
            ret = a[2]
        elif nr == 67:
            o = a[3] - APP
            uc.mem_write(a[1], bytes(app_mem[o:o + a[2]]))
            ret = a[2]
        elif nr == 68:
            st["writes"].append(a[3] - APP)
            if fail_write is not None and len(st["writes"]) == fail_write:
                ret = -5
            else:
                data = bytes(uc.mem_read(a[1], a[2]))
                uc.mem_write(a[3], data)
                app_mem[a[3] - APP:a[3] - APP + a[2]] = data
                ret = a[2]
        elif nr in (61, 175):
            ret = 0
        else:
            raise AssertionError(f"unhandled syscall {nr}")
        uc.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x80000)
    mu.reg_write(X(30), STOP)
    mu.emu_start(ctor, STOP, count=2_000_000)
    return st["out"].decode("utf8", "replace"), st["writes"]


def emu_elf(z: bytes, built, cave_new: bytes, hook_specs, log: List[str]):
    q36, q37, q38 = built["q36"][0], built["q37"][0], built["q38"][0]
    mem = bytearray(z[:APPFW_MAPPED])
    stock_sha = hashlib.sha256(mem).hexdigest()

    txt, w = run_pb_so(q36, mem)
    assert "verdict: READY" in txt and not w and "== done" in txt, txt
    txt, w = run_pb_so(q37, mem)
    assert "DONE:" in txt and "== done" in txt and w, txt
    n_hooks = len(hook_specs)
    assert all(off >= 0x02100000 for off in w[-n_hooks:]) and all(RX_CAVE_BASE <= off < RX_CAVE_LIMIT for off in w[:-n_hooks])
    assert mem[RX_CAVE_BASE:RX_CAVE_BASE + len(cave_new)] == cave_new
    for _, va, nb in hook_specs:
        assert mem[va:va + 4] == nb
    txt, w = run_pb_so(q36, mem)
    assert "verdict: APPLIED" in txt and not w
    txt, w = run_pb_so(q37, mem)
    assert "NOTHING TO DO" in txt and not w
    applied_snap = bytes(mem)
    txt, w = run_pb_so(q38, mem)
    assert "DONE:" in txt and "== done" in txt and hashlib.sha256(mem).hexdigest() == stock_sha
    assert all(off >= 0x02100000 for off in w[:n_hooks])
    txt, w = run_pb_so(q38, mem)
    assert "NOTHING TO DO" in txt and not w
    for fail_at in (2, len(w) - 1 if len(w) > 2 else 1):
        mem_f = bytearray(z[:APPFW_MAPPED])
        txt, _ = run_pb_so(q37, mem_f, fail_write=fail_at)
        assert "NOT DONE:" in txt and hashlib.sha256(mem_f).hexdigest() == stock_sha
    mem_pf = bytearray(applied_snap)
    txt, _ = run_pb_so(q38, mem_pf, fail_write=2)
    assert "!! UNDO INCOMPLETE" in txt or bytes(mem_pf) == applied_snap
    for at in (0x04, RX_CAVE_BASE + 0x20, ADDR_HOOK_INPUT, ADDR_HOOK_BK_TH):
        mem_g = bytearray(z[:APPFW_MAPPED])
        mem_g[at] ^= 0xFF
        snap = bytes(mem_g)
        txt36, w36 = run_pb_so(q36, mem_g)
        assert "verdict: NOT READY" in txt36 and not w36 and bytes(mem_g) == snap
        txt37, w37 = run_pb_so(q37, mem_g)
        assert "nothing is written" in txt37 and not w37 and bytes(mem_g) == snap

    log.append("PASS B1-B8 FX3 ELF lifecycle (q36 check, q37 apply, q38 putback, rollback, guard): bit-exact appFw.so round-trip")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--appfw", default=os.environ.get("FX3_APPFW") or str(DEFAULT_FX3_APPFW))
    ap.add_argument("--skip-emu", action="store_true")
    a = ap.parse_args()

    appfw = Path(a.appfw)
    z = appfw.read_bytes()
    assert hashlib.sha256(z).hexdigest() == FX3_SHA256, f"appFw.so SHA mismatch: {appfw}"

    cave_new, labels, hook_specs, sites, design, hdr_text = build_artifacts(z)

    hdr_local = HERE / f"expected_pb_{NAME}.h"
    hdr_helper = HELPER / f"expected_pb_{NAME}.h"
    hdr_local.write_text(hdr_text, encoding="utf8")
    hdr_helper.write_text(hdr_text, encoding="utf8")
    for p in (HERE / f"{NAME}.json", DESIGNS / f"{NAME}.json"):
        p.write_text(json.dumps(design, indent=2) + "\n", encoding="utf8")

    built = compile_libs(hdr_helper)
    for step, (path, sha, sz) in built.items():
        print(f"BUILT {step}: {path.name} ({sz} B) sha256={sha}")

    if not a.skip_emu:
        log: List[str] = []
        emu_logic(z, cave_new, hook_specs, log)
        emu_elf(z, built, cave_new, hook_specs, log)
        for line in log:
            print(line)


if __name__ == "__main__":
    main()

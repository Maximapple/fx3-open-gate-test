#!/usr/bin/env python3
"""Full offline Unicorn emulation suite for Sony FX3 7.02 (and FX3A 2.02) 29.97p (30p) Open Gate.

OFFLINE-EMULATED ONLY — not yet tested on physical FX3 / FX3A hardware.

Covers:
  1. cpapp-b.bin (ARM32 Thumb-2) run_all_calc (NTSC + PAL) + sensor ELF (TO5/TO6, TW5/TW6) verification
  2. AArch64 ELF execution & audit of encoder helpers (L19/L20, TON19/TON20, I19/I20, K19/K20, J19, R19/R20)
  3. av-cam.bin (AArch64) MATCH/UNITFN/CLIPFN & libmpr.so (AArch64) config/stsd/prof across all 5 variants
  4. vcd_firmware_imola2.bin (MIPS32LE 0x800663F4) ChMem verification against FX3 4K DMM pools
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from pathlib import Path
from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_MIPS,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN,
    UC_MODE_MIPS32,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W2,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.mips_const import (
    UC_CPU_MIPS32_74KF,
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_RA,
    UC_MIPS_REG_SP,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
DES = HERE.parent / "designs"
HELPER_FX3 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_fx3"
sys.path.insert(0, str(HERE))

import build_sensor30_fx3 as bs  # noqa: E402

CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x02600000  # covers 0x108000..cpapp-b and REC_BASE 0x1fdd574..0x1fe0bd4
IMAGER_ADDR = 0x127AB68
CTRL_DRVPARAM = 0x698

AVB = 0xFFFFFFC001000000
UNIT_TABLE = 0x395068
DESC = 0x395108
NDESC = 689
DSIZE = 0x90
AVCAM_PHYS = 0x401000000

FN_MATCH = 0x225EB8
FN_UNIT = 0x21DD54
FN_CLIP = 0x196B80
FN_MEMSET = 0x2F67C
FN_UNIT_STORE = 0x21DEE4
FN_ALLOC_UNIT = 0x22D394
FN_LOGH = 0x27D528
FN_LOGF = 0x27D568

LM_CONFIG = 0x21FEC4
LM_STSD = 0x221464
LM_PROF = 0x223110

DMM_POOL_SIZES = {0x486: 100794368, 0x474: 50790400, 0x477: 14221312, 0x47A: 138714112}


def find_fw(explicit_dev: str | None = None) -> Path:
    roots: list[Path] = []
    if explicit_dev:
        roots.append(Path(explicit_dev))
    if os.environ.get("FX3_FW_DIR"):
        roots.append(Path(os.environ["FX3_FW_DIR"]))
    if os.environ.get("FX3_CPAPP_B"):
        p = Path(os.environ["FX3_CPAPP_B"])
        if p.is_file():
            roots.append(p.parents[1])
    roots.extend([
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev",
        ROOT / "work/extracted/fx3_702/0700_part_image/dev",
    ])
    for r in roots:
        if (r / "nflasha8_unpacked/cpapp-b.bin").is_file() or (r / "nflasha8/cpapp-b.bin").is_file():
            return r
    raise FileNotFoundError("FX3 7.02 firmware dev dir not found; pass --fw-dev PATH or set FX3_FW_DIR")


def fw_file(dev: Path, *rels: str) -> Path:
    for r in rels:
        p = dev / r
        if p.is_file():
            return p
    raise FileNotFoundError(f"None of {rels} found under {dev}")


def _parse_aarch64_elf(path: Path) -> dict:
    b = path.read_bytes()
    assert len(b) <= 65520, f"{path.name}: {len(b)} > 65520"
    assert b[:4] == b"\x7fELF" and b[4] == 2 and struct.unpack_from("<H", b, 18)[0] == 183
    e_phoff, e_shoff = struct.unpack_from("<QQ", b, 0x20)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", b, 0x36)
    loads, dyn = [], None
    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize)
        if p[0] == 1:
            loads.append(p)
        elif p[0] == 2:
            dyn = p
    assert dyn is not None, f"{path.name}: missing PT_DYNAMIC"

    def va_to_off(va: int) -> int:
        for p in loads:
            if p[3] <= va < p[3] + p[5]:
                return p[2] + (va - p[3])
        raise KeyError(hex(va))

    dt: dict[int, list[int]] = {}
    for k in range(0, dyn[5], 16):
        tag, val = struct.unpack_from("<qQ", b, dyn[2] + k)
        if tag == 0:
            break
        dt.setdefault(tag, []).append(val)

    strtab_off = va_to_off(dt[5][0])
    symtab_off = va_to_off(dt[6][0])

    def read_cstr(off: int) -> str:
        end = b.find(b"\0", off)
        return b[off:end].decode("utf8", "replace")

    needed = [read_cstr(strtab_off + v) for v in dt.get(1, [])]
    soname = read_cstr(strtab_off + dt[14][0]) if 14 in dt else None
    assert soname == "libJit.so", f"{path.name}: unexpected DT_SONAME={soname}"

    nchain = struct.unpack_from("<II", b, va_to_off(dt[4][0]))[1]
    all_syms: dict[int, str] = {}
    undef_syms: set[str] = set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", b, symtab_off + si * 24)
        nm = read_cstr(strtab_off + st_name) if st_name else ""
        all_syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef_syms.add(nm)

    relas = []
    for base_tag, sz_tag in ((7, 8), (23, 2)):
        if base_tag in dt:
            roff = va_to_off(dt[base_tag][0])
            rsz = dt[sz_tag][0]
            for j in range(0, rsz, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, roff + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))

    init_va = dt[25][0]
    init_sz = dt[27][0]
    assert init_sz >= 8
    rel_map = {r_off: r_add for r_off, r_type, _, r_add in relas if r_type == 1027}
    init_vas = []
    for off in range(0, init_sz, 8):
        if (init_va + off) in rel_map:
            init_vas.append(rel_map[init_va + off])
        else:
            raw_va = struct.unpack_from("<Q", b, va_to_off(init_va + off))[0]
            if raw_va:
                init_vas.append(raw_va)
    assert init_vas
    return {
        "name": path.name,
        "bytes": b,
        "loads": loads,
        "needed": needed,
        "syms": all_syms,
        "undef_syms": undef_syms,
        "relas": relas,
        "init_vas": init_vas,
    }


def _audit_sensor_elf(path: Path) -> dict:
    info = _parse_aarch64_elf(path)
    assert info["needed"] == ["libsencore.so"], f"{path.name}: DT_NEEDED={info['needed']}"
    assert info["undef_syms"] == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}
    return info


def _audit_encoder_elf(path: Path) -> dict:
    info = _parse_aarch64_elf(path)
    assert info["needed"] == [], f"{path.name}: DT_NEEDED={info['needed']}"
    return info


def _make_cp_ram(cp: bytes, recs: list[bytes]) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    ram[bs.BASE - CP_RAM_BASE : bs.BASE - CP_RAM_BASE + len(cp)] = cp
    for idx, rec in enumerate(recs):
        addr = bs.REC_BASE + idx * bs.REC_SIZE
        ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + bs.REC_SIZE] = rec
    ram_end = CP_RAM_BASE + CP_RAM_SIZE
    ctrl_addr = ram_end - 0x2000
    obj_addr = ram_end - 0x1000
    struct.pack_into("<I", ram, IMAGER_ADDR - CP_RAM_BASE, ctrl_addr)
    struct.pack_into("<I", ram, ctrl_addr + CTRL_DRVPARAM - CP_RAM_BASE, obj_addr)
    struct.pack_into("<IIII", ram, obj_addr + 0x04 - CP_RAM_BASE, bs.NMODES, bs.TBL_IDS, 0, bs.REC_BASE)
    return ram


def run_sensor_elf_on_ram(
    elf_info: dict,
    ram: bytearray,
    fail_on_write_num: int | None = None,
    preexist_result: bool = False,
) -> tuple[str, dict]:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    LOAD_BASE = 0x10000000
    STUB_BASE = 0x20000000
    BUF_VA = 0x30000000
    BUF_PHYS = 0x410000000
    STACK_TOP = 0x40100000
    STOP_ADDR = 0x50000000

    lo_va = min(l[3] & ~0xFFF for l in elf_info["loads"])
    hi_va = max((l[3] + l[6] + 0xFFF) & ~0xFFF for l in elf_info["loads"])
    uc.mem_map(LOAD_BASE + lo_va, hi_va - lo_va, UC_PROT_ALL)
    uc.mem_map(STUB_BASE, 0x1000, UC_PROT_ALL)
    uc.mem_map(BUF_VA, 0x2000, UC_PROT_ALL)
    uc.mem_map(STACK_TOP - 0x100000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)

    raw = elf_info["bytes"]
    for p in elf_info["loads"]:
        uc.mem_write(LOAD_BASE + p[3], raw[p[2] : p[2] + p[5]])

    stub_addrs = {
        "_Z9dmm_allocjPj": STUB_BASE + 0x00,
        "_Z8dmm_freej": STUB_BASE + 0x10,
        "sen_dma_transfer": STUB_BASE + 0x20,
    }
    ret_insn = struct.pack("<I", 0xD65F03C0)
    for va in stub_addrs.values():
        uc.mem_write(va, ret_insn)
    uc.mem_write(STOP_ADDR, struct.pack("<I", 0xD4000000))

    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        target_va = LOAD_BASE + r_off
        if r_type == 1027:
            uc.mem_write(target_va, struct.pack("<Q", (LOAD_BASE + r_add) & 0xFFFFFFFFFFFFFFFF))
        elif r_type in (1025, 1026):
            uc.mem_write(target_va, struct.pack("<Q", stub_addrs[elf_info["syms"][r_sym]]))
        else:
            raise AssertionError(f"Unsupported reloc type {r_type}")

    state = {
        "handles": {},
        "next_handle": 1,
        "result": bytearray(),
        "out_open": False,
        "mmap_active": False,
        "dma_writes": [],
        "dma_reads": 0,
    }

    def read_cstr(va: int) -> str:
        bs_out = bytearray()
        while len(bs_out) < 512:
            ch = uc.mem_read(va + len(bs_out), 1)[0]
            if ch == 0:
                break
            bs_out.append(ch)
        return bs_out.decode("utf8", "replace")

    def hook_alloc(uc_, _addr, _size, _ud):
        req_size = uc_.reg_read(UC_ARM64_REG_X0)
        h_ptr = uc_.reg_read(UC_ARM64_REG_X1)
        assert req_size == 4096
        h = state["next_handle"]
        state["next_handle"] += 1
        state["handles"][h] = True
        uc_.mem_write(h_ptr, struct.pack("<I", h))
        uc_.reg_write(UC_ARM64_REG_X0, BUF_PHYS)
        uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))

    def hook_free(uc_, _addr, _size, _ud):
        h = uc_.reg_read(UC_ARM64_REG_X0)
        assert state["handles"].get(h) is True
        state["handles"][h] = False
        uc_.reg_write(UC_ARM64_REG_X0, 0)
        uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))

    def hook_dma(uc_, _addr, _size, _ud):
        direction = uc_.reg_read(UC_ARM64_REG_X0)
        src = uc_.reg_read(UC_ARM64_REG_X1)
        dst = uc_.reg_read(UC_ARM64_REG_X2)
        n = uc_.reg_read(UC_ARM64_REG_X3)
        assert n % 64 == 0 and 0 < n <= 4096 and direction in (0, 1)
        if direction == 0:
            assert CP_RAM_BASE <= src and src + n <= CP_RAM_BASE + CP_RAM_SIZE
            assert BUF_PHYS <= dst and dst + n <= BUF_PHYS + 4096
            uc_.mem_write(BUF_VA + (dst - BUF_PHYS), bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
            state["dma_reads"] += 1
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        else:
            assert BUF_PHYS <= src and src + n <= BUF_PHYS + 4096
            assert CP_RAM_BASE <= dst and dst + n <= CP_RAM_BASE + CP_RAM_SIZE
            state["dma_writes"].append((dst, n))
            if fail_on_write_num is not None and len(state["dma_writes"]) == fail_on_write_num:
                uc_.reg_write(UC_ARM64_REG_X0, 1)
            else:
                ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = bytes(uc_.mem_read(BUF_VA + (src - BUF_PHYS), n))
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook_alloc, begin=stub_addrs["_Z9dmm_allocjPj"], end=stub_addrs["_Z9dmm_allocjPj"] + 3)
    uc.hook_add(UC_HOOK_CODE, hook_free, begin=stub_addrs["_Z8dmm_freej"], end=stub_addrs["_Z8dmm_freej"] + 3)
    uc.hook_add(UC_HOOK_CODE, hook_dma, begin=stub_addrs["sen_dma_transfer"], end=stub_addrs["sen_dma_transfer"] + 3)

    def hook_svc(uc_, _intno, _ud):
        if uc_.reg_read(UC_ARM64_REG_PC) == STOP_ADDR:
            uc_.emu_stop()
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        a0 = uc_.reg_read(UC_ARM64_REG_X0)
        a1 = uc_.reg_read(UC_ARM64_REG_X1)
        a2 = uc_.reg_read(UC_ARM64_REG_X2)
        if nr == 56:
            p = read_cstr(a1)
            if p == "/tmp_wbshd/readcheck_result.txt":
                if preexist_result:
                    uc_.reg_write(UC_ARM64_REG_X0, -17 & 0xFFFFFFFFFFFFFFFF)
                else:
                    state["out_open"] = True
                    uc_.reg_write(UC_ARM64_REG_X0, 10)
            elif p == "/dev/mem":
                assert (a2 & 3) == 2
                uc_.reg_write(UC_ARM64_REG_X0, 11)
            elif p.startswith("/proc/") or p.startswith("/sys/"):
                uc_.reg_write(UC_ARM64_REG_X0, 12)
            else:
                raise AssertionError(f"Unexpected openat({p!r}, {a2:#x})")
        elif nr == 57:
            if a0 == 10:
                state["out_open"] = False
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (61, 63):
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            if a0 in (1, 2) or (a0 == 10 and state["out_open"]):
                state["result"].extend(uc_.mem_read(a1, a2))
            uc_.reg_write(UC_ARM64_REG_X0, a2)
        elif nr == 175:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 222:
            state["mmap_active"] = True
            uc_.reg_write(UC_ARM64_REG_X0, BUF_VA)
        elif nr == 215:
            state["mmap_active"] = False
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"Unhandled AArch64 syscall {nr}")

    uc.hook_add(UC_HOOK_INTR, hook_svc)
    for ctor in elf_info["init_vas"]:
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x200)
        uc.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        uc.emu_start(LOAD_BASE + ctor, STOP_ADDR, count=20_000_000)
    assert all(not active for active in state["handles"].values())
    assert not state["mmap_active"]
    return state["result"].decode("utf8", "replace"), state


def test_sensor(cp_stock: bytes) -> dict:
    ntsc_stock = bs.run_all_calc(cp_stock, 0, False)
    pal_stock = bs.run_all_calc(cp_stock, 1, True)
    results = {}

    for apply_step, put_step, design_name, ratio in (
        ("TO5", "TO6", "ogsq_fx3_30_v1", (16, 19)),
        ("TW5", "TW6", "ogh2816_fx3_30_v1", (27, 32)),
    ):
        d = json.loads((DES / f"{design_name}.json").read_text(encoding="utf8"))
        cp_mod = bytearray(cp_stock)
        for p in d["patches"]:
            fo = int(p["addr"], 16) - bs.BASE
            old, nw = bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
            assert cp_mod[fo : fo + len(old)] == old
            cp_mod[fo : fo + len(nw)] = nw

        ntsc_des = bs.run_all_calc(bytes(cp_mod), 0, False)
        pal_des = bs.run_all_calc(bytes(cp_mod), 1, True)
        assert [i for i in range(bs.NMODES) if ntsc_stock[i] != ntsc_des[i]] == [10, 11, 12, 13]
        assert [i for i in range(bs.NMODES) if pal_stock[i] != pal_des[i]] == [10, 11, 12, 13]

        app_info = _audit_sensor_elf(HELPER_FX3 / f"libJit_fx3_{apply_step}.so")
        put_info = _audit_sensor_elf(HELPER_FX3 / f"libJit_fx3_{put_step}.so")

        for sy, st_recs, de_recs in (("ntsc", ntsc_stock, ntsc_des), ("pal", pal_stock, pal_des)):
            stock_ram = _make_cp_ram(cp_stock, st_recs)
            ram = bytearray(stock_ram)

            txt, _ = run_sensor_elf_on_ram(app_info, ram)
            assert "DONE: " in txt and "!! " not in txt, (sy, txt[-400:])
            for p in d["patches"]:
                off = int(p["addr"], 16) - CP_RAM_BASE
                nw = bytes.fromhex(p["new"])
                assert ram[off : off + len(nw)] == nw
            for idx, _, _, _, _, _, _ in bs.ALL_MODE_TARGETS:
                want = bytearray(de_recs[idx])
                want[6], want[7] = ratio[0], ratio[1]
                for o in bs.RUNTIME_OFFS:
                    want[o] = st_recs[idx][o]
                off = bs.REC_BASE + idx * bs.REC_SIZE - CP_RAM_BASE
                assert ram[off : off + bs.REC_SIZE] == bytes(want)

            snap = bytes(ram)
            txt_re, st_re = run_sensor_elf_on_ram(app_info, ram)
            assert "NOTHING TO DO" in txt_re and bytes(ram) == snap and not st_re["dma_writes"]

            txt_put, _ = run_sensor_elf_on_ram(put_info, ram)
            assert "DONE: " in txt_put and "!! " not in txt_put and ram == stock_ram

            txt_put2, st_put2 = run_sensor_elf_on_ram(put_info, ram)
            assert "NOTHING TO DO" in txt_put2 and ram == stock_ram and not st_put2["dma_writes"]

            if sy == "ntsc":
                pre_ram = bytearray(stock_ram)
                _, st_pre = run_sensor_elf_on_ram(app_info, pre_ram, preexist_result=True)
                assert not st_pre["dma_writes"] and pre_ram == stock_ram

                bad_site = bytearray(stock_ram)
                bad_site[int(d["patches"][0]["addr"], 16) + 2 - CP_RAM_BASE] ^= 0xFF
                bad_snap = bytes(bad_site)
                txt_bs, st_bs = run_sensor_elf_on_ram(app_info, bad_site)
                assert "nothing is written" in txt_bs and not st_bs["dma_writes"] and bytes(bad_site) == bad_snap

                for bad_idx in (10, 11):
                    bad_rec = bytearray(stock_ram)
                    bad_rec[bs.REC_BASE + bad_idx * bs.REC_SIZE + d["rec_offs"][3] - CP_RAM_BASE] ^= 0xFF
                    bad_rec_snap = bytes(bad_rec)
                    txt_br, st_br = run_sensor_elf_on_ram(app_info, bad_rec)
                    assert "nothing is written" in txt_br and not st_br["dma_writes"] and bytes(bad_rec) == bad_rec_snap

                rb_ram = bytearray(stock_ram)
                txt_rb, _ = run_sensor_elf_on_ram(app_info, rb_ram, fail_on_write_num=5)
                assert "NOT DONE:" in txt_rb and rb_ram == stock_ram

        results[apply_step] = {"sites": len(d["patches"]), "size": len(app_info["bytes"]), "put_size": len(put_info["bytes"])}
    return results


def run_encoder_elf(elf_info: dict, av_map: bytearray, av_kview: bytearray, lm: bytearray) -> str:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    ELF_BASE = 0x10000000
    LM_BASE = 0x20000000
    AV_MAP_BASE = 0x30000000
    STACK_TOP = 0x40000000
    JNI_STUB = 0x50000000
    HALT = 0x50001000
    HEAP_BASE = 0x60000000

    b = elf_info["bytes"]
    lo_va = min(l[3] & ~0xFFF for l in elf_info["loads"])
    hi_va = max((l[3] + l[6] + 0xFFF) & ~0xFFF for l in elf_info["loads"])
    uc.mem_map(ELF_BASE + lo_va, hi_va - lo_va, UC_PROT_ALL)
    for l in elf_info["loads"]:
        uc.mem_write(ELF_BASE + l[3], b[l[2] : l[2] + l[5]])
    for r_off, r_type, _, r_add in elf_info["relas"]:
        if r_type == 1027:
            uc.mem_write(ELF_BASE + r_off, struct.pack("<Q", ELF_BASE + r_add))

    lm_sz = (len(lm) + 0xFFF) & ~0xFFF
    uc.mem_map(LM_BASE, lm_sz, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(LM_BASE, bytes(lm))

    uc.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(JNI_STUB, 0x2000, UC_PROT_ALL)
    uc.mem_map(HEAP_BASE, 0x200000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(HALT, struct.pack("<I", 0xD4000000))

    maps_str = f"{LM_BASE:08x}-{LM_BASE + len(lm):08x} r-xp 00000000 00:00 1 /vendor/lib64/libmpr.so\n".encode()
    fds: dict[int, dict] = {}
    next_fd = 10
    result_bytes = bytearray()
    mmap_ptr = AV_MAP_BASE

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            ch = uc.mem_read(addr, 1)[0]
            if ch == 0:
                return out.decode("utf8", "replace")
            out.append(ch)
            addr += 1

    def hook_intr(uc_, _intno, _):
        nonlocal next_fd, mmap_ptr
        pc = uc_.reg_read(UC_ARM64_REG_PC)
        if pc == HALT:
            uc_.emu_stop()
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0 = uc_.reg_read(UC_ARM64_REG_X0)
        x1 = uc_.reg_read(UC_ARM64_REG_X1)
        x2 = uc_.reg_read(UC_ARM64_REG_X2)
        x3 = uc_.reg_read(UC_ARM64_REG_X3)
        x4 = uc_.reg_read(UC_ARM64_REG_X4)

        if nr == 56:
            p = read_cstr(x1)
            fd = next_fd
            next_fd += 1
            if p == "/dev/mem":
                fds[fd] = {"kind": "devmem", "off": 0}
            elif p == "/proc/self/mem":
                fds[fd] = {"kind": "selfmem", "off": 0}
            elif p == "/proc/self/maps":
                fds[fd] = {"kind": "buf", "data": maps_str, "off": 0}
            elif (x2 & 3) != 0:
                fds[fd] = {"kind": "out", "off": 0}
            else:
                fds[fd] = {"kind": "buf", "data": b"", "off": 0}
            uc_.reg_write(UC_ARM64_REG_X0, fd)
        elif nr == 57:
            fds.pop(x0 & 0xFFFFFFFF, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:
            f = fds.get(x0 & 0xFFFFFFFF)
            if not f or f["kind"] != "buf":
                uc_.reg_write(UC_ARM64_REG_X0, 0)
                return
            chunk = f["data"][f["off"] : f["off"] + x2]
            f["off"] += len(chunk)
            if chunk:
                uc_.mem_write(x1, chunk)
            uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
        elif nr == 64:
            fd = x0 & 0xFFFFFFFF
            data = bytes(uc_.mem_read(x1, x2))
            if fd in (1, 2) or (fd in fds and fds[fd]["kind"] == "out"):
                result_bytes.extend(data)
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:
            f = fds.get(x0 & 0xFFFFFFFF)
            if not f or f["kind"] != "devmem":
                uc_.reg_write(UC_ARM64_REG_X0, -9 & 0xFFFFFFFFFFFFFFFF)
                return
            foff = x3 - AVCAM_PHYS
            if av_kview is av_map and "mapped" in f:
                maddr, moff, mlen = f["mapped"]
                if moff <= foff and foff + x2 <= moff + mlen:
                    chunk = bytes(uc_.mem_read(maddr + (foff - moff), x2))
                else:
                    chunk = bytes(av_kview[foff : foff + x2])
            else:
                chunk = bytes(av_kview[foff : foff + x2])
            uc_.mem_write(x1, chunk)
            uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
        elif nr == 68:
            f = fds.get(x0 & 0xFFFFFFFF)
            if not f or f["kind"] != "selfmem":
                uc_.reg_write(UC_ARM64_REG_X0, -9 & 0xFFFFFFFFFFFFFFFF)
                return
            data = bytes(uc_.mem_read(x1, x2))
            if LM_BASE <= x3 < LM_BASE + len(lm):
                off = x3 - LM_BASE
                lm[off : off + len(data)] = data
                uc_.mem_write(x3, data)
                uc_.reg_write(UC_ARM64_REG_X0, len(data))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, -14 & 0xFFFFFFFFFFFFFFFF)
        elif nr == 222:
            sz = (x1 + 0xFFF) & ~0xFFF
            addr = mmap_ptr
            mmap_ptr += sz + 0x1000
            uc_.mem_map(addr, sz, UC_PROT_READ | UC_PROT_WRITE)
            if (x4 & 0xFFFFFFFF) in fds and fds[x4 & 0xFFFFFFFF]["kind"] == "devmem":
                foff = uc_.reg_read(UC_ARM64_REG_X5) - AVCAM_PHYS
                uc_.mem_write(addr, bytes(av_map[foff : foff + x1]))
                fds[x4 & 0xFFFFFFFF]["mapped"] = (addr, foff, x1)
            uc_.reg_write(UC_ARM64_REG_X0, addr)
        elif nr == 215:
            for f in fds.values():
                if f.get("kind") == "devmem" and "mapped" in f and f["mapped"][0] == x0:
                    addr, foff, mlen = f.pop("mapped")
                    av_map[foff : foff + mlen] = bytes(uc_.mem_read(addr, mlen))
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (61, 175):
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        else:
            uc_.reg_write(UC_ARM64_REG_X0, -38 & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    for ctor in elf_info["init_vas"]:
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, HALT)
        uc.emu_start(ELF_BASE + ctor, HALT, count=20_000_000)
    for f in fds.values():
        if f.get("kind") == "devmem" and "mapped" in f:
            addr, foff, mlen = f["mapped"]
            av_map[foff : foff + mlen] = bytes(uc.mem_read(addr, mlen))
    return result_bytes.decode("utf8", "replace")


def apply_json_patches(av: bytearray, lm: bytearray, *names: str) -> None:
    for n in names:
        d = json.loads((DES / f"{n}.json").read_text(encoding="utf8"))
        for p in d["patches"]:
            off = int(p["file_off"], 16)
            nw = bytes.fromhex(p["new"])
            old = bytes.fromhex(p["old"])
            buf = av if p["binary"] == "av-cam.bin" else lm
            assert buf[off : off + len(old)] == old, f"{n}: old mismatch @ {p['binary']}+{off:#x}"
            buf[off : off + len(nw)] = nw


def test_encoders_elf(av_stock: bytes, lm_stock: bytes) -> dict:
    summary = {}
    pairs = [
        ("L19", "L20", "ogfile2560_hs_s_fx3_v3"),
        ("TON19", "TON20", "ogfile2560_hs_s_fx3_v3nm"),
        ("I19", "I20", "ogfilesi2560_fx3_v2"),
        ("K19", "K20", "ogfile4224_fx3_v1"),
        ("J19", "K20", "ogfile4224nm_fx3_v1"),
        ("R19", "R20", "ogfile4224r300_fx3_v1"),
    ]
    for app, put, des in pairs:
        ai = _audit_encoder_elf(HELPER_FX3 / f"libJit_fx3_{app}.so")
        pi = _audit_encoder_elf(HELPER_FX3 / f"libJit_fx3_{put}.so")
        av, lm = bytearray(av_stock), bytearray(lm_stock)

        t1 = run_encoder_elf(ai, av, av, lm)
        assert "DONE: every site" in t1 and "!! " not in t1, t1[-400:]
        want_av, want_lm = bytearray(av_stock), bytearray(lm_stock)
        apply_json_patches(want_av, want_lm, des)
        assert av == want_av and lm == want_lm, f"{app}: patched mismatch"

        t2 = run_encoder_elf(ai, av, av, lm)
        assert "NOTHING TO DO" in t2 and av == want_av and lm == want_lm

        t3 = run_encoder_elf(pi, av, av, lm)
        assert "DONE: every site" in t3 and "!! " not in t3 and av == av_stock and lm == lm_stock

        t4 = run_encoder_elf(pi, av, av, lm)
        assert "NOTHING TO DO" in t4

        des_doc = json.loads((DES / f"{des}.json").read_text(encoding="utf8"))
        guard_off = next(int(p["file_off"], 16) for p in des_doc["patches"] if p["binary"] == "av-cam.bin")
        av_bad, lm_bad = bytearray(av_stock), bytearray(lm_stock)
        av_bad[guard_off] ^= 1
        av_bad_snap = bytes(av_bad)
        t_guard = run_encoder_elf(ai, av_bad, av_bad, lm_bad)
        assert "nothing is written" in t_guard and bytes(av_bad) == av_bad_snap and lm_bad == lm_stock

        av_kv, kv_kv, lm_kv = bytearray(av_stock), bytearray(av_stock), bytearray(lm_stock)
        kv_kv[guard_off] ^= 1
        t_kv = run_encoder_elf(ai, av_kv, kv_kv, lm_kv)
        assert "nothing is written" in t_kv and av_kv == av_stock and lm_kv == lm_stock

        summary[app] = {"size": len(ai["bytes"]), "put_size": len(pi["bytes"])}

    for enc, enc_put, des in (("L19", "L20", "ogfile2560_hs_s_fx3_v3"), ("TON19", "TON20", "ogfile2560_hs_s_fx3_v3nm")):
        av, lm = bytearray(av_stock), bytearray(lm_stock)
        for st in (enc, "I19"):
            t = run_encoder_elf(_audit_encoder_elf(HELPER_FX3 / f"libJit_fx3_{st}.so"), av, av, lm)
            assert "DONE: every site" in t
        want_av, want_lm = bytearray(av_stock), bytearray(lm_stock)
        apply_json_patches(want_av, want_lm, des, "ogfilesi2560_fx3_v2")
        assert av == want_av and lm == want_lm
        for st in ("I20", enc_put):
            t = run_encoder_elf(_audit_encoder_elf(HELPER_FX3 / f"libJit_fx3_{st}.so"), av, av, lm)
            assert "DONE: every site" in t
        assert av == av_stock and lm == lm_stock
        summary[f"combo_{enc}_I19"] = "ok"
    return summary


def _setup_av_uc(av: bytes) -> tuple:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    uc.mem_map(AVB, 0x1200000, UC_PROT_ALL)
    uc.mem_write(AVB, av)
    STACK = AVB + 0x2000000
    SCRATCH = AVB + 0x2100000
    HALT = AVB + 0x2200000
    uc.mem_map(STACK - 0x40000, 0x40000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(SCRATCH, 0x40000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(HALT, 0x1000, UC_PROT_ALL)
    uc.mem_write(HALT, struct.pack("<I", 0xD4000000))

    unit_trace: dict = {"unit_type": None, "unit_ids": []}

    def hook_code(uc_, addr, _size, _):
        off = addr - AVB
        if off == FN_MEMSET:
            dst = uc_.reg_read(UC_ARM64_REG_X0)
            c = uc_.reg_read(UC_ARM64_REG_X1) & 0xFF
            n = uc_.reg_read(UC_ARM64_REG_X2)
            uc_.mem_write(dst, bytes([c]) * n)
            uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))
        elif off == FN_UNIT_STORE:
            unit_trace["unit_type"] = struct.unpack("<I", uc_.mem_read(uc_.reg_read(UC_ARM64_REG_SP) + 8, 4))[0]
        elif off == FN_ALLOC_UNIT:
            unit_trace["unit_ids"].append(uc_.reg_read(UC_ARM64_REG_W2))
            uc_.reg_write(UC_ARM64_REG_X0, 1)
            uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))
        elif off in (FN_LOGH, FN_LOGF):
            uc_.reg_write(UC_ARM64_REG_X0, 0)
            uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))

    for stub in (FN_MEMSET, FN_UNIT_STORE, FN_ALLOC_UNIT, FN_LOGH, FN_LOGF):
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=AVB + stub, end=AVB + stub + 3)

    uc.hook_add(
        UC_HOOK_INTR,
        lambda u, _i, _ud: u.emu_stop() if u.reg_read(UC_ARM64_REG_PC) == HALT else None,
    )
    return uc, STACK, SCRATCH, HALT, unit_trace


def _call_av(uc, STACK: int, HALT: int, fn_off: int, *args: int) -> int:
    for i, reg in enumerate(
        (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5)
    ):
        uc.reg_write(reg, args[i] if i < len(args) else 0)
    uc.reg_write(UC_ARM64_REG_SP, STACK - 0x200)
    uc.reg_write(UC_ARM64_REG_LR, HALT)
    uc.emu_start(AVB + fn_off, HALT, count=2_000_000)
    return uc.reg_read(UC_ARM64_REG_X0)


def test_avcam_and_libmpr(av_stock: bytes, lm_stock: bytes) -> dict:
    out = {}
    for label, names, w, h, want_count, exp_mp4_wh in (
        ("3840x2560_meta+si", ("ogfile2560_hs_s_fx3_v3", "ogfilesi2560_fx3_v2"), 3840, 2560, 49, (3840, 2560)),
        ("3840x2560_nometa+si", ("ogfile2560_hs_s_fx3_v3nm", "ogfilesi2560_fx3_v2"), 3840, 2560, 49, (3840, 2160)),
        ("3840x2560_nometa", ("ogfile2560_hs_s_fx3_v3nm",), 3840, 2560, 43, (3840, 2160)),
        ("4224x2816_meta", ("ogfile4224_fx3_v1",), 4224, 2816, 43, (4224, 2816)),
        ("4224x2816_r300", ("ogfile4224r300_fx3_v1",), 4224, 2816, 43, (4224, 2816)),
        ("4224x2816_nometa", ("ogfile4224nm_fx3_v1",), 4224, 2816, 43, (3840, 2160)),
    ):
        av, lm = bytearray(av_stock), bytearray(lm_stock)
        apply_json_patches(av, lm, *names)
        uc, STACK, SCRATCH, HALT, unit_trace = _setup_av_uc(bytes(av))
        ctx = SCRATCH
        req = SCRATCH + 0x2000
        uc.mem_write(ctx, b"\0" * 0x10000)
        for off_neg in (0x106C, 0x107C, 0x108C, 0x109C):
            uc.mem_write(ctx + off_neg, struct.pack("<i", -1))

        clip_in = SCRATCH + 0x3000
        uc.mem_write(clip_in, b"\0" * 0x100)
        uc.mem_write(clip_in + 0xB9, bytes([1]))
        uc.mem_write(clip_in + 0xA0, struct.pack("<HH", w, h))
        clip_code = _call_av(uc, STACK, HALT, FN_CLIP, clip_in) & 0xFFFFFFFF
        assert clip_code == 23, f"{label}: CLIPFN({w}x{h})={clip_code}"

        descs = []
        for n in names:
            descs.extend(json.loads((DES / f"{n}.json").read_text(encoding="utf8"))["descriptors"])
        assert len(descs) == want_count
        unit_rows_seen = set()
        want_ids = [0x486, 0x474, 0x47A, 0x477] if (w == 3840) else [0x477, 0x486, 0x47A, 0x474]
        for item in descs:
            o = DESC + item["descriptor"] * DSIZE
            f = struct.unpack_from("<7I", av, o)
            mode0 = struct.unpack_from("<I", av, o + 0x40)[0]
            uc.mem_write(req, b"\0" * 0x100)
            uc.mem_write(req + 0x08, struct.pack("<HH", w, h))
            uc.mem_write(req + 0x18, struct.pack("<I", f[0]))
            uc.mem_write(req + 0x1C, struct.pack("<I", f[1]))
            uc.mem_write(req + 0x20, struct.pack("<I", f[3]))
            uc.mem_write(req + 0x24, struct.pack("<I", f[2]))
            uc.mem_write(req + 0x38, struct.pack("<I", f[4]))
            uc.mem_write(req + 0x78, struct.pack("<II", f[5], f[6]))
            uc.mem_write(req + 0x88, struct.pack("<II", 2, mode0))
            matched_idx = _call_av(uc, STACK, HALT, FN_MATCH, ctx, req) & 0xFFFFFFFF
            assert matched_idx == item["descriptor"], f"{label} desc #{item['descriptor']}: matched {matched_idx}"

            unit_trace["unit_type"] = None
            unit_trace["unit_ids"].clear()
            ok_u = _call_av(uc, STACK, HALT, FN_UNIT, ctx, req, 0, 0) & 0xFFFFFFFF
            assert ok_u == 1, f"{label} desc #{item['descriptor']}: UNITFN failed (w0={ok_u})"
            utype = unit_trace["unit_type"]
            expected_utype = 4 if f[0] == 0x18 else 3
            assert utype == expected_utype
            assert unit_trace["unit_ids"] == want_ids
            unit_rows_seen.add((utype, tuple(unit_trace["unit_ids"])))

        for bad_codfr in (0, 1, 6, 8):
            for codec in (4, 0xE, 0x18):
                uc.mem_write(req, b"\0" * 0x100)
                uc.mem_write(req + 0x08, struct.pack("<HH", w, h))
                uc.mem_write(req + 0x18, struct.pack("<I", codec))
                uc.mem_write(req + 0x24, struct.pack("<I", bad_codfr))
                uc.mem_write(req + 0x88, struct.pack("<II", 2, 0))
                matched_idx = _call_av(uc, STACK, HALT, FN_MATCH, ctx, req) & 0xFFFFFFFF
                assert matched_idx == 0xFFFFFFFF

        uc_lm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc_lm.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        LM_BASE = 0x10000000
        uc_lm.mem_map(LM_BASE, (len(lm) + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        uc_lm.mem_write(LM_BASE, bytes(lm))
        uc_lm.mem_map(0x20000000, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        uc_lm.mem_map(0x30000000, 0x1000, UC_PROT_ALL)
        uc_lm.mem_write(0x30000000, struct.pack("<I", 0xD4000000))
        uc_lm.hook_add(
            UC_HOOK_INTR,
            lambda u, _n, _ud: u.emu_stop() if u.reg_read(UC_ARM64_REG_PC) == 0x30000000 else None,
        )

        mp4_results = {}
        mp4_codes = (2, 5, 9) if "ogfilesi2560_fx3_v2" in names else (2, 5)
        for code in mp4_codes:
            cfg_in, cfg_out, stsd_out, prof_out = 0x20000000, 0x20001000, 0x20002000, 0x20003000
            uc_lm.mem_write(cfg_in, b"\0" * 0x100)
            uc_lm.mem_write(cfg_out, b"\0" * 0x100)
            uc_lm.mem_write(stsd_out, b"\0" * 0x40)
            uc_lm.mem_write(prof_out, b"\0" * 0x40)
            uc_lm.mem_write(cfg_in + 0x0C, struct.pack("<III", code, 10, 5))
            uc_lm.mem_write(cfg_in + 0x18, struct.pack("<III", 2, 1, 2))
            uc_lm.reg_write(UC_ARM64_REG_X0, cfg_out)
            uc_lm.reg_write(UC_ARM64_REG_X1, cfg_in)
            uc_lm.reg_write(UC_ARM64_REG_SP, 0x2001FF00)
            uc_lm.reg_write(UC_ARM64_REG_LR, 0x30000000)
            uc_lm.emu_start(LM_BASE + LM_CONFIG, 0x30000000, count=100_000)
            ch, cw = struct.unpack_from("<HH", uc_lm.mem_read(cfg_out + 0x40, 4))
            assert (cw, ch) == exp_mp4_wh, f"{label} cfg code={code}: got {(cw, ch)} != {exp_mp4_wh}"

            # stsd (LM_STSD) and prof (LM_PROF) for Long-GOP (0, 2, 5, 7)
            if code in (2, 5):
                uc_lm.reg_write(UC_ARM64_REG_X0, 0)
                uc_lm.reg_write(UC_ARM64_REG_X1, 0)
                uc_lm.reg_write(UC_ARM64_REG_X2, cfg_out + 0x18)
                uc_lm.reg_write(UC_ARM64_REG_X3, 0)
                uc_lm.reg_write(UC_ARM64_REG_X4, 0)
                uc_lm.reg_write(UC_ARM64_REG_X5, stsd_out)
                uc_lm.reg_write(UC_ARM64_REG_SP, 0x2001FF00)
                uc_lm.reg_write(UC_ARM64_REG_LR, 0x30000000)
                uc_lm.emu_start(LM_BASE + LM_STSD, 0x30000000, count=100_000)
                rs = uc_lm.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
                sw, sh = struct.unpack_from("<HH", uc_lm.mem_read(stsd_out + 8, 4))
                assert rs == 0 and (sw, sh) == exp_mp4_wh, f"{label} stsd code={code}: rs={rs} {(sw, sh)}"

                uc_lm.reg_write(UC_ARM64_REG_X0, 0)
                uc_lm.reg_write(UC_ARM64_REG_X1, cfg_out + 0x18)
                uc_lm.reg_write(UC_ARM64_REG_X2, prof_out)
                uc_lm.reg_write(UC_ARM64_REG_SP, 0x2001FF00)
                uc_lm.reg_write(UC_ARM64_REG_LR, 0x30000000)
                uc_lm.emu_start(LM_BASE + LM_PROF, 0x30000000, count=100_000)
                rp = uc_lm.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
                pw, ph = struct.unpack_from("<HH", uc_lm.mem_read(prof_out + 0x20, 4))
                assert rp == 0 and (pw, ph) == exp_mp4_wh, f"{label} prof code={code}: rp={rp} {(pw, ph)}"

            mp4_results[code] = (cw, ch)

        out[label] = {"matched_descs": want_count, "unit_types": sorted(unit_rows_seen), "mp4_cfg": mp4_results}
    return out


def _vcd_plan(
    vcd: bytes,
    width: int,
    height: int,
    is_hevc: int,
    is_422: int,
    pred_mode: int,
    is_two_core: int = 1,
    ebc_ld: int = 0,
    ebc_cd: int = 4,
) -> dict:
    uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN, cpu=UC_CPU_MIPS32_74KF)
    uc.mem_map(0x00000000, 0x02000000, UC_PROT_ALL)
    uc.mem_write(0x00000000, vcd)
    SP, RA = 0x81FFF000, 0x80000004
    CFG_PHYS, CFG_VA = 0x01F00000, 0x81F00000
    OUT_PHYS, OUT_VA = 0x01F01000, 0x81F01000
    cfg = bytearray(0x20)
    struct.pack_into("<HH", cfg, 0, width, height)
    cfg[4] = 1 if is_two_core else 0
    cfg[5] = 0 if is_422 else 1
    cfg[6] = 1 if is_hevc else 0
    cfg[7] = pred_mode
    cfg[8] = ebc_ld
    cfg[9] = ebc_cd
    cfg[0xB] = 1
    cfg[0xD] = 1
    uc.mem_write(CFG_PHYS, bytes(cfg))
    uc.mem_write(OUT_PHYS, b"\0" * 64)
    uc.reg_write(UC_MIPS_REG_A0, CFG_VA)
    uc.reg_write(UC_MIPS_REG_A1, OUT_VA)
    uc.reg_write(UC_MIPS_REG_A2, 2 if is_hevc else 1)
    uc.reg_write(UC_MIPS_REG_A3, 0 if pred_mode > 0 else 1)
    uc.reg_write(UC_MIPS_REG_SP, SP)
    uc.reg_write(UC_MIPS_REG_RA, RA)
    uc.emu_start(0x800663F4, RA, count=500_000)
    ww = list(struct.unpack_from("<16I", uc.mem_read(OUT_PHYS, 64)))
    cd = (ww[0] * ww[1] + ww[2] * ww[3] + 0x200 + 0x7FFF) & ~0x7FFF
    ld_raw = ww[4] * ww[5] + ww[6] * ww[7]
    ld = ((ld_raw + 0x400 if ld_raw else 0) + 0x7FFF) & ~0x7FFF
    multi = (ww[8] * ww[9] + ww[10] * ww[11] + ww[12] * ww[13] + 0x7FFF) & ~0x7FFF
    return {"ww": ww, "cd": cd, "ld": ld, "multi": multi, "single_frame_cd": ww[0] + ww[2]}


def test_vcd_chmem(vcd: bytes) -> dict:
    cal0 = _vcd_plan(vcd, 5760, 3840, is_hevc=1, is_422=0, pred_mode=3, is_two_core=1, ebc_ld=0, ebc_cd=4)
    cal2 = _vcd_plan(vcd, 5760, 3840, is_hevc=1, is_422=1, pred_mode=3, is_two_core=1, ebc_ld=0, ebc_cd=4)
    assert cal0["ld"] == 66_387_968
    assert cal2["ld"] == 88_506_368 and cal2["multi"] == 25_559_040

    cases = {
        "3840x2560_hevc_422_pm3": _vcd_plan(vcd, 3840, 2560, 1, 1, 3, is_two_core=0, ebc_ld=4, ebc_cd=0),
        "3840x2560_avc_422_pm3": _vcd_plan(vcd, 3840, 2560, 0, 1, 3, is_two_core=0, ebc_ld=4, ebc_cd=0),
        "3840x2560_si_422_pm0": _vcd_plan(vcd, 3840, 2560, 0, 1, 0, is_two_core=1, ebc_ld=4, ebc_cd=0),
        "4224x2816_hevc_422_pm3": _vcd_plan(vcd, 4224, 2816, 1, 1, 3, is_two_core=1, ebc_ld=0, ebc_cd=4),
        "4224x2816_hevc_420_pm3": _vcd_plan(vcd, 4224, 2816, 1, 0, 3, is_two_core=1, ebc_ld=0, ebc_cd=4),
        "4224x2816_avc_422_pm3": _vcd_plan(vcd, 4224, 2816, 0, 1, 3, is_two_core=1, ebc_ld=0, ebc_cd=4),
    }
    for k in ("3840x2560_hevc_422_pm3", "3840x2560_avc_422_pm3"):
        r = cases[k]
        assert r["ld"] <= DMM_POOL_SIZES[0x474] and r["multi"] <= DMM_POOL_SIZES[0x477]
    r_si = cases["3840x2560_si_422_pm0"]
    assert r_si["ld"] == 0 and r_si["cd"] <= DMM_POOL_SIZES[0x486] and r_si["multi"] <= DMM_POOL_SIZES[0x477]
    assert cases["4224x2816_hevc_420_pm3"]["single_frame_cd"] <= DMM_POOL_SIZES[0x477]
    for k in ("4224x2816_hevc_422_pm3", "4224x2816_hevc_420_pm3", "4224x2816_avc_422_pm3"):
        r = cases[k]
        assert r["ld"] <= DMM_POOL_SIZES[0x486] and r["multi"] <= DMM_POOL_SIZES[0x474]
    return cases


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fw-dev", help="Path to FX3 7.02 extracted dev directory")
    args = ap.parse_args()
    dev = find_fw(args.fw_dev)

    cp = fw_file(dev, "nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin").read_bytes()
    av = fw_file(dev, "nflasha3_unpacked/av-cam.bin", "nflasha3/av-cam.bin").read_bytes()
    lm = fw_file(dev, "nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so").read_bytes()
    vcd = fw_file(dev, "nflasha15_unpacked/codec/vcd_firmware_imola2.bin", "nflasha15/codec/vcd_firmware_imola2.bin").read_bytes()

    print("=== [1] Sensor cpapp-b.bin + TO5/TO6 & TW5/TW6 ELF Unicorn ===")
    s_res = test_sensor(cp)
    for k, v in s_res.items():
        print(f"  {k}: sites={v['sites']} sz={v['size']}/{v['put_size']}")

    print("=== [2] Encoder ELF Unicorn (L19/TON19/I19/K19/J19/R19 + combos) ===")
    e_res = test_encoders_elf(av, lm)
    print(" ", e_res)

    print("=== [3] av-cam.bin (MATCH/UNITFN/CLIPFN) & libmpr.so AArch64 Unicorn ===")
    av_res = test_avcam_and_libmpr(av, lm)
    for k, v in av_res.items():
        print(f"  {k}: matched={v['matched_descs']} mp4={v['mp4_cfg']}")

    print("=== [4] VCD MIPS32 (0x800663F4) + FX3 4K DMM pools ===")
    vcd_res = test_vcd_chmem(vcd)
    for k, v in vcd_res.items():
        print(f"  {k}: cd={v['cd']:,} ld={v['ld']:,} multi={v['multi']:,}")


if __name__ == "__main__":
    main()

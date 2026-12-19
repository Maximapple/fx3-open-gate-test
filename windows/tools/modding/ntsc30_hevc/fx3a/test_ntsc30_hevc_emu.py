"""Offline ELF, guard, leak, and Unicorn ARM64 emulation tests for ntsc30_hevc_fx3a_v1.
OFFLINE-EMULATED ONLY — not yet tested on physical hardware."""
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]
DESIGN_PATH = REPO / "windows/tools/modding/designs/ntsc30_hevc_fx3a_v1.json"
SO_APPLY = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_fx3/libJit_fx3a_ntsc30hevc_apply.so"
SO_PUTBACK = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_fx3/libJit_fx3a_ntsc30hevc_putback.so"

FW_ROOT = Path(os.environ.get("ALPK_FW_ROOT", "")) if os.environ.get("ALPK_FW_ROOT") else None
APPFW_PATH = FW_ROOT / "fx3a_202/0700_part_image/dev/nflasha15/lib/appFw.so" if FW_ROOT else None
LIBMPR_PATH = FW_ROOT / "fx3a_202/0700_part_image/dev/nflasha15/lib/libmpr.so" if FW_ROOT else None

LEAK_TOKENS = (b"/" + b"Users/", b"." + b"paradev", bytes.fromhex("443038443630314635334439"))
FORBIDDEN_FLASH_TOKENS = (b"/setting", b"/cert", b"/dev/nflasha", b"/dev/mmcb", b"Backup.bin")


def _design():
    return json.loads(DESIGN_PATH.read_text())


@pytest.mark.parametrize("so_path", [SO_APPLY, SO_PUTBACK])
def test_so_elf_and_zero_leaks(so_path):
    raw = so_path.read_bytes()
    assert raw[:4] == b"\x7fELF"
    assert raw[4] == 2 and raw[5] == 1  # ELF64 LE
    assert struct.unpack_from("<H", raw, 18)[0] == 183  # EM_AARCH64
    for tok in LEAK_TOKENS:
        assert tok not in raw, f"leak token {tok!r} found in {so_path.name}"
    for tok in FORBIDDEN_FLASH_TOKENS:
        assert tok not in raw, f"forbidden token {tok!r} found in {so_path.name}"
    assert b"/tmp_wbshd/readcheck_result.txt" in raw
    assert b"/proc/self/maps" in raw


def test_design_json_integrity():
    d = _design()
    assert d["design"] == "ntsc30_hevc_fx3a_v1"
    assert d["status"] == "OFFLINE-EMULATED ONLY — not yet tested on physical hardware"
    assert len(d["sites"]) == 5
    assert d["ram_only"] is True


@pytest.mark.skipif(APPFW_PATH is None or not APPFW_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_appfw_sha_and_site_guards():
    d = _design()
    buf = APPFW_PATH.read_bytes()
    assert hashlib.sha256(buf).hexdigest() == d["appfw_sha256"]
    for key in ("rd_func", "s_func"):
        finfo = d[key]
        off = int(finfo["off"], 16)
        ln = int(finfo["len"], 16)
        assert hashlib.sha256(buf[off:off + ln]).hexdigest() == finfo["sha256"]
    for s in d["sites"]:
        off = int(s["off"], 16)
        old = int(s["old"], 16)
        assert struct.unpack_from("<I", buf, off)[0] == old


@pytest.mark.skipif(APPFW_PATH is None or not APPFW_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_unicorn_vpc_record_and_status_switches():
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import (
        UC_ARM64_REG_X0, UC_ARM64_REG_X19,
        UC_ARM64_REG_X23, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
        UC_ARM64_REG_X29, UC_ARM64_REG_SP,
    )
    d = _design()
    stock = bytearray(APPFW_PATH.read_bytes())
    applied = bytearray(stock)
    for s in d["sites"]:
        struct.pack_into("<I", applied, int(s["off"], 16), int(s["new"], 16))
    putback = bytearray(applied)
    for s in d["sites"]:
        struct.pack_into("<I", putback, int(s["off"], 16), int(s["old"], 16))
    assert bytes(putback) == bytes(stock)

    rd_frame_off = 0x480
    rd_after_va = 0x2e6edc4
    s_join_va = 0x2e68290
    sites = {s["name"]: int(s["off"], 16) for s in d["sites"]}

    def run_snippet(img, start_va, stop_va, w0_init=0x99, w23_src_init=0x5):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        lo = (min(start_va, stop_va) & ~0xfff) - 0x1000
        hi = ((max(start_va, stop_va) + 0xfff) & ~0xfff) + 0x1000
        uc.mem_map(lo, hi - lo)
        uc.mem_write(lo, bytes(img[lo:hi]))
        data_base = 0x70000000
        uc.mem_map(data_base, 0x4000)
        uc.reg_write(UC_ARM64_REG_SP, data_base + 0x3000)
        uc.reg_write(UC_ARM64_REG_X29, data_base + 0x1000)
        uc.reg_write(UC_ARM64_REG_X19, data_base + 0x2000)
        uc.reg_write(UC_ARM64_REG_X23, 0xdeadbeef)
        uc.reg_write(UC_ARM64_REG_X26, w23_src_init)
        uc.reg_write(UC_ARM64_REG_X0, w0_init)
        uc.emu_start(start_va, stop_va)
        return (
            struct.unpack("<I", uc.mem_read(data_base + 0x1000 + rd_frame_off, 4))[0],
            struct.unpack("<I", uc.mem_read(data_base + 0x2000, 4))[0],
            uc.reg_read(UC_ARM64_REG_X23),
        )

    # Record path: mpr_SetMovieRecParam (branch retarget; shared jump-table mov w0,#2 untouched)
    assert run_snippet(stock,   sites["rd_420_br"], rd_after_va, w0_init=0)[0] == 0
    assert run_snippet(applied, sites["rd_420_br"], rd_after_va, w0_init=0)[0] == 5
    assert run_snippet(putback, sites["rd_420_br"], rd_after_va, w0_init=0)[0] == 0
    assert run_snippet(stock,   sites["rd_420_br"], rd_after_va, w0_init=1)[0] == 2
    assert run_snippet(applied, sites["rd_420_br"], rd_after_va, w0_init=1)[0] == 7
    assert run_snippet(putback, sites["rd_420_br"], rd_after_va, w0_init=1)[0] == 2
    # Shared jump-table entry must still emit VPC 2 even when applied
    assert run_snippet(applied, 0x2e6edec, rd_after_va, w0_init=0)[0] == 2

    # Status / remaining-time path: convert2MovieMainParams (must also set w23 = w26!)
    for img, want420, want422 in ((stock, 0, 2), (applied, 5, 7), (putback, 0, 2)):
        _, vpc420, w23_420 = run_snippet(img, sites["s_420_mov"], s_join_va, w23_src_init=3)
        _, vpc422, w23_422 = run_snippet(img, sites["s_422_mov"], s_join_va, w23_src_init=4)
        assert vpc420 == want420 and w23_420 == 3
        assert vpc422 == want422 and w23_422 == 4


@pytest.mark.skipif(LIBMPR_PATH is None or not LIBMPR_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_libmpr_rate_check_table_snapshot():
    """Verify RateCheck::Normal_HEVC_Long_4K behavior on NTSC 29.97p (fps_cls=1) vs 24p (3)."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_X30
    from elftools.elf.elffile import ELFFile

    rate_va = 0x10359c
    with open(LIBMPR_PATH, "rb") as f:
        ef = ELFFile(f)
        segs = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mapped = set()
        for s in segs:
            lo = s["p_vaddr"] & ~0xfff
            hi = (s["p_vaddr"] + s["p_memsz"] + 0xfff) & ~0xfff
            for pg in range(lo, hi, 0x1000):
                if pg not in mapped:
                    uc.mem_map(pg, 0x1000)
                    mapped.add(pg)
            f.seek(s["p_offset"])
            uc.mem_write(s["p_vaddr"], f.read(s["p_filesz"]))
        for sec in ef.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 1027:  # R_AARCH64_RELATIVE
                        uc.mem_write(rel["r_offset"], struct.pack("<Q", rel["r_addend"]))

    param = 0x70000000
    ret_addr = 0x70002000
    uc.mem_map(param, 0x4000)
    uc.mem_write(ret_addr, struct.pack("<I", 0xd503201f))

    def query(vq, fps_code, is_422):
        uc.mem_write(param + 0x174, struct.pack("<I", vq))
        uc.mem_write(param + 0x178, struct.pack("<I", fps_code))
        uc.mem_write(param + 0x196, bytes([is_422]))
        uc.reg_write(UC_ARM64_REG_X0, param)
        uc.reg_write(UC_ARM64_REG_SP, param + 0x3800)
        uc.reg_write(UC_ARM64_REG_X30, ret_addr)
        uc.emu_start(rate_va, ret_addr)
        return uc.reg_read(UC_ARM64_REG_X0)

    # 24p (fps_code=0 -> fps_cls=3) 140M (vq=14) has rows: 4:2:0 -> 1, 4:2:2 -> 2
    assert query(14, 0, 0) == 1
    assert query(14, 0, 1) == 2
    # NTSC 29.97p (fps_code=4/6 -> fps_cls=1) has no row in Normal_HEVC_Long_4K -> returns 0
    assert query(14, 4, 0) == 0
    assert query(14, 4, 1) == 0
    assert query(14, 6, 0) == 0
    assert query(14, 6, 1) == 0

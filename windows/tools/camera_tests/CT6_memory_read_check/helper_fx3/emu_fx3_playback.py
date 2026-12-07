"""Offline Unicorn ARM64 emulation of the FX3 / FX3A playback libraries (P29 apply, P30 put back:
readcheck.c levels 29 and 30 with avdec32_fx3_v2, 7 code pages + 1 data page) plus direct ARM64
emulation of imola_dec_state::get_aspect_ratio (0x23fbcc) on the P29-patched page 0x23f000.

Usage:
  python3 -B emu_fx3_playback.py

Self-contained: extracts the 7 reference code pages directly from helper/expected_ad_avdec32_fx3_v2.h
so the full ELF emulation runs offline without needing an extracted av-cam.bin on disk. If an
extracted av-cam.bin / cpapp-b.bin is available (via FX3_AVCAM_PATH / FX3_CPAPP_PATH or default paths),
full binary SHA-256 and ARMv7-Thumb cpapp-b layout checks are run as well.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_MODE_THUMB
from unicorn import arm64_const as R
from unicorn import arm_const as A

HERE = Path(__file__).resolve().parent
CT6 = HERE.parent
REPO_ROOT = HERE.parents[4]
DESIGNS = HERE.parents[2] / "modding/designs"
HELPER = CT6 / "helper"

KVA = 0xFFFFFFC001000000
AVCAM_PHYS = 0x401000000
ALIGN = 0x200000
PAGE = 0x1000
ELF_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x40000
MAP_BASE = 0x60000000
DATA_VA = 0x78000000
SENTINEL = 0x5FFF0000
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"
PIPT, VIPT, AIVIVT, VPIPT = 0x8444C004, 0x84448004, 0x84444004, 0x84440004
MASK64 = (1 << 64) - 1
ALLOWED_SYSCALLS = {56, 57, 61, 63, 64, 67, 175, 215, 222}


def design():
    return json.loads((DESIGNS / "avdec32_fx3_v2.json").read_text(encoding="utf8"))


def design_v1():
    return json.loads((DESIGNS / "avdec32_fx3_v1.json").read_text(encoding="utf8"))


def parse_header_pages(header_path: Path, expected_npages: int) -> list[bytes]:
    text = header_path.read_text(encoding="utf8")
    m = re.search(r"ad_code_files\[AD_NPAGES\]\[4096\]\s*=\s*\{(.*)\};\s*$", text, re.S)
    assert m, "ad_code_files array not found in header"
    blocks = re.findall(r"\{([^{}]+)\}", m.group(1))
    assert len(blocks) == expected_npages, f"expected {expected_npages} pages, found {len(blocks)}"
    pages = []
    for blk in blocks:
        vals = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", blk)]
        assert len(vals) == 4096
        pages.append(bytes(vals))
    return pages


def build_synthetic_avcam(d: dict, header_path: Path) -> bytearray:
    """Build a sparse-compatible bytearray covering all code pages and the data page."""
    code_pages = [int(p, 16) for p in d["code_pages"]]
    data_page = int(d["data_page"], 16)
    size = max(max(code_pages), data_page) + 0x2000
    buf = bytearray([0x5A]) * size
    page_blobs = parse_header_pages(header_path, len(code_pages))
    for p, blob in zip(code_pages, page_blobs):
        buf[p : p + PAGE] = blob
    for s in d["data_sites"]:
        off = int(s["file_off"], 16)
        b = bytes.fromhex(s["old"])
        buf[off : off + len(b)] = b
    for g in d["data_guards"]:
        off = int(g["file_off"], 16)
        b = bytes.fromhex(g["bytes"])
        buf[off : off + len(b)] = b
    return buf


def system_instructions(lib: bytes):
    """(address in emulator, kind, register) of every system-class instruction in executable segments."""
    phoff = struct.unpack_from("<Q", lib, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", lib, 0x36)
    out = []
    for i in range(phnum):
        ptype, flags, off, vaddr, _pa, filesz, _ms, _al = struct.unpack_from("<IIQQQQQQ", lib, phoff + i * phentsize)
        if ptype != 1 or not (flags & 1):
            continue
        for k in range(0, filesz - 3, 4):
            w = struct.unpack_from("<I", lib, off + k)[0]
            if (w & 0xFFC00000) != 0xD5000000 or w == 0xD503201F:
                continue
            a = ELF_BASE + vaddr + k
            if (w & 0xFFFFFFE0) == 0xD50B7B20:
                out.append((a, "dc", w & 31))
            elif (w & 0xFFFFFFE0) == 0xD50B7520:
                out.append((a, "ic", w & 31))
            elif w == 0xD5033B9F:
                out.append((a, "dsb", None))
            elif w == 0xD5033FDF:
                out.append((a, "isb", None))
            elif (w & 0xFFFFFFE0) == 0xD53B0020:
                out.append((a, "ctr", w & 31))
            else:
                out.append((a, f"other {w:08x}", None))
    return out


class MultiPagePRun:
    """Self-contained Unicorn ARM64 ELF runner for readcheck.c multi-page levels 29 & 30."""

    def __init__(self, lib: bytes, av: bytes, ctr: int = PIPT, res_cursor: int = MAP_BASE + 0x5000,
                 stale=(), kview_fail: bool = False, deny_res_at: int = -1, deny_fixed: bool = False, deny_data: bool = False):
        self.lib = lib
        self.av = bytearray(av)
        self.av0 = bytes(av)
        self.ctr = ctr
        self.res_cursor = res_cursor
        self.stale = {AVCAM_PHYS + o for o in stale}
        self.kview_fail = kview_fail
        self.deny_res_at = deny_res_at
        self.deny_fixed = deny_fixed
        self.deny_data = deny_data

        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.bad = None
        self.events = []
        self.calls = []
        self.writes = {}
        self.fds = {}
        self.next_fd = 10
        self.res_list = []       # list of (base, length)
        self.res_count = 0
        self.pieces = {}         # va -> (length, phys)
        self.code_vas = {}       # avcam_page_off -> va
        self.devmem_opened = False
        self.files = {
            "/proc/version": b"Linux version 4.9.0-fx3\n",
            "/proc/cmdline": b"console=ttyS0\n",
            "/proc/cpuinfo": b"processor\t: 0\nCPU implementer\t: 0x41\nCPU part\t: 0xd04\n\n",
            "/dev/mem": b"",
        }
        self.dirs = {"/tmp_wbshd", "/sys/module/liro/parameters", "/proc/driver/pcie"}
        self.init_fn = self._load_elf()

        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(SENTINEL, PAGE)
        self.uc.mem_write(SENTINEL, struct.pack("<I", 0xD503201F))

        for a, kind, rt in system_instructions(lib):
            self.uc.hook_add(UC_HOOK_CODE, self.on_sysins, user_data=(kind, rt), begin=a, end=a)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.on_mem_write, begin=MAP_BASE, end=DATA_VA + 0x100000)
        self.uc.hook_add(UC_HOOK_INTR, self.on_svc)

    def _load_elf(self) -> int:
        b = self.lib
        phoff = struct.unpack_from("<Q", b, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", b, 0x36)
        max_end = 0
        dyn_info = {}
        for i in range(phnum):
            pt, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", b, phoff + i * phentsize)
            if pt == 1:
                max_end = max(max_end, va + msz)
            elif pt == 2:
                for doff in range(off, off + fsz, 16):
                    tag, val = struct.unpack_from("<QQ", b, doff)
                    if tag == 0:
                        break
                    dyn_info[tag] = val
        map_sz = (max_end + PAGE - 1) & ~(PAGE - 1)
        self.uc.mem_map(ELF_BASE, map_sz)
        for i in range(phnum):
            pt, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", b, phoff + i * phentsize)
            if pt == 1 and fsz:
                self.uc.mem_write(ELF_BASE + va, b[off : off + fsz])
        # Apply R_AARCH64_RELATIVE relocations
        if 7 in dyn_info and 8 in dyn_info:
            rela_va, rela_sz = dyn_info[7], dyn_info[8]
            for off in range(0, rela_sz, 24):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", self.uc.mem_read(ELF_BASE + rela_va + off, 24))
                r_type = r_info & 0xFFFFFFFF
                assert r_type == 1027, f"unsupported reloc type {r_type}"
                self.uc.mem_write(ELF_BASE + r_off, struct.pack("<Q", (ELF_BASE + r_addend) & MASK64))
        assert 25 in dyn_info and dyn_info.get(27, 0) == 8, "expected single DT_INIT_ARRAY constructor"
        init_ptr = struct.unpack("<Q", self.uc.mem_read(ELF_BASE + dyn_info[25], 8))[0]
        return init_ptr

    def cstr(self, addr: int) -> str:
        raw = bytes(self.uc.mem_read(addr, 256))
        return raw.split(b"\x00", 1)[0].decode("utf8", "replace")

    def piece(self, va: int):
        for base, (length, phys) in self.pieces.items():
            if base <= va < base + length:
                return base, length, phys
        return None

    def phys_read(self, phys: int, n: int) -> bytes:
        out = bytearray(self.av[phys - AVCAM_PHYS : phys - AVCAM_PHYS + n])
        for base, (length, p0) in self.pieces.items():
            lo, hi = max(p0, phys), min(p0 + length, phys + n)
            if lo < hi:
                out[lo - phys : hi - phys] = self.uc.mem_read(base + lo - p0, hi - lo)
        return bytes(out)

    def unmap_piece(self, base: int):
        length, phys = self.pieces.pop(base)
        self.av[phys - AVCAM_PHYS : phys - AVCAM_PHYS + length] = self.uc.mem_read(base, length)

    def on_sysins(self, uc, address, size, ud):
        kind, rt = ud
        if kind in ("dc", "ic"):
            self.events.append((kind, uc.reg_read(getattr(R, f"UC_ARM64_REG_X{rt}"))))
            uc.reg_write(R.UC_ARM64_REG_PC, address + 4)
        elif kind in ("dsb", "isb"):
            self.events.append((kind,))
            uc.reg_write(R.UC_ARM64_REG_PC, address + 4)
        elif kind == "ctr":
            self.events.append(("ctr",))
            uc.reg_write(getattr(R, f"UC_ARM64_REG_X{rt}"), self.ctr)
            uc.reg_write(R.UC_ARM64_REG_PC, address + 4)
        else:
            self.bad = f"unexpected system instruction: {kind}"
            uc.emu_stop()

    def on_mem_write(self, uc, access, addr, size, value, _):
        p = self.piece(addr)
        if p:
            self.events.append(("w", p[2] + addr - p[0] - AVCAM_PHYS, size, value & MASK64, addr))

    def on_svc(self, uc, intno, _):
        if intno != 2:
            self.bad = f"unexpected interrupt {intno}"
            uc.emu_stop()
            return
        x = lambda n: uc.reg_read(getattr(R, f"UC_ARM64_REG_X{n}"))
        nr = x(8)
        if nr not in ALLOWED_SYSCALLS:
            self.bad = f"disallowed syscall {nr}"
            uc.emu_stop()
            return
        ret = -38
        if nr == 175:  # geteuid
            ret = 0
        elif nr == 56:  # openat
            path = self.cstr(x(1))
            flags = x(2) & 0xFFFFFFFF
            self.calls.append(("openat", path, hex(flags)))
            if path == RESULT_PATH:
                self.writes[path] = bytearray()
                self.fds[self.next_fd] = ("W", path, 0)
                ret, self.next_fd = self.next_fd, self.next_fd + 1
            elif path == "/dev/mem":
                if flags != 2:
                    self.bad = f"/dev/mem opened with unexpected flags {flags:#x}"
                    ret = -22
                else:
                    self.devmem_opened = True
                    self.fds[self.next_fd] = ("M", path, 0)
                    ret, self.next_fd = self.next_fd, self.next_fd + 1
            elif path in self.files:
                self.fds[self.next_fd] = ("R", path, 0)
                ret, self.next_fd = self.next_fd, self.next_fd + 1
            elif path in self.dirs:
                self.fds[self.next_fd] = ("D", path, 0)
                ret, self.next_fd = self.next_fd, self.next_fd + 1
            else:
                ret = -2
        elif nr == 57:  # close
            fd = x(0)
            self.fds.pop(fd, None)
            ret = 0
        elif nr == 61:  # getdents64
            ret = 0
        elif nr == 63:  # read
            fd, buf, cnt = x(0), x(1), x(2)
            ent = self.fds.get(fd)
            if not ent or ent[0] != "R":
                ret = -9
            else:
                data = self.files[ent[1]]
                pos = ent[2]
                chunk = data[pos : pos + cnt]
                if chunk:
                    uc.mem_write(buf, chunk)
                self.fds[fd] = ("R", ent[1], pos + len(chunk))
                ret = len(chunk)
        elif nr == 64:  # write
            fd, buf, cnt = x(0), x(1), x(2)
            ent = self.fds.get(fd)
            if not ent or ent[0] != "W":
                self.bad = f"write on unexpected fd {fd}"
                ret = -9
            else:
                self.writes[ent[1]].extend(uc.mem_read(buf, cnt))
                ret = cnt
        elif nr == 67:  # pread64
            fd, buf, n, off = x(0), x(1), x(2), x(3)
            ent = self.fds.get(fd)
            if not ent or ent[0] != "M":
                self.bad = "pread64 on non-/dev/mem fd"
                ret = -9
            elif self.kview_fail:
                ret = -14
            elif not (AVCAM_PHYS <= off and off + n <= AVCAM_PHYS + len(self.av)):
                self.bad = f"pread64 outside av-cam.bin: {off:#x}"
                ret = -14
            else:
                data = bytearray(self.phys_read(off, n))
                for k in range(n):
                    if off + k in self.stale:
                        data[k] = self.av0[off + k - AVCAM_PHYS]
                uc.mem_write(buf, bytes(data))
                ret = n
        elif nr == 222:  # mmap
            addr, length, prot, flags, fd, off = x(0), x(1), x(2), x(3), x(4), x(5)
            ent = self.fds.get(fd)
            devmem = bool(ent) and ent[0] == "M"
            if addr == 0 and prot == 0 and flags == 0x22 and fd == MASK64 and off == 0 and length == ALIGN + PAGE:
                if self.res_count == self.deny_res_at:
                    ret = -12
                else:
                    base = self.res_cursor
                    self.res_cursor += ALIGN + 0x10000
                    uc.mem_map(base, length, 0)
                    self.res_list.append((base, length))
                    self.res_count += 1
                    ret = base
            elif prot == 3 and flags == 0x11 and devmem and length == PAGE and not (addr & 0xFFF):
                owner = next((r for r in self.res_list if r[0] <= addr and addr + PAGE <= r[0] + r[1]), None)
                if owner is None:
                    self.bad = f"MAP_FIXED outside reservation: {addr:#x}"
                    ret = -22
                elif self.deny_fixed:
                    ret = -22
                else:
                    uc.mem_unmap(addr, PAGE)
                    uc.mem_map(addr, PAGE, 3)
                    uc.mem_write(addr, self.phys_read(off, PAGE))
                    self.pieces[addr] = (PAGE, off)
                    self.code_vas[off - AVCAM_PHYS] = addr
                    ret = addr
            elif addr == 0 and prot == 3 and flags == 1 and devmem and length == PAGE and not (off & 0xFFF):
                if self.deny_data:
                    ret = -1
                else:
                    uc.mem_map(DATA_VA, PAGE, 3)
                    uc.mem_write(DATA_VA, self.phys_read(off, PAGE))
                    self.pieces[DATA_VA] = (PAGE, off)
                    ret = DATA_VA
            else:
                self.bad = f"unexpected mmap: addr={addr:#x} len={length:#x} prot={prot} flags={flags:#x}"
                ret = -22
        elif nr == 215:  # munmap
            addr, length = x(0), x(1)
            if addr in self.pieces and self.pieces[addr][0] == length and addr == DATA_VA:
                self.unmap_piece(addr)
                uc.mem_unmap(addr, length)
                ret = 0
            elif (addr, length) in self.res_list:
                self.res_list.remove((addr, length))
                for b in [b for b in list(self.pieces) if addr <= b < addr + length]:
                    self.unmap_piece(b)
                uc.mem_unmap(addr, length)
                ret = 0
            else:
                self.bad = f"unexpected munmap {addr:#x} {length:#x}"
                ret = -22
        uc.reg_write(R.UC_ARM64_REG_X0, ret & MASK64)

    def go(self):
        self.uc.reg_write(R.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        self.uc.reg_write(R.UC_ARM64_REG_LR, SENTINEL)
        self.uc.emu_start(self.init_fn, SENTINEL, count=2_000_000)
        for b in list(self.pieces):
            self.unmap_piece(b)
        return self


def emu_get_aspect_ratio_page(page_23f000: bytes, w: int, h: int) -> tuple[int, bool]:
    """Execute real ARM64 imola_dec_state::get_aspect_ratio (0x23fbcc) directly on page 0x23f000."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for addr in (0x23F000, 0x27D000, 0x43F000, 0x442000, 0x1000000, 0x1010000):
        mu.mem_map(addr, PAGE)
    mu.mem_write(0x23F000, page_23f000)
    ret_insn = struct.pack("<I", 0xD65F03C0)
    mu.mem_write(0x27D528, ret_insn)
    mu.mem_write(0x27D568, ret_insn)
    mu.mem_write(0x1000000, struct.pack("<Q", 0x1000100))
    mu.mem_write(0x1000100, struct.pack("<I", 0x1234))

    logged = {"called": False}
    def on_log(uc, address, size, _):
        logged["called"] = True
    mu.hook_add(UC_HOOK_CODE, on_log, begin=0x27D568, end=0x27D56C)

    mu.reg_write(R.UC_ARM64_REG_SP, 0x1010E00)
    mu.reg_write(R.UC_ARM64_REG_X0, 0x1000000)
    mu.reg_write(R.UC_ARM64_REG_W1, w)
    mu.reg_write(R.UC_ARM64_REG_W2, h)
    mu.reg_write(R.UC_ARM64_REG_LR, 0x23F000)
    mu.emu_start(0x23FBCC, 0x23F000, count=500)
    assert mu.reg_read(R.UC_ARM64_REG_PC) == 0x23F000
    return mu.reg_read(R.UC_ARM64_REG_W0) & 0xFF, logged["called"]


def emu_cpapp_layout(cp_bytes: bytes, s16_json: dict | None, panel_w: int, panel_h: int, panel_code: int, pic_aspect: int):
    """Execute real ARMv7-Thumb cpapp-b.bin fit_mode (0x1df458) -> pic_ratio (0x1df794)."""
    CP_BASE = 0x108000
    img = bytearray(cp_bytes)
    if s16_json is not None:
        for s in s16_json["sites"]:
            a = int(s["ram_address"], 16)
            assert img[a - CP_BASE : a - CP_BASE + 4] == bytes.fromhex(s["old"])
            img[a - CP_BASE : a - CP_BASE + 4] = bytes.fromhex(s["new"])
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(0x1DF000, 0x2000)
    mu.mem_write(0x1DF000, bytes(img[0x1DF000 - CP_BASE : 0x1E1000 - CP_BASE]))
    mu.mem_map(0x2000000, 0x10000)
    sentinel = 0x200F000
    mu.mem_write(sentinel, b"\x70\x47")

    # fit_mode(panel_code, pic_aspect)
    mu.reg_write(A.UC_ARM_REG_SP, 0x2004000)
    mu.reg_write(A.UC_ARM_REG_LR, sentinel | 1)
    mu.reg_write(A.UC_ARM_REG_R0, panel_code)
    mu.reg_write(A.UC_ARM_REG_R1, pic_aspect)
    mu.emu_start(0x1DF458 | 1, sentinel, count=200)
    fit = mu.reg_read(A.UC_ARM_REG_R0)

    # pic_ratio(sender, panel_w|(panel_h<<16), panel_code, pic_aspect, fit, out_ptr)
    out_ptr = 0x2005000
    mu.mem_write(out_ptr, b"\xee" * 8)
    mu.mem_write(0x2004000, struct.pack("<II", fit, out_ptr))
    mu.reg_write(A.UC_ARM_REG_SP, 0x2004000)
    mu.reg_write(A.UC_ARM_REG_LR, sentinel | 1)
    mu.reg_write(A.UC_ARM_REG_R0, 0x2006000)
    mu.reg_write(A.UC_ARM_REG_R1, (panel_h << 16) | panel_w)
    mu.reg_write(A.UC_ARM_REG_R2, panel_code)
    mu.reg_write(A.UC_ARM_REG_R3, pic_aspect)
    mu.emu_start(0x1DF794 | 1, sentinel, count=500)
    rect = struct.unpack("<HHHH", mu.mem_read(out_ptr, 8))
    return fit, rect


def sync_runs_for_page(events, va: int, offs: list[int]):
    vas = [va + (o - (o & ~0xFFF)) for o in offs]
    pat = [("dc", v) for v in vas] + [("dsb",)] + [("ic", v) for v in vas] + [("dsb",), ("isb",)]
    return [i for i in range(len(events) - len(pat) + 1) if events[i : i + len(pat)] == pat]


def cases(ok):
    d = design()
    d_v1 = design_v1()
    hdr = HELPER / "expected_ad_avdec32_fx3_v2.h"
    code_pages = [int(p, 16) for p in d["code_pages"]]
    code = [(int(s["file_off"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in d["code_sites"]]
    data = [(int(s["file_off"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in d["data_sites"]]
    guards = [(int(g["file_off"], 16), bytes.fromhex(g["bytes"])) for g in d["data_guards"]]
    lib = {L: (HERE / f"libJit_fx3_P{L}.so").read_bytes() for L in (29, 30)}
    code_offs = {o for o, _, _ in code}
    data_offs = {o for o, _, _ in data}

    av = bytes(build_synthetic_avcam(d, hdr))
    def put(blob: bytes, sites, which: int) -> bytes:
        b = bytearray(blob)
        for o, old, new in sites:
            b[o : o + 4] = new if which else old
        return bytes(b)

    av_all = put(put(av, code, 1), data, 1)
    v1_code = [(int(s["file_off"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in d_v1["code_sites"]]
    av_v1 = put(put(av, v1_code, 1), data, 1)

    def run(L: int, mem: bytes, **kw):
        r = MultiPagePRun(lib[L], mem, **kw).go()
        return r, bytes(r.writes.get(RESULT_PATH, b"")).decode("utf8", "replace")

    def stores(r):
        return [e for e in r.events if e[0] == "w"]

    def shape_ok(r):
        return (
            all(e[2] == 4 and not (e[1] & 3) and e[1] in (code_offs | data_offs) for e in stores(r))
            and set(r.code_vas.keys()) == set(code_pages)
            and all((r.code_vas[p] - (KVA + p)) % ALIGN == 0 for p in code_pages)
            and not r.pieces
            and not r.res_list
        )

    # 1. System-instruction allowlist
    kinds29 = sorted({k for _, k, _ in system_instructions(lib[29])})
    kinds30 = sorted({k for _, k, _ in system_instructions(lib[30])})
    ok(kinds29 == ["ctr", "dc", "dsb", "ic", "isb"] and kinds30 == kinds29,
       f"P29 and P30 contain only allowed system instructions ({', '.join(kinds29)})")

    # 2. Stock -> P29 apply (PIPT and VIPT)
    r, t = run(29, av, ctr=PIPT)
    sw = stores(r)
    cw_idx = [i for i, e in enumerate(r.events) if e[0] == "w" and e[1] in code_offs]
    dw_idx = [i for i, e in enumerate(r.events) if e[0] == "w" and e[1] in data_offs]
    probes_ok = all(
        any(idx < cw_idx[0] for idx in sync_runs_for_page(r.events, r.code_vas[p], sorted(o for o in code_offs if (o & ~0xFFF) == p)))
        for p in code_pages
    )
    post_sync_ok = all(
        any(idx > max(i for i in cw_idx if (r.events[i][1] & ~0xFFF) == p) and idx < dw_idx[0]
            for idx in sync_runs_for_page(r.events, r.code_vas[p], sorted(o for o in code_offs if (o & ~0xFFF) == p)))
        for p in code_pages
    )
    ok(not r.bad and bytes(r.av) == av_all and "DONE: every site holds the target bytes (apply)" in t
       and "all 7 code pages + data guards" in t and "probe passed on all 7 code pages" in t
       and len(sw) == 15 and shape_ok(r) and max(cw_idx) < min(dw_idx) and probes_ok and post_sync_ok,
       f"P29 on stock (PIPT): 14 code words (7 pages, 2 MB aligned) + 1 data word written in order with cache probes & syncs")

    r, t = run(29, av, ctr=VIPT)
    ok(not r.bad and bytes(r.av) == av_all and ": VIPT" in t and "DONE: every site holds the target bytes (apply)" in t and shape_ok(r),
       "P29 with CTR_EL0=0x84448004 (VIPT, physical FX3/FX3A): applies cleanly")

    for name, ctr in (("AIVIVT", AIVIVT), ("VPIPT", VPIPT)):
        r, t = run(29, av, ctr=ctr)
        ok(not r.bad and bytes(r.av) == av and not stores(r) and not r.devmem_opened and "unsupported icache" in t,
           f"P29 with CTR_EL0={name}: refused before opening /dev/mem")

    # 3. Idempotency & v1->v2 upgrade
    r, t = run(29, av_all, ctr=VIPT)
    ok(not r.bad and bytes(r.av) == av_all and not stores(r) and "NOTHING TO DO" in t,
       "P29 re-run on already-patched av-cam.bin: NOTHING TO DO, 0 stores")

    r, t = run(29, av_v1, ctr=VIPT)
    sw_up = [e[1] for e in stores(r)]
    ok(not r.bad and bytes(r.av) == av_all and sw_up == [0x23FBFC, 0x23FC0C, 0x23FC18]
       and "DONE: every site holds the target bytes (apply)" in t,
       "P29 upgrade from avdec32_fx3_v1: writes only the 3 new 0x23f000 get_aspect_ratio words")

    # 4. P30 put-back & idempotency
    r, t = run(30, av_all, ctr=VIPT)
    cw30 = [i for i, e in enumerate(r.events) if e[0] == "w" and e[1] in code_offs]
    dw30 = [i for i, e in enumerate(r.events) if e[0] == "w" and e[1] in data_offs]
    ok(not r.bad and bytes(r.av) == av and "DONE: every site holds the target bytes (put back)" in t
       and len(stores(r)) == 15 and shape_ok(r) and max(dw30) < min(cw30),
       "P30 put-back: restores data first then all 14 code words across 7 pages, exact stock byte-for-byte")

    r, t = run(30, av, ctr=VIPT)
    ok(not r.bad and bytes(r.av) == av and not stores(r) and "NOTHING TO DO" in t,
       "P30 on stock: NOTHING TO DO, 0 stores")

    # 5. Guard & site refusals (0 stores)
    for p in code_pages:
        bad = bytearray(av)
        bad[p] ^= 1
        r, t = run(29, bytes(bad), ctr=VIPT)
        ok(not r.bad and bytes(r.av) == bytes(bad) and not stores(r) and "is not as in the file" in t and not r.pieces and not r.res_list,
           f"P29 refuses 1-bit flip on code page {p:#x} (0 stores)")

    bad = bytearray(av)
    bad[0x23FBFC : 0x23FC00] = b"\x1f\x20\x03\xd5"
    r, t = run(29, bytes(bad), ctr=VIPT)
    ok(not r.bad and bytes(r.av) == bytes(bad) and not stores(r) and "holds neither set of bytes" in t,
       "P29 refuses unexpected instruction at 0x23fbfc (0 stores)")

    bad = bytearray(av)
    bad[guards[0][0]] ^= 1
    r, t = run(29, bytes(bad), ctr=VIPT)
    ok(not r.bad and bytes(r.av) == bytes(bad) and not stores(r) and "guard mismatch" in t,
       "P29 refuses corrupted data guard (0 stores)")

    # 6. Stale kernel view write failure -> full undo
    r, t = run(29, av, ctr=VIPT, stale=[0x23FC18])
    ok(not r.bad and bytes(r.av) == av and "NOT DONE: a write failed; every touched site was put back" in t
       and not r.pieces and not r.res_list,
       "P29 stale kernel view at 0x23fc18: rolls back all touched sites to exact stock")

    # 7. Direct ARM64 execution of get_aspect_ratio (0x23fbcc) on stock vs P29-patched page 0x23f000
    stock_23f = av[0x23F000 : 0x240000]
    patched_23f = av_all[0x23F000 : 0x240000]
    aspect_cases = [
        (3840, 2560, (6, True),  (1, False)),
        (3840, 2160, (2, False), (2, False)),
        (4096, 2160, (5, False), (5, False)),
        (1920, 1080, (2, False), (2, False)),
        (1440, 1080, (2, False), (2, False)),
        (2048, 1080, (5, False), (5, False)),
        (1280, 720,  (2, False), (2, False)),
        (640,  480,  (0, False), (0, False)),
        (7680, 4320, (2, False), (6, True)),
    ]
    for w, h, exp_s, exp_p in aspect_cases:
        got_s = emu_get_aspect_ratio_page(stock_23f, w, h)
        got_p = emu_get_aspect_ratio_page(patched_23f, w, h)
        ok(got_s == exp_s and got_p == exp_p,
           f"get_aspect_ratio({w}x{h}): stock {got_s} -> avdec32_fx3_v2 {got_p}")

    # Intermediate single-store safety for 0x23f000 sites
    sites_23f = [(o, n) for o, _, n in code if (o & ~0xFFF) == 0x23F000]
    exp_apply = [(6, True), (6, True), (2, False), (1, False)]
    inter_ok = True
    for k in range(4):
        pg = bytearray(stock_23f)
        for o, n in sites_23f[:k]:
            pg[o - 0x23F000 : o - 0x23F000 + 4] = n
        if emu_get_aspect_ratio_page(bytes(pg), 3840, 2560) != exp_apply[k]:
            inter_ok = False
        if emu_get_aspect_ratio_page(bytes(pg), 3840, 2160) != (2, False):
            inter_ok = False
    ok(inter_ok, "get_aspect_ratio single-store intermediate states safe for 3840x2560 and 3840x2160")

    # 8. Optional real firmware checks if unpacked locally (env vars or standard work/extracted layout)
    av_env = os.environ.get("FX3_AVCAM_PATH")
    cp_env = os.environ.get("FX3_CPAPP_PATH")
    av_path = Path(av_env) if av_env else (HERE.parents[2] / "work/extracted/fx3_702/0700_part_image/dev/nflasha3/av-cam.bin")
    cp_path = Path(cp_env) if cp_env else (HERE.parents[2] / "work/extracted/fx3_702/0700_part_image/dev/nflasha8/cpapp-b.bin")
    if av_path.is_file():
        av_real = av_path.read_bytes()
        ok(hashlib.sha256(av_real).hexdigest() == d["artifact_sha256"],
           "real av-cam.bin SHA-256 matches avdec32_fx3_v2.json")
        ok(all(av_real[p : p + PAGE] == av[p : p + PAGE] for p in code_pages),
           "all 7 embedded header code pages match real av-cam.bin byte-for-byte")
    if cp_path.is_file():
        cp_real = cp_path.read_bytes()
        s16 = json.loads((DESIGNS / "lcd32dsq_fx3_v1.json").read_text(encoding="utf8"))
        # Verify aspect=1 (3:2) renders true 3:2 both with and without S16
        for tag, s16_cfg in (("stock cpapp-b", None), ("S16 applied", s16)):
            ok(emu_cpapp_layout(cp_real, s16_cfg, 800, 600, 0, 1) == (3, (0, 33, 800, 534)), f"FX3 800x600 3:2 playback ({tag})")
            ok(emu_cpapp_layout(cp_real, s16_cfg, 1024, 768, 0, 1) == (3, (0, 42, 1024, 684)), f"FX3A 1024x768 3:2 playback ({tag})")
            ok(emu_cpapp_layout(cp_real, s16_cfg, 720, 480, 1, 1) == (0, (0, 0, 720, 480)), f"3:2 720x480 3:2 playback ({tag})")
            ok(emu_cpapp_layout(cp_real, s16_cfg, 1920, 1080, 2, 1) == (2, (150, 0, 1620, 1080)), f"HDMI 1920x1080 3:2 playback ({tag})")


def main():
    fail = []
    def ok(cond, text):
        print(("PASS  " if cond else "FAIL  ") + text)
        if not cond:
            fail.append(text)
    cases(ok)
    print("ALL PASS" if not fail else f"FAILED: {len(fail)}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())

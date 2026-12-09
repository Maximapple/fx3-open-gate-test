"""Offline tests and Unicorn emulation for ddxbase_fx3_v1 (FX3 7.02 open-gate dead/hot-pixel fix).

Always runs (no firmware files required):
  - Design JSONs, generated C headers, SHA-256 library pins, ELF DT_NEEDED checks
  - fx3_run / fx3_apply / desktop/kit_options.json / launcher wiring and one-session dry-run/selftest
  - Full AArch64 Unicorn emulation of all 5 compiled .so binaries (b15, a16, b16, b17, a17):
    read-only check, apply, idempotency, putback, guard/site refusals, and readback-failure rollbacks

Runs additionally when FX3 7.02 cpapp-b.bin is provided via FX3_CPAPP_B (or windows/work/extracted/...):
  - Full ARM32 Thumb-2 Unicorn end-to-end execution on real cpapp-b.bin (stock pass-through, bug repro,
    cave-only unreachable, patched open-gate 2848/2832 L+R exact BASE redirect, flips, still/crop pass-through,
    missing-BASE fallback, DDX disabled, and direct execution on the exact RAM patched by a16+b16 ELFs).
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DES = ROOT / "windows/tools/modding/designs"
HLP = CT6 / "helper"
HFX = CT6 / "helper_fx3"
BASE = 0x108000

sys.path.insert(0, str(CT6))
import fx3_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import fx3_run  # noqa: E402

try:
    from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_INTR
    from unicorn import arm_const as R32
    from unicorn import arm64_const as A64
    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False

try:
    import Cryptodome  # noqa: F401
    HAS_CRYPTO = True
except ImportError:
    try:
        import Crypto  # noqa: F401
        HAS_CRYPTO = True
    except ImportError:
        HAS_CRYPTO = False

FX3_THUMB_STUBS = {
    0x524324: "twai_flg",
    0x52362C: "set_flg",
    0x523ABC: "clr_flg",
    0x521F40: "tail_set_flg",
    0x6B6E9A: "dma_stop",
    0x2FF2CC: "log_start",
    0x6B70F4: "set_hw_origin",
    0x7950D8: "log_fast",
    0x24CC04: "fast_dma330",
    0x7951BA: "log_mismatch",
    0x6B70AC: "commit_sram",
    0x7951E2: "log_done",
    0x6B70DA: "hw_enable",
    0x9E6684: "printf",
}
FX3_FACTORY_PIXELS = [
    (400, 60), (3200, 80),
    (1000, 1408), (2000, 1408), (3000, 1408),
    (500, 2760), (3500, 2760),
]
FX3_USER_PIXELS = [
    (800, 120), (1200, 1600), (2800, 1600), (2900, 2780),
]


def _find_cpapp():
    candidates = []
    if os.environ.get("FX3_CPAPP_B"):
        candidates.append(Path(os.environ["FX3_CPAPP_B"]))
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/cpapp-b.bin")
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _elf_needed(so_path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    return [cstr(va2off(tags[5]) + n) for n in needed]


def _load_elf_arm64(so_path):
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
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def _run_check_elf(so_path, ram):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf_arm64(so_path)
    st = {"out": bytearray(), "dma_reads": [], "opens": [], "alloc": 0}
    X = lambda n: getattr(A64, "UC_ARM64_REG_X%d" % n)

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            assert d == 0, "READ-ONLY checker attempted DMA write!"
            assert dst == PHYS and n == 4096 and src % 4096 == 0 and src >= 0x100000
            chunk = bytearray(n)
            lo = max(src, BASE)
            hi = min(src + n, BASE + len(ram))
            if hi > lo:
                chunk[lo - src:hi - src] = ram[lo - BASE:hi - BASE]
            uc.mem_write(BUF, bytes(chunk))
            st["dma_reads"].append((src, n))
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            st["opens"].append((path, a2))
            if path == "/dev/mem":
                assert (a2 & 3) == 0, "checker must open /dev/mem O_RDONLY!"
                r = 4
            else:
                r = 3
        elif nr == 64:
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
            raise AssertionError("unexpected syscall %d" % nr)
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


def _run_write_elf(so_path, ram, fail_readback_after=None):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf_arm64(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next_read": False, "fds": {}}
    X = lambda n: getattr(A64, "UC_ARM64_REG_X%d" % n)

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and src >= BASE and src + n <= BASE + len(ram)
                data = bytearray(ram[src - BASE:src - BASE + n])
                if st["corrupt_next_read"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next_read"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                old_line = bytes(ram[dst - BASE:dst - BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                ram[dst - BASE:dst - BASE + 64] = new_line
                st["writes"].append((dst, diffs))
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    st["corrupt_next_read"] = True
            else:
                raise AssertionError("bad DMA dir %d" % d)
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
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
                chunk = buf[pos:pos + a2]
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
            raise AssertionError("unexpected syscall %d" % nr)
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


def _pack_ddx_list(pixels):
    grouped = {}
    for x, y in pixels:
        key = (y, x >> 2)
        grouped[key] = grouped.get(key, 0) | (1 << (x & 3))
    words = [((y & 0x3FFF) << 16) | ((x4 & 0xFFF) << 4) | (mask & 0xF) for (y, x4), mask in sorted(grouped.items())]
    words.append(0x3FFEFFE0)
    return struct.pack("<%dI" % len(words), *words)


def _unpack_ddx_sram(raw, x_off=0, y_off=0):
    pts = []
    for i in range(0, len(raw), 4):
        w = struct.unpack_from("<I", raw, i)[0]
        if w == 0 or w == 0x3FFEFFE0:
            break
        y = (w >> 16) & 0x3FFF
        x4 = (w >> 4) & 0xFFF
        for b in range(4):
            if w & (1 << b):
                pts.append(((x4 << 2) + b + x_off, y + y_off))
    return pts


def _build_backup_table(mu, tbl_va, pool_va, entries):
    mu.mem_write(tbl_va, b"\x00" * 0x20F0)
    mu.mem_write(tbl_va + 0x08, struct.pack("<I", pool_va))
    mu.mem_write(tbl_va + 0x10, struct.pack("<I", len(entries)))
    mu.mem_write(tbl_va + 0x14, struct.pack("<I", len(entries)))
    mu.mem_write(tbl_va + 0x20E8, struct.pack("<I", 0))
    cur_off = 0
    for idx, (img5, attr12, ddx) in enumerate(entries):
        mu.mem_write(tbl_va + 0x18 + idx * 8, img5 + b"\x00" + struct.pack("<H", idx))
        mu.mem_write(tbl_va + 0x978 + idx * 8, struct.pack("<II", cur_off, len(ddx)))
        mu.mem_write(tbl_va + 0x12D8 + idx * 12, attr12)
        mu.mem_write(pool_va + cur_off, ddx)
        cur_off += len(ddx)


def _run_thumb_ddx(fw_bytes, mode, rect_h, split_ch, include_base_factory=True, include_base_user=True,
                   flip_h=0, flip_v=0, ddx_disabled=False):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    fw_start = BASE & ~0xFFF
    fw_size = ((BASE - fw_start + len(fw_bytes) + 0xFFF) & ~0xFFF)
    mu.mem_map(fw_start, fw_size)
    mu.mem_write(BASE, fw_bytes)
    fw_end = fw_start + fw_size

    tbl_factory, tbl_user = 0x1237940, 0x1239A30
    enable_flag, disable_byte, gen_byte, sens_cfg_byte = 0x1237624, 0x146D029, 0x141A8AE, 0x19C12B0
    mapped = set()
    for a in (tbl_factory, tbl_user, enable_flag, disable_byte, gen_byte, sens_cfg_byte):
        pg = a & ~0xFFFF
        if pg >= fw_end and pg not in mapped:
            mu.mem_map(pg, 0x10000)
            mapped.add(pg)
        elif pg < fw_end:
            hi = ((a + 0x3000 + 0xFFFF) & ~0xFFFF)
            for p2 in range(fw_end, hi, 0x10000):
                if p2 not in mapped:
                    mu.mem_map(p2, 0x10000)
                    mapped.add(p2)
    for base_m, sz in ((0x20000000, 0x80000), (0xF3500000, 0x800000), (0xFF000000, 0x100000)):
        mu.mem_map(base_m, sz)

    mu.mem_write(enable_flag, struct.pack("<I", 0 if ddx_disabled else 1))
    mu.mem_write(disable_byte, b"\x00")
    mu.mem_write(gen_byte, b"\x07")
    mu.mem_write(sens_cfg_byte, b"\x01\x02")

    slices = {1: (0, 2408), 2: (1672, 2592)}
    stock_h, stock_y = 2408, 220
    still_mode, still_rect = 0xE011, (0, 0, 2152, 2848)
    crop_mode, crop_rect = 0x07E0, (49, 340, 2000, 1600)
    flip_bits = ((flip_v & 1) << 5) | ((flip_h & 1) << 6)
    attr_flip = ((flip_v & 1) << 2) | ((flip_h & 1) << 3)

    def crop_slice(pxs, x0, y0, w, h):
        return [(x - x0, y - y0) for (x, y) in pxs if x0 <= x < x0 + w and y0 <= y < y0 + h]

    def make_entries(pxs, include_base):
        ents = []
        for dm in (0x08C0, 0x0820):
            for dm_var in (dm, dm | 0x2000):
                ents.append((struct.pack("<IB", dm_var, 1 | flip_bits),
                             struct.pack("<BBHHHHBB", attr_flip, 0, 0, stock_y, 2408, stock_h, 1, 0),
                             _pack_ddx_list(crop_slice(pxs, 0, stock_y, 2408, stock_h))))
                ents.append((struct.pack("<IB", dm_var, 2 | flip_bits),
                             struct.pack("<BBHHHHBB", attr_flip, 0, 1672, stock_y, 2592, stock_h, 1, 0),
                             _pack_ddx_list(crop_slice(pxs, 1672, stock_y, 2592, stock_h))))
        sx, sy, sw, sh = still_rect
        ents.append((struct.pack("<IB", still_mode, 1 | flip_bits),
                     struct.pack("<BBHHHHBB", attr_flip, 0, sx, sy, sw, sh, 1, 0),
                     _pack_ddx_list(crop_slice(pxs, sx, sy, sw, sh))))
        cx, cy, cw, ch = crop_rect
        ents.append((struct.pack("<IB", crop_mode, 1 | flip_bits),
                     struct.pack("<BBHHHHBB", attr_flip, 0, cx, cy, cw, ch, 1, 0),
                     _pack_ddx_list(crop_slice(pxs, cx, cy, cw, ch))))
        if include_base:
            ents.append((struct.pack("<IB", 0x8000, 0x10 | flip_bits),
                         struct.pack("<BBHHHHBB", attr_flip | 0x02, 0, 0, 0, 0, 0, 1, 0),
                         _pack_ddx_list(pxs)))
        return ents

    _build_backup_table(mu, tbl_factory, 0x20040000, make_entries(FX3_FACTORY_PIXELS, include_base_factory))
    _build_backup_table(mu, tbl_user, 0x20050000, make_entries(FX3_USER_PIXELS, include_base_user))

    CTX, HW, SB = 0x20020000, 0x20020100, 0x20020200
    mu.mem_write(CTX, struct.pack("<I", 0xFFFF) + b"\x00" * 0x3C)
    mu.mem_write(HW + 4, struct.pack("<I", 0xF3500000 if split_ch == 1 else 0xF3510000))
    mu.mem_write(SB, struct.pack("<IIII", 1, 0, 1, 0))

    RET_SENTINEL, SP = 0x2001FFF0, 0x2001FE00
    DESC, RECT, IMG5 = SP + 0x18, SP + 0x0C, 0x20020300
    mu.mem_write(SP, b"\x00" * 0x80)
    mu.mem_write(SP + 0x3C, struct.pack(
        "<9I", 0x11111111, 0x22222222, 0x33333333, 0x44444444,
        0x55555555, 0x66666666, 0x77777777, 0x88888888, RET_SENTINEL | 1,
    ))
    if mode == still_mode:
        rect_x, rect_y, rect_w = still_rect[0], still_rect[1], still_rect[2]
        slice_y = rect_y
    elif mode == crop_mode:
        rect_x, rect_y, rect_w = crop_rect[0], crop_rect[1], crop_rect[2]
        slice_y = rect_y
    else:
        rect_x, rect_w = slices[split_ch]
        rect_y = stock_y if rect_h == stock_h else 0
        slice_y = 8 if rect_h == 2832 else rect_y
    mu.mem_write(RECT, struct.pack("<HHii", rect_h, rect_w, rect_y, rect_x))
    mu.mem_write(IMG5, struct.pack("<IB", mode, split_ch | flip_bits))

    trace = {"fast_dma_called": False, "mismatch_called": False, "hw_origin": None,
             "dma_lists": [], "sram_lens": [], "sram_offs": [], "cave_entered": False, "lookup_calls": 0}

    def hook_code(uc, addr, _sz, _):
        if addr == 0xACAF40:
            trace["cave_entered"] = True
        if addr == 0x796690:
            trace["lookup_calls"] += 1
        if addr == 0x796548:
            uc.reg_write(R32.UC_ARM_REG_PC, (0x796548 + 4) | 1)
            return
        if addr == 0x795864:
            uc.reg_write(R32.UC_ARM_REG_R0, CTX)
            uc.reg_write(R32.UC_ARM_REG_PC, uc.reg_read(R32.UC_ARM_REG_LR))
            return
        if addr in FX3_THUMB_STUBS:
            name = FX3_THUMB_STUBS[addr]
            if name == "twai_flg":
                uc.reg_write(R32.UC_ARM_REG_R0, 0)
            elif name == "set_hw_origin":
                trace["hw_origin"] = (uc.reg_read(R32.UC_ARM_REG_R2) << 2, uc.reg_read(R32.UC_ARM_REG_R1))
            elif name == "fast_dma330":
                trace["fast_dma_called"] = True
                p_arr, l_arr = uc.reg_read(R32.UC_ARM_REG_R1), uc.reg_read(R32.UC_ARM_REG_R2)
                for k in range(2):
                    ptr = struct.unpack("<I", uc.mem_read(p_arr + k * 4, 4))[0]
                    ln = struct.unpack("<I", uc.mem_read(l_arr + k * 4, 4))[0]
                    if ln > 0:
                        trace["dma_lists"].append(bytes(uc.mem_read(ptr, ln)))
            elif name == "commit_sram":
                trace["mismatch_called"] = True
                trace["sram_lens"] = list(struct.unpack("<II", uc.mem_read(uc.reg_read(R32.UC_ARM_REG_R2), 8)))
                trace["sram_offs"] = list(struct.unpack("<II", uc.mem_read(uc.reg_read(R32.UC_ARM_REG_R1), 8)))
            uc.reg_write(R32.UC_ARM_REG_PC, uc.reg_read(R32.UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.reg_write(R32.UC_ARM_REG_SP, SP)
    mu.reg_write(R32.UC_ARM_REG_R0, DESC)
    mu.reg_write(R32.UC_ARM_REG_R1, IMG5)
    mu.reg_write(R32.UC_ARM_REG_R2, SB)
    mu.reg_write(R32.UC_ARM_REG_R5, RECT)
    mu.reg_write(R32.UC_ARM_REG_R6, IMG5)
    mu.reg_write(R32.UC_ARM_REG_R7, SP + 0x58)
    mu.reg_write(R32.UC_ARM_REG_R8, HW)
    mu.reg_write(R32.UC_ARM_REG_R9, SB)
    mu.reg_write(R32.UC_ARM_REG_R11, DESC)
    mu.emu_start(0x79652E | 1, RET_SENTINEL, count=500000)

    assert mu.reg_read(R32.UC_ARM_REG_SP) == SP + 0x60
    assert (mu.reg_read(R32.UC_ARM_REG_R4), mu.reg_read(R32.UC_ARM_REG_R5),
            mu.reg_read(R32.UC_ARM_REG_R6), mu.reg_read(R32.UC_ARM_REG_R7)) == (0x55555555, 0x66666666, 0x77777777, 0x88888888)
    assert (mu.reg_read(R32.UC_ARM_REG_R8), mu.reg_read(R32.UC_ARM_REG_R9),
            mu.reg_read(R32.UC_ARM_REG_R10), mu.reg_read(R32.UC_ARM_REG_R11)) == (0x11111111, 0x22222222, 0x33333333, 0x44444444)

    corrected = []
    if trace["fast_dma_called"]:
        assert trace["hw_origin"] == (0, 0)
        for buf in trace["dma_lists"]:
            corrected.extend(_unpack_ddx_sram(buf, rect_x, slice_y))
    elif trace["mismatch_called"]:
        base_ok = include_base_factory or include_base_user
        live_patched = fw_bytes[0x79655C - BASE:0x79655C - BASE + 4] == bytes.fromhex("34f3f0bc")
        exp_hw_y = slice_y if (live_patched and base_ok and (mode & ~0x2000) in (0x08C0, 0x0820) and rect_h > 2408) else rect_y
        assert trace["hw_origin"] == (rect_x, exp_hw_y), f"hw_origin={trace['hw_origin']} expected {(rect_x, exp_hw_y)}"
        hw_ox, hw_oy = trace["hw_origin"]
        sram_base = 0xFF080000 if split_ch == 1 else 0xFF0B0000
        hw_base_off = 0 if split_ch == 1 else 0x30000
        for off, ln in zip(trace["sram_offs"], trace["sram_lens"]):
            if ln > 0:
                corrected.extend(_unpack_ddx_sram(bytes(mu.mem_read(sram_base + (off - hw_base_off), ln)), rect_x - hw_ox, slice_y - hw_oy))
    expected_all = [
        (x, y) for (x, y) in (FX3_FACTORY_PIXELS + FX3_USER_PIXELS)
        if rect_x <= x < rect_x + rect_w and slice_y <= y < slice_y + rect_h
    ]
    return trace, sorted(set(corrected)), sorted(set(expected_all))


class DdxBaseFx3Tests(unittest.TestCase):
    def test_designs_headers_and_libraries_are_consistent_and_pinned(self):
        full = json.loads((DES / "ddxbase_fx3_v1.json").read_text(encoding="utf-8"))
        cave = json.loads((DES / "ddxbase_fx3_cave_v1.json").read_text(encoding="utf-8"))
        commit = json.loads((DES / "ddxbase_fx3_commit_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cave["sites"]), 44)
        self.assertEqual(len(cave["guards"]), 2)
        self.assertEqual(len(commit["sites"]), 1)
        self.assertEqual(len(commit["guards"]), 2)
        self.assertEqual(cave["artifact_sha256"], full["cpapp_sha256"])
        self.assertEqual(commit["artifact_sha256"], full["cpapp_sha256"])
        for h in ("expected_words_ddxbase_fx3_cave_v1.h", "expected_words_ddxbase_fx3_commit_v1.h", "expected_ddxbase_check_fx3_v1.h"):
            self.assertTrue((HLP / h).is_file(), h)
        self.assertTrue((HFX / "ddxbase_check.c").is_file())
        for step in ("b15", "a16", "a17", "b16", "b17"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            so = HFX / name
            self.assertTrue(so.is_file(), name)
            self.assertEqual(c.sha256(so.read_bytes()), sha, step)
            self.assertEqual(_elf_needed(so), ["libsencore.so"], step)

    def test_wiring_plans_verdicts_kit_options_and_launchers(self):
        self.assertEqual(fx3_apply.STEPS["ddxbase-check"], ("b15",))
        self.assertEqual(fx3_apply.STEPS["ddxbase"], ("b15", "a16", "b16"))
        self.assertEqual(fx3_apply.STEPS["ddxbase-putback"], ("b17", "a17"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["ddxbase"], True), ("b15", "a16", "b16"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["ddxbase-putback"], False), ("b17", "a17"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["apply"] + fx3_apply.STEPS["ddxbase"], True)[0], "check")

        saved_which = fx3_run.WHICH
        try:
            fx3_run.WHICH = "b15"
            for verdict, want_out, want_ok in (
                ("== level 15 verdict: READY: all guards and sites stock", "CHECK READY", True),
                ("== level 15 verdict: APPLIED: all guards and sites target", "CHECK APPLIED", True),
                ("== level 15 verdict: NOT READY: guard mismatch", "CHECK NOT READY", False),
            ):
                blob = ("readcheck 1 level 15\n" + verdict + "\n== done\n").encode()
                r = fx3_run.write_result(blob)
                self.assertTrue(r["header_ok"] and r["complete"])
                self.assertEqual(r["s3"]["outcome"], want_out)
                self.assertEqual(r["s3"]["ok"], want_ok)
        finally:
            fx3_run.WHICH = saved_which

        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in ko["actions"]]
        for want in (("ddxbase-check",), ("ddxbase",), ("ddxbase-putback",)):
            self.assertIn(want, action_args)
        self.assertIn("--ddxbase", ko["extra"])
        for name in ("ddxbase_apply", "ddxbase_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file(), name)
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file(), name)
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file(), name)

    @unittest.skipUnless(HAS_CRYPTO, "pycryptodomex/pycryptodome not installed")
    def test_apply_cli_dry_run_and_one_session_selftest(self):
        for args in (
            ["ddxbase-check", "--dry-run"],
            ["ddxbase", "--selftest"],
            ["ddxbase-putback", "--selftest"],
            ["apply", "--ddxbase", "--dry-run"],
            ["putback", "--ddxbase", "--dry-run"],
            ["apply4224", "--ddxbase", "--dry-run"],
            ["putback4224", "--ddxbase", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py")] + args,
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, f"{args}: {r.stdout}\n{r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_aarch64_elf_emulation_full_lifecycle(self):
        cave = json.loads((DES / "ddxbase_fx3_cave_v1.json").read_text(encoding="utf-8"))
        commit = json.loads((DES / "ddxbase_fx3_commit_v1.json").read_text(encoding="utf-8"))
        cp_path = _find_cpapp()
        if cp_path is not None:
            stock = cp_path.read_bytes()
            self.assertEqual(hashlib.sha256(stock).hexdigest(), cave["artifact_sha256"])
        else:
            # Synthetic RAM image matching all guard and site bytes from the verified design JSONs
            max_end = max(int(e["ram_address"], 16) + 16 for e in cave["sites"] + cave["guards"] + commit["sites"] + commit["guards"])
            buf = bytearray(((max_end - BASE + 0x1FFF) & ~0xFFF))
            for s in cave["sites"] + commit["sites"]:
                a = int(s["ram_address"], 16) - BASE
                buf[a:a + 4] = bytes.fromhex(s["old"])
            for g in cave["guards"] + commit["guards"]:
                a = int(g["ram_address"], 16) - BASE
                b = bytes.fromhex(g["bytes"])
                buf[a:a + len(b)] = b
            stock = bytes(buf)

        b15 = HFX / fx3_run.WRITE_STEPS["b15"][0]
        a16 = HFX / fx3_run.WRITE_STEPS["a16"][0]
        a17 = HFX / fx3_run.WRITE_STEPS["a17"][0]
        b16 = HFX / fx3_run.WRITE_STEPS["b16"][0]
        b17 = HFX / fx3_run.WRITE_STEPS["b17"][0]

        ram = bytearray(stock)
        # 1. Read-only check on stock
        out, _ = _run_check_elf(b15, ram)
        self.assertIn("verdict: READY: all guards and sites stock", out)
        self.assertEqual(bytes(ram), stock)

        # 2. Apply cave (a16) -> 44 writes, b15 flags partial
        out, st = _run_write_elf(a16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 44)
        out_p, _ = _run_check_elf(b15, ram)
        self.assertIn("NOT READY: partial or foreign state", out_p)

        # 3. Apply commit (b16) -> 1 single 4-byte-aligned write at 0x79655c
        out, st = _run_write_elf(b16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 1)
        self.assertEqual(st["writes"][0], (0x79655C & ~63, list(range(0x79655C & 63, (0x79655C & 63) + 4))))

        # 4. b15 reports APPLIED and exact patched image matches design JSONs
        out, _ = _run_check_elf(b15, ram)
        self.assertIn("verdict: APPLIED: all guards and sites target", out)
        expected_applied = bytearray(stock)
        for s in cave["sites"] + commit["sites"]:
            a = int(s["ram_address"], 16) - BASE
            expected_applied[a:a + 4] = bytes.fromhex(s["new"])
        self.assertEqual(bytes(ram), bytes(expected_applied))

        # 5. Idempotency: re-running a16 and b16 writes 0 bytes
        out_a, st_a = _run_write_elf(a16, ram)
        out_b, st_b = _run_write_elf(b16, ram)
        self.assertEqual(len(st_a["writes"]), 0)
        self.assertEqual(len(st_b["writes"]), 0)
        self.assertIn("NOTHING TO DO", out_a)
        self.assertIn("NOTHING TO DO", out_b)

        # 6. Putback: b17 FIRST (1 write), then a17 (44 writes) -> bit-exact stock restored
        out, st = _run_write_elf(b17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(len(st["writes"]), 1)
        out, st = _run_write_elf(a17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(len(st["writes"]), 44)
        self.assertEqual(bytes(ram), stock)
        out, _ = _run_check_elf(b15, ram)
        self.assertIn("verdict: READY: all guards and sites stock", out)

        # 7. Guard-flip & site-flip refusals across all 4 write ELFs (0 writes!)
        for so, doc, base_img in (
            (a16, cave, stock),
            (b16, commit, stock),
            (b17, commit, bytes(expected_applied)),
            (a17, cave, bytes(expected_applied)),
        ):
            for g in doc["guards"]:
                ga = int(g["ram_address"], 16) - BASE
                for off in (0, 7, 15):
                    bad = bytearray(base_img)
                    bad[ga + off] ^= 0x01
                    snap = bytes(bad)
                    o, s = _run_write_elf(so, bad)
                    self.assertEqual(len(s["writes"]), 0)
                    self.assertEqual(bytes(bad), snap)
                    self.assertIn("nothing is written", o)
            for s_row in doc["sites"][:3] + doc["sites"][-1:]:
                sa = int(s_row["ram_address"], 16) - BASE
                bad = bytearray(base_img)
                bad[sa] ^= 0xFF
                snap = bytes(bad)
                o, s = _run_write_elf(so, bad)
                self.assertEqual(len(s["writes"]), 0)
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)

        # 8. Readback-failure rollbacks restore bit-exact state
        for so, base_img, fail_pts in (
            (a16, stock, (1, 20, 44)),
            (b16, stock, (1,)),
            (b17, bytes(expected_applied), (1,)),
            (a17, bytes(expected_applied), (1, 20, 44)),
        ):
            for k in fail_pts:
                bad = bytearray(base_img)
                o, _ = _run_write_elf(so, bad, fail_readback_after=k)
                self.assertEqual(bytes(bad), base_img)
                self.assertTrue("put back" in o or "rolled" in o or "did not stick" in o, o)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_arm32_thumb2_cpapp_end_to_end(self):
        cp_path = _find_cpapp()
        if cp_path is None:
            self.skipTest("FX3 7.02 cpapp-b.bin not present (set FX3_CPAPP_B to enable real-firmware ARM32 emulation)")
        stock = cp_path.read_bytes()
        full = json.loads((DES / "ddxbase_fx3_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(stock).hexdigest(), full["cpapp_sha256"])

        # Patch RAM using the ACTUAL compiled AArch64 ELFs (a16, then b16)!
        ram = bytearray(stock)
        _run_write_elf(HFX / fx3_run.WRITE_STEPS["a16"][0], ram)
        cave_only = bytes(ram)
        _run_write_elf(HFX / fx3_run.WRITE_STEPS["b16"][0], ram)
        patched = bytes(ram)

        # 1. Stock 16:9 movie modes -> fast-DMA untouched, 1 lookup only
        for dm in (0x08C0, 0x28C0, 0x0820, 0x2820):
            for ch in (1, 2):
                tr, got, exp = _run_thumb_ddx(patched, dm, 2408, ch)
                self.assertTrue(tr["cave_entered"] and tr["fast_dma_called"] and not tr["mismatch_called"])
                self.assertEqual(tr["lookup_calls"], 1)
                self.assertEqual(got, exp)

        # 2. Unpatched open gate -> reproduces the bug (got != exp)
        for h in (2848, 2832):
            for ch in (1, 2):
                tr, got, exp = _run_thumb_ddx(stock, 0x08C0, h, ch)
                self.assertTrue(tr["mismatch_called"] and not tr["cave_entered"])
                self.assertEqual(tr["hw_origin"][1], 0)
                self.assertNotEqual(got, exp)

        # 3. Cave-only (before b16 commit) -> cave unreachable
        tr, _, _ = _run_thumb_ddx(cave_only, 0x08C0, 2848, 1)
        self.assertFalse(tr["cave_entered"])

        # 4. Patched open gate (2848 hw_y=0 & 2832 hw_y=8, all 4 drive modes, L+R) -> BASE redirect, exact pixels!
        for h in (2848, 2832):
            for dm in (0x08C0, 0x28C0, 0x0820, 0x2820):
                for ch in (1, 2):
                    tr, got, exp = _run_thumb_ddx(patched, dm, h, ch)
                    self.assertTrue(tr["cave_entered"] and tr["mismatch_called"] and not tr["fast_dma_called"])
                    self.assertEqual(tr["lookup_calls"], 2)
                    self.assertEqual(tr["hw_origin"][1], 8 if h == 2832 else 0)
                    self.assertEqual(got, exp)

        # 5. Flip H / Flip V combinations
        for fh, fv in ((1, 0), (0, 1), (1, 1)):
            tr, got, exp = _run_thumb_ddx(patched, 0x08C0, 2848, 1, flip_h=fh, flip_v=fv)
            self.assertEqual(tr["lookup_calls"], 2)
            self.assertEqual(got, exp)

        # 6. Still & crop movie modes -> untouched pass-through (1 lookup)
        tr_s, got_s, exp_s = _run_thumb_ddx(patched, 0xE011, 2848, 1)
        self.assertEqual(tr_s["lookup_calls"], 1)
        self.assertEqual(got_s, exp_s)
        tr_c, got_c, exp_c = _run_thumb_ddx(patched, 0x07E0, 1600, 1)
        self.assertEqual(tr_c["lookup_calls"], 1)
        self.assertEqual(got_c, exp_c)

        # 7. Missing BASE fallback -> graceful fallback without crash (and h=2832 leaves rect_y untouched at 0)
        for h in (2848, 2832):
            tr_nb, _, _ = _run_thumb_ddx(patched, 0x08C0, h, 1, include_base_factory=False, include_base_user=False)
            self.assertEqual(tr_nb["lookup_calls"], 2)
            self.assertTrue(tr_nb["mismatch_called"])
            self.assertEqual(tr_nb["hw_origin"][1], 0)

        # 8. DDX disabled -> fast pass-through
        tr_off, got_off, _ = _run_thumb_ddx(patched, 0x08C0, 2848, 1, ddx_disabled=True)
        self.assertEqual(tr_off["lookup_calls"], 1)
        self.assertEqual(got_off, [])

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_foreign_cpapp_guard_refusal(self):
        alt_env = os.environ.get("FX3A_CPAPP_B")
        if not alt_env:
            self.skipTest("FX3A_CPAPP_B not set")
        alt_path = Path(alt_env)
        if not alt_path.is_file():
            self.skipTest(f"FX3A_CPAPP_B not found: {alt_path}")
        alt = alt_path.read_bytes()
        cave = json.loads((DES / "ddxbase_fx3_cave_v1.json").read_text(encoding="utf-8"))
        commit = json.loads((DES / "ddxbase_fx3_commit_v1.json").read_text(encoding="utf-8"))
        guards_match = all(
            alt[int(g["ram_address"], 16) - BASE:int(g["ram_address"], 16) - BASE + len(bytes.fromhex(g["bytes"]))] == bytes.fromhex(g["bytes"])
            for g in cave["guards"] + commit["guards"]
        )
        if guards_match:
            self.skipTest("FX3A_CPAPP_B shares FX3 7.02 guard bytes (identity gate handled by fx3_run/fx3_apply)")
        ram = bytearray(alt)
        out_b15, _ = _run_check_elf(HFX / fx3_run.WRITE_STEPS["b15"][0], ram)
        self.assertIn("verdict: NOT READY:", out_b15)
        self.assertEqual(bytes(ram), alt)
        for step in ("a16", "b16", "b17", "a17"):
            out, st = _run_write_elf(HFX / fx3_run.WRITE_STEPS[step][0], ram)
            self.assertEqual(len(st["writes"]), 0, step)
            self.assertEqual(bytes(ram), alt, step)
            self.assertIn("nothing is written", out, step)


if __name__ == "__main__":
    unittest.main()

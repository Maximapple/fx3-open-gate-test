"""Offline tests and Unicorn emulation for FX3 7.02 Animal Eye AF in video (A16/A17/A19/A20).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Always runs (no firmware files required):
  - Design JSONs, generated C headers, SHA-256 library pins, ELF DT_NEEDED checks
  - fx3_run (including disjoint LEVELS prefix "A": 2100) / fx3_apply / desktop/kit_options.json / launcher wiring
  - CLI --dry-run and --selftest for animal-eye-af, animal-eye-af-putback, and --animal-eye-af combinations
  - Full AArch64 Unicorn emulation of A16, A17, A19, A20 ELFs:
    apply, idempotency, putback, guard/site refusals, and readback/write-failure rollbacks

Runs additionally on real FX3 7.02 firmware when FX3_CPAPP_B / FX3_APPFW are provided:
  - ARM32 Thumb-2 Unicorn execution of CameraParamImpl::vfn2 (0x784320..0x7843a0) on real cpapp-b.bin
    (stock vs A16-patched vs A17-restored for HUMAN, ANIMAL, and BIRD targets in movie mode)
  - AArch64 Unicorn execution of PRM_FEATURE_MANAGER_animal_eye_af_in_movie getter (0x16f0e70) and
    HAITA rule 0x3d8bde8 lookup (0x27009fc / 0x48abd10 / 0x3dce3b8) on real appFw.so
    (stock vs A19-patched vs A20-restored)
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
AVCAM_PHYS = 0x401000000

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


def _find_appfw():
    candidates = []
    if os.environ.get("FX3_APPFW"):
        candidates.append(Path(os.environ["FX3_APPFW"]))
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15/lib/appFw.so")
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _find_avcam():
    candidates = []
    if os.environ.get("FX3_AVCAM"):
        candidates.append(Path(os.environ["FX3_AVCAM"]))
    for base_fn in (_find_appfw, _find_cpapp):
        fp = base_fn()
        if fp is not None:
            dev_dir = fp.parents[2] if fp.parent.name == "lib" else fp.parents[1]
            candidates.append(dev_dir / "nflasha3/av-cam.bin")
            candidates.append(dev_dir / "nflasha3_unpacked/av-cam.bin")
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha3/av-cam.bin")
    candidates.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha3_unpacked/av-cam.bin")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _read_cstr(blob, offset):
    end = blob.find(b"\0", offset, min(len(blob), offset + 512))
    assert end >= offset >= 0
    return blob[offset:end].decode("utf-8")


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
    return [_read_cstr(elf, va2off(tags[5]) + n) for n in needed]


def _load_elf_arm64(so_path, expect_needed):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x11000000, 0x12000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x10000), (STACK, 0x100000), (STOP, 0x1000)):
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
    assert [_read_cstr(elf, va2off(tags[5]) + n) for n in needed] == expect_needed
    name = lambda i: _read_cstr(elf, va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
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


def _run_words_elf(so_path, ram, fail_readback_after=None):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf_arm64(so_path, ["libsencore.so"])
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
        nr, a0, a1, a2, _a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            nul = raw.find(0)
            assert nul >= 0
            path = raw[:nul].decode()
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


def _run_mp_appfw_elf(so_path, app_seg0, app_seg1, av_bytes, fail_write_after=None, load1_off=0x3D10000, load1_va=0x3D20000):
    mu, _SOB, _STUB, BUF, _PHYS, STACK, STOP, init = _load_elf_arm64(so_path, [])
    APP_BASE = 0x20000000
    seg0_size = (len(app_seg0) + 0xFFF) & ~0xFFF
    seg1_size = (len(app_seg1) + 0xFFF) & ~0xFFF
    mu.mem_map(APP_BASE, seg0_size)
    mu.mem_write(APP_BASE, bytes(app_seg0))
    mu.mem_map(APP_BASE + load1_va, seg1_size)
    mu.mem_write(APP_BASE + load1_va, bytes(app_seg1))

    maps_text = (
        f"{APP_BASE:x}-{APP_BASE + seg0_size:x} r-xp 00000000 00:00 0 /usr/lib/appFw.so\n"
        f"{APP_BASE + load1_va:x}-{APP_BASE + load1_va + seg1_size:x} rw-p {load1_off:08x} 00:00 0 /usr/lib/appFw.so\n"
    ).encode("utf-8")

    st = {"out": bytearray(), "writes": [], "n_writes": 0, "fds": {}}
    X = lambda n: getattr(A64, "UC_ARM64_REG_X%d" % n)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:  # openat
            raw = uc.mem_read(a1, 128)
            nul = raw.find(0)
            assert nul >= 0
            path = raw[:nul].decode()
            if path == "/dev/mem":
                r = 4
            elif path == "/proc/self/mem":
                r = 6
            elif path == "/proc/self/maps":
                r = 7
                st["fds"][7] = [maps_text, 0]
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/"):
                r = 5
                st["fds"][5] = [b"im.elf\x00", 0]
            else:
                r = -2
        elif nr == 63:  # read
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:  # write
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64
            assert a0 == 4
            off = a3 - AVCAM_PHYS
            assert 0 <= off and off + a2 <= len(av_bytes)
            uc.mem_write(a1, bytes(av_bytes[off:off + a2]))
            r = a2
        elif nr == 68:  # pwrite64
            assert a0 == 6
            st["n_writes"] += 1
            if fail_write_after is not None and st["n_writes"] == fail_write_after:
                r = -5  # EIO
            else:
                data = bytes(uc.mem_read(a1, a2))
                uc.mem_write(a3, data)
                st["writes"].append((a3 - APP_BASE, data))
                r = a2
        elif nr == 57:  # close
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 222:  # mmap
            assert a4 == 4 and a5 >= AVCAM_PHYS
            off = a5 - AVCAM_PHYS
            assert a1 <= 0x10000 and off + a1 <= len(av_bytes)
            uc.mem_write(BUF, bytes(av_bytes[off:off + a1]))
            r = BUF
        elif nr in (61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError("unexpected syscall %d" % nr)
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    app_seg0[:] = bytes(mu.mem_read(APP_BASE, len(app_seg0)))
    app_seg1[:] = bytes(mu.mem_read(APP_BASE + load1_va, len(app_seg1)))
    return st["out"].decode(), st


def _run_thumb_cameraparam_vfn2(cp_ram, *, is_movie, target_kind, tail_byte=0x5A):
    """Emulate Camera::FC_Sync::CameraParamImpl::vfn2 (0x784320..0x78439e) in ARM32 Thumb-2 Unicorn."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    fw_start = BASE & ~0xFFF
    fw_size = ((BASE - fw_start + len(cp_ram) + 0xFFF) & ~0xFFF)
    mu.mem_map(fw_start, fw_size)
    mu.mem_write(BASE, bytes(cp_ram))

    SCRATCH = 0x20000000
    mu.mem_map(SCRATCH, 0x10000)
    CAM_PARAM = SCRATCH + 0x1000
    SRC_OBJ = SCRATCH + 0x2000
    FACE_OBJ = SCRATCH + 0x3000
    FACE_VTBL = SCRATCH + 0x3100
    AUX_OBJ = SCRATCH + 0x4000
    AUX_VTBL = SCRATCH + 0x4100
    STUB_BASE = SCRATCH + 0x5000
    SP = SCRATCH + 0xE000
    RET_SENTINEL = SCRATCH + 0xFF00

    mu.mem_write(CAM_PARAM, b"\x00" * 0x40)
    mu.mem_write(SRC_OBJ, b"\x00" * 0x1000)
    mu.mem_write(SRC_OBJ + 0xC34, b"\x01")
    mu.mem_write(FACE_OBJ, struct.pack("<I", FACE_VTBL))
    mu.mem_write(AUX_OBJ, struct.pack("<I", AUX_VTBL))
    # Thumb stubs: bx lr = 0x4770
    for off in (0x00, 0x10, 0x20):
        mu.mem_write(STUB_BASE + off, b"\x70\x47")
    mu.mem_write(FACE_VTBL + 0x40, struct.pack("<I", (STUB_BASE + 0x00) | 1))  # isTarget(kind)
    mu.mem_write(FACE_VTBL + 0x4C, struct.pack("<I", (STUB_BASE + 0x10) | 1))  # isMovieRestriction
    mu.mem_write(AUX_VTBL + 0x0C, struct.pack("<I", (STUB_BASE + 0x20) | 1))

    # Caller saved frame expected by pop.w {r8, sb, sl}; pop {r4, r5, r6, r7, pc}
    mu.mem_write(SP, struct.pack("<8I", 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, RET_SENTINEL | 1))

    def hook_code(uc, addr, _sz, _):
        if addr == 0x78738A:
            uc.reg_write(R32.UC_ARM_REG_R0, FACE_OBJ)
            uc.reg_write(R32.UC_ARM_REG_PC, uc.reg_read(R32.UC_ARM_REG_LR))
        elif addr == 0x786748:
            uc.reg_write(R32.UC_ARM_REG_R0, AUX_OBJ)
            uc.reg_write(R32.UC_ARM_REG_PC, uc.reg_read(R32.UC_ARM_REG_LR))
        elif addr == STUB_BASE + 0x00:
            kind = uc.reg_read(R32.UC_ARM_REG_R1)
            uc.reg_write(R32.UC_ARM_REG_R0, 1 if kind == target_kind else 0)
        elif addr == STUB_BASE + 0x10:
            uc.reg_write(R32.UC_ARM_REG_R0, 1 if is_movie else 0)
        elif addr == STUB_BASE + 0x20:
            uc.reg_write(R32.UC_ARM_REG_R0, tail_byte)

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.reg_write(R32.UC_ARM_REG_SP, SP)
    mu.reg_write(R32.UC_ARM_REG_R0, SRC_OBJ)
    mu.reg_write(R32.UC_ARM_REG_R8, CAM_PARAM)
    mu.emu_start(0x784320 | 1, RET_SENTINEL, count=10000)

    out = bytes(mu.mem_read(CAM_PARAM, 0x20))
    return {
        "flag_0xe": out[0x0E],
        "target_0x10": struct.unpack_from("<I", out, 0x10)[0],
        "tail_0xd": out[0x0D],
    }


def _eval_appfw_getter_and_haita(app_bytes, model_idx=6, src_mode_val=0x1161):
    """Execute PRM_FEATURE_MANAGER_animal_eye_af_in_movie getter (0x16f0e70) and
    HAITA rule 0x3d8bde8 lookup (0x27009fc) in AArch64 Unicorn on relocated appFw.so."""
    phoff, phentsize, phnum = struct.unpack_from("<Q", app_bytes, 0x20)[0], *struct.unpack_from("<HH", app_bytes, 0x36)
    loads = [struct.unpack_from("<IIQQQQQQ", app_bytes, phoff + k * phentsize)
             for k in range(phnum) if struct.unpack_from("<I", app_bytes, phoff + k * phentsize)[0] == 1]
    dyn = next(struct.unpack_from("<IIQQQQQQ", app_bytes, phoff + k * phentsize)
               for k in range(phnum) if struct.unpack_from("<I", app_bytes, phoff + k * phentsize)[0] == 2)

    APP_BASE = 0x20000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for p in loads:
        va, filesz, memsz, off = p[3], p[5], p[6], p[2]
        map_sz = (memsz + 0xFFF) & ~0xFFF
        mu.mem_map(APP_BASE + va, map_sz)
        mu.mem_write(APP_BASE + va, app_bytes[off:off + filesz])

    # Apply R_AARCH64_RELATIVE (1027) relocations in .rela.dyn
    rela_va = relasz = None
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        tag, val = struct.unpack_from("<qQ", app_bytes, o)
        if tag == 0:
            break
        if tag == 7:
            rela_va = val
        elif tag == 8:
            relasz = val
    for o in range(rela_va, rela_va + relasz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", app_bytes, o)
        if (r_info & 0xFFFFFFFF) == 1027:
            mu.mem_write(APP_BASE + r_off, struct.pack("<Q", APP_BASE + r_add))

    STACK, STOP, SCRATCH = 0x40000000, 0x50000000, 0x51000000
    mu.mem_map(STACK, 0x100000)
    mu.mem_map(STOP, 0x1000)
    mu.mem_map(SCRATCH, 0x1000)

    # 1. Execute getter 0x16f0e70 with PRODUCT_MODEL_ALCIN_UUD (6) at 0x47ce0a8
    mu.mem_write(APP_BASE + 0x47CE0A8, struct.pack("<I", model_idx))
    mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(APP_BASE + 0x16F0E70, STOP, count=200)
    fm_ret = mu.reg_read(A64.UC_ARM64_REG_W0)

    # 2. Execute HAITA rule lookup 0x27009fc(rule=0x3d8bde8, &src_mode_val)
    mu.mem_write(SCRATCH, struct.pack("<I", src_mode_val))
    mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A64.UC_ARM64_REG_X0, APP_BASE + 0x3D8BDE8)
    mu.reg_write(A64.UC_ARM64_REG_X1, SCRATCH)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(APP_BASE + 0x27009FC, STOP, count=500)
    entry_ptr = mu.reg_read(A64.UC_ARM64_REG_X0)

    if entry_ptr == 0:
        haita_cnt = 0
        haita_actions = []
    else:
        act_ptr, haita_cnt, _pad = struct.unpack("<QII", mu.mem_read(entry_ptr, 16))
        haita_actions = [struct.unpack("<3I", mu.mem_read(act_ptr + i * 12, 12)) for i in range(haita_cnt)]

    # 3. Also evaluate rule 0x3daadf8 (src=0x4, feature manager) using fm_ret + min(0xc71)
    fm_val = 0xC71 + fm_ret
    mu.mem_write(SCRATCH + 0x10, struct.pack("<I", fm_val))
    mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A64.UC_ARM64_REG_X0, APP_BASE + 0x3DAADF8)
    mu.reg_write(A64.UC_ARM64_REG_X1, SCRATCH + 0x10)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
    mu.emu_start(APP_BASE + 0x27009FC, STOP, count=500)
    fm_entry_ptr = mu.reg_read(A64.UC_ARM64_REG_X0)

    return {
        "fm_ret": fm_ret,
        "haita_entry_ptr": entry_ptr - APP_BASE if entry_ptr else 0,
        "haita_cnt": haita_cnt,
        "haita_actions": haita_actions,
        "fm_haita_entry_ptr": fm_entry_ptr - APP_BASE if fm_entry_ptr else 0,
    }


class AnimalEyeFx3Tests(unittest.TestCase):
    def test_designs_headers_and_libraries_are_consistent_and_pinned(self):
        cp_d = json.loads((DES / "animaleye_cp_fx3_v1.json").read_text(encoding="utf-8"))
        ap_d = json.loads((DES / "animaleye_appfw_fx3_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(cp_d["kind"], "ram_words")
        self.assertEqual(len(cp_d["sites"]), 2)
        self.assertEqual(len(cp_d["guards"]), 4)
        self.assertEqual(ap_d["kind"], "appfw_data")
        self.assertEqual(len(ap_d["lm_sites"]), 1)
        self.assertEqual(len(ap_d["lm_guards"]), 7)
        self.assertEqual(len(ap_d["ld_sites"]), 1)
        self.assertEqual(len(ap_d["ld_guards"]), 4)

        self.assertTrue((HLP / "expected_words_animaleye_cp_fx3_v1.h").is_file())
        self.assertTrue((HLP / "expected_mp_animaleye_appfw_fx3_v1.h").is_file())

        expected_needed = {
            "A16": ["libsencore.so"],
            "A17": ["libsencore.so"],
            "A19": [],
            "A20": [],
        }
        for step, want_needed in expected_needed.items():
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            so = HFX / name
            self.assertTrue(so.is_file(), name)
            self.assertEqual(c.sha256(so.read_bytes()), sha, step)
            self.assertEqual(_elf_needed(so), want_needed, step)

        # Verify disjoint LEVELS prefix "A": 2100
        for step, want_lvl in (("A16", 2116), ("A17", 2117), ("A19", 2119), ("A20", 2120)):
            self.assertEqual(fx3_run.LEVELS[step], want_lvl)
        other_levels = {v for k, v in fx3_run.LEVELS.items() if not k.startswith("A")}
        for step in ("A16", "A17", "A19", "A20"):
            self.assertNotIn(fx3_run.LEVELS[step], other_levels)

    def test_wiring_plans_kit_options_and_launchers(self):
        self.assertEqual(fx3_apply.STEPS["animal-eye-af"], ("A16", "A19"))
        self.assertEqual(fx3_apply.STEPS["animal-eye-af-putback"], ("A20", "A17"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["animal-eye-af"], True), ("check", "A16", "A19"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["animal-eye-af-putback"], False), ("A20", "A17"))

        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in ko["actions"]]
        self.assertIn(("animal-eye-af",), action_args)
        self.assertIn(("animal-eye-af-putback",), action_args)
        self.assertIn("--animal-eye-af", ko["extra"])
        box_args = [tuple(b["args"]) for b in ko["boxes"]]
        self.assertIn(("--animal-eye-af",), box_args)

        for name in ("animal_eye_af_apply", "animal_eye_af_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file(), name)
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file(), name)
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file(), name)

    @unittest.skipUnless(HAS_CRYPTO, "pycryptodomex/pycryptodome not installed")
    def test_apply_cli_dry_run_and_one_session_selftest(self):
        for args in (
            ["animal-eye-af", "--dry-run"],
            ["animal-eye-af-putback", "--dry-run"],
            ["animal-eye-af", "--selftest"],
            ["animal-eye-af-putback", "--selftest"],
            ["apply", "--animal-eye-af", "--dry-run"],
            ["putback", "--animal-eye-af", "--dry-run"],
            ["apply4224", "--animal-eye-af", "--dry-run"],
            ["putback4224", "--animal-eye-af", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py")] + args,
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, f"{args}: {r.stdout}\n{r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_aarch64_elf_emulation_a16_a17(self):
        cp_d = json.loads((DES / "animaleye_cp_fx3_v1.json").read_text(encoding="utf-8"))
        cp_path = _find_cpapp()
        if cp_path is not None:
            stock = cp_path.read_bytes()
            self.assertEqual(hashlib.sha256(stock).hexdigest(), cp_d["artifact_sha256"])
        else:
            max_end = max(int(e["ram_address"], 16) + 16 for e in cp_d["sites"] + cp_d["guards"])
            buf = bytearray((max_end - BASE + 0x1FFF) & ~0xFFF)
            for s in cp_d["sites"]:
                a = int(s["ram_address"], 16) - BASE
                buf[a:a + 4] = bytes.fromhex(s["old"])
            for g in cp_d["guards"]:
                a = int(g["ram_address"], 16) - BASE
                b = bytes.fromhex(g["bytes"])
                buf[a:a + len(b)] = b
            stock = bytes(buf)

        a16 = HFX / fx3_run.WRITE_STEPS["A16"][0]
        a17 = HFX / fx3_run.WRITE_STEPS["A17"][0]

        ram = bytearray(stock)
        out, st = _run_words_elf(a16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 2)

        expected_applied = bytearray(stock)
        for s in cp_d["sites"]:
            a = int(s["ram_address"], 16) - BASE
            expected_applied[a:a + 4] = bytes.fromhex(s["new"])
        self.assertEqual(bytes(ram), bytes(expected_applied))

        # Idempotency
        out2, st2 = _run_words_elf(a16, ram)
        self.assertIn("NOTHING TO DO", out2)
        self.assertEqual(len(st2["writes"]), 0)

        # Guard/site refusals on non-stock bytes (0 writes)
        for so, base_img in ((a16, stock), (a17, bytes(expected_applied))):
            for g in cp_d["guards"]:
                ga = int(g["ram_address"], 16) - BASE
                bad = bytearray(base_img)
                bad[ga] ^= 0x01
                snap = bytes(bad)
                o, s = _run_words_elf(so, bad)
                self.assertEqual(len(s["writes"]), 0)
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)
            for sr in cp_d["sites"]:
                sa = int(sr["ram_address"], 16) - BASE
                bad = bytearray(base_img)
                bad[sa] ^= 0xFF
                snap = bytes(bad)
                o, s = _run_words_elf(so, bad)
                self.assertEqual(len(s["writes"]), 0)
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)

        # Readback-failure rollbacks
        for so, base_img in ((a16, stock), (a17, bytes(expected_applied))):
            for k in (1, 2):
                bad = bytearray(base_img)
                o, _ = _run_words_elf(so, bad, fail_readback_after=k)
                self.assertEqual(bytes(bad), base_img)
                self.assertTrue("put back" in o or "rolled" in o or "did not stick" in o, o)

        # Putback restores exact stock bytes
        out_pb, st_pb = _run_words_elf(a17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out_pb)
        self.assertEqual(len(st_pb["writes"]), 2)
        self.assertEqual(bytes(ram), stock)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_aarch64_elf_emulation_a19_a20(self):
        ap_d = json.loads((DES / "animaleye_appfw_fx3_v1.json").read_text(encoding="utf-8"))
        app_path = _find_appfw()
        av_path = _find_avcam()

        if app_path is not None and av_path is not None:
            app_full = app_path.read_bytes()
            self.assertEqual(hashlib.sha256(app_full).hexdigest(), ap_d["artifact_sha256"]["appFw.so"])
            seg0_stock = app_full[:0x3D10000]
            seg1_stock = app_full[0x3D10000:0x3D10000 + 0xE4B000]
            av_stock = av_path.read_bytes()
        else:
            seg0_stock = bytearray(0x3D10000)
            seg1_stock = bytearray(0x100000)
            for s in ap_d["lm_sites"]:
                off = int(s["file_off"], 16)
                b = bytes.fromhex(s["old"])
                seg0_stock[off:off + len(b)] = b
            for g in ap_d["lm_guards"]:
                off = int(g["file_off"], 16)
                b = bytes.fromhex(g["bytes"])
                seg0_stock[off:off + len(b)] = b
            for s in ap_d["ld_sites"]:
                off = int(s["file_off"], 16) - 0x3D10000
                b = bytes.fromhex(s["old"])
                seg1_stock[off:off + len(b)] = b
            for g in ap_d["ld_guards"]:
                off = int(g["file_off"], 16) - 0x3D10000
                b = bytes.fromhex(g["bytes"])
                seg1_stock[off:off + len(b)] = b
            seg0_stock = bytes(seg0_stock)
            seg1_stock = bytes(seg1_stock)
            av_buf = bytearray(0x396000)
            av_buf[0x395088:0x395098] = struct.pack("<4I", 0x486, 0x474, 0x477, 0x47A)
            av_buf[0x3933AC:0x3933BC] = struct.pack("<4I", 1, 3840, 2160, 23)
            av_stock = bytes(av_buf)

        a19 = HFX / fx3_run.WRITE_STEPS["A19"][0]
        a20 = HFX / fx3_run.WRITE_STEPS["A20"][0]

        seg0 = bytearray(seg0_stock)
        seg1 = bytearray(seg1_stock)
        out, st = _run_mp_appfw_elf(a19, seg0, seg1, av_stock)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 2)

        # Verify expected patched bytes
        exp_seg0 = bytearray(seg0_stock)
        for s in ap_d["lm_sites"]:
            off = int(s["file_off"], 16)
            exp_seg0[off:off + 4] = bytes.fromhex(s["new"])
        exp_seg1 = bytearray(seg1_stock)
        for s in ap_d["ld_sites"]:
            off = int(s["file_off"], 16) - 0x3D10000
            exp_seg1[off:off + 4] = bytes.fromhex(s["new"])
        self.assertEqual(bytes(seg0), bytes(exp_seg0))
        self.assertEqual(bytes(seg1), bytes(exp_seg1))

        # Idempotency
        out2, st2 = _run_mp_appfw_elf(a19, seg0, seg1, av_stock)
        self.assertIn("NOTHING TO DO", out2)
        self.assertEqual(len(st2["writes"]), 0)

        # Refusals on guard/site mismatches (0 writes!)
        for so, b0, b1 in ((a19, seg0_stock, seg1_stock), (a20, bytes(exp_seg0), bytes(exp_seg1))):
            for g in ap_d["lm_guards"]:
                bad0 = bytearray(b0)
                bad0[int(g["file_off"], 16)] ^= 0x01
                bad1 = bytearray(b1)
                o, s = _run_mp_appfw_elf(so, bad0, bad1, av_stock)
                self.assertEqual(len(s["writes"]), 0)
                self.assertIn("nothing is written", o)
            for g in ap_d["ld_guards"]:
                bad0 = bytearray(b0)
                bad1 = bytearray(b1)
                bad1[int(g["file_off"], 16) - 0x3D10000] ^= 0x01
                o, s = _run_mp_appfw_elf(so, bad0, bad1, av_stock)
                self.assertEqual(len(s["writes"]), 0)
                self.assertIn("nothing is written", o)
            for sr in ap_d["lm_sites"]:
                bad0 = bytearray(b0)
                bad0[int(sr["file_off"], 16)] ^= 0xFF
                bad1 = bytearray(b1)
                o, s = _run_mp_appfw_elf(so, bad0, bad1, av_stock)
                self.assertEqual(len(s["writes"]), 0)
                self.assertIn("nothing is written", o)
            for sr in ap_d["ld_sites"]:
                bad0 = bytearray(b0)
                bad1 = bytearray(b1)
                bad1[int(sr["file_off"], 16) - 0x3D10000] ^= 0xFF
                o, s = _run_mp_appfw_elf(so, bad0, bad1, av_stock)
                self.assertEqual(len(s["writes"]), 0)
                self.assertIn("nothing is written", o)

        # Write failure on 2nd site (ld) triggers rollback of 1st site (lm)
        bad0, bad1 = bytearray(seg0_stock), bytearray(seg1_stock)
        o_fail, _ = _run_mp_appfw_elf(a19, bad0, bad1, av_stock, fail_write_after=2)
        self.assertEqual(bytes(bad0), seg0_stock)
        self.assertEqual(bytes(bad1), seg1_stock)
        self.assertIn("put back", o_fail)

        # Putback via A20 restores exact stock bytes
        out_pb, st_pb = _run_mp_appfw_elf(a20, seg0, seg1, av_stock)
        self.assertIn("DONE: every site holds the target bytes (put back)", out_pb)
        self.assertEqual(len(st_pb["writes"]), 2)
        self.assertEqual(bytes(seg0), seg0_stock)
        self.assertEqual(bytes(seg1), seg1_stock)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_arm32_thumb2_cameraparam_vfn2(self):
        cp_path = _find_cpapp()
        if cp_path is None:
            self.skipTest("FX3 7.02 cpapp-b.bin not present (set FX3_CPAPP_B)")
        stock = cp_path.read_bytes()
        cp_d = json.loads((DES / "animaleye_cp_fx3_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(stock).hexdigest(), cp_d["artifact_sha256"])

        ram = bytearray(stock)
        # Stock movie + ANIMAL: overridden to flag_0xe=1, target_0x10=0 (HUMAN)
        res_stock = _run_thumb_cameraparam_vfn2(ram, is_movie=True, target_kind=1)
        self.assertEqual(res_stock, {"flag_0xe": 1, "target_0x10": 0, "tail_0xd": 0x5A})

        # Apply A16 via compiled ELF
        out, _ = _run_words_elf(HFX / fx3_run.WRITE_STEPS["A16"][0], ram)
        self.assertIn("DONE", out)

        # Patched movie + ANIMAL: flag_0xe=0, target_0x10=1 (ANIMAL)
        res_animal = _run_thumb_cameraparam_vfn2(ram, is_movie=True, target_kind=1)
        self.assertEqual(res_animal, {"flag_0xe": 0, "target_0x10": 1, "tail_0xd": 0x5A})

        # Patched movie + HUMAN: flag_0xe=0, target_0x10=0 (HUMAN preserved)
        res_human = _run_thumb_cameraparam_vfn2(ram, is_movie=True, target_kind=0)
        self.assertEqual(res_human, {"flag_0xe": 0, "target_0x10": 0, "tail_0xd": 0x5A})

        # Patched movie + target_kind=2 (BIRD): flag_0xe=0, target_0x10=2
        res_bird = _run_thumb_cameraparam_vfn2(ram, is_movie=True, target_kind=2)
        self.assertEqual(res_bird, {"flag_0xe": 0, "target_0x10": 2, "tail_0xd": 0x5A})

        # Rollback via A17 restores stock movie behavior
        out_pb, _ = _run_words_elf(HFX / fx3_run.WRITE_STEPS["A17"][0], ram)
        self.assertIn("DONE", out_pb)
        self.assertEqual(bytes(ram), stock)
        res_restored = _run_thumb_cameraparam_vfn2(ram, is_movie=True, target_kind=1)
        self.assertEqual(res_restored, {"flag_0xe": 1, "target_0x10": 0, "tail_0xd": 0x5A})

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_aarch64_appfw_getter_and_haita(self):
        app_path = _find_appfw()
        av_path = _find_avcam()
        if app_path is None or av_path is None:
            self.skipTest("FX3 7.02 appFw.so / av-cam.bin not present (set FX3_APPFW)")
        app_stock = app_path.read_bytes()
        av_stock = av_path.read_bytes()
        ap_d = json.loads((DES / "animaleye_appfw_fx3_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(app_stock).hexdigest(), ap_d["artifact_sha256"]["appFw.so"])

        # 1. Stock: feature manager returns 1 (NOT_SUPPORT); HAITA MOVIE (0x1161) returns cnt=1 (0x360d -> 0x360e);
        #    and HAITA feature rule returns non-NULL (0x360e -> 0x360f NOT_SUPPORT)
        ev_stock = _eval_appfw_getter_and_haita(app_stock, model_idx=6, src_mode_val=0x1161)
        self.assertEqual(ev_stock["fm_ret"], 1)
        self.assertEqual(ev_stock["haita_entry_ptr"], 0x3DCE3B8)
        self.assertEqual(ev_stock["haita_cnt"], 1)
        self.assertEqual(ev_stock["haita_actions"], [(0, 0x360D, 0x360E)])
        self.assertEqual(ev_stock["fm_haita_entry_ptr"], 0x3DE8418)

        # Stock STILL (0x1160): HAITA rule returns NULL
        ev_still = _eval_appfw_getter_and_haita(app_stock, model_idx=6, src_mode_val=0x1160)
        self.assertEqual(ev_still["haita_entry_ptr"], 0)

        # 2. Apply A19 via compiled ELF
        seg0 = bytearray(app_stock[:0x3D10000])
        seg1 = bytearray(app_stock[0x3D10000:])
        out, _ = _run_mp_appfw_elf(HFX / fx3_run.WRITE_STEPS["A19"][0], seg0, seg1, av_stock)
        self.assertIn("DONE", out)
        app_patched = bytes(seg0) + bytes(seg1)

        ev_patched = _eval_appfw_getter_and_haita(app_patched, model_idx=6, src_mode_val=0x1161)
        self.assertEqual(ev_patched["fm_ret"], 0)
        self.assertEqual(ev_patched["haita_entry_ptr"], 0x3DCE3B8)
        self.assertEqual(ev_patched["haita_cnt"], 0)
        self.assertEqual(ev_patched["haita_actions"], [])
        self.assertEqual(ev_patched["fm_haita_entry_ptr"], 0)

        # 3. Rollback via A20 restores stock getter & HAITA rule
        out_pb, _ = _run_mp_appfw_elf(HFX / fx3_run.WRITE_STEPS["A20"][0], seg0, seg1, av_stock)
        self.assertIn("DONE", out_pb)
        app_restored = bytes(seg0) + bytes(seg1)
        self.assertEqual(app_restored, app_stock)
        ev_restored = _eval_appfw_getter_and_haita(app_restored, model_idx=6, src_mode_val=0x1161)
        self.assertEqual(ev_restored, ev_stock)


if __name__ == "__main__":
    unittest.main()

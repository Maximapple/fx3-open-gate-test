"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for FX3/FX3A HDMI 3:2 steps (m43..m48).

Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_GRP_JUMP, CS_MODE_THUMB, Cs
from capstone.arm import ARM_CC_AL, ARM_INS_B, ARM_INS_BX, ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
from capstone.arm_const import ARM_REG_IP, ARM_REG_PC, ARM_REG_R0, ARM_REG_R8, ARM_REG_SB, ARM_REG_SP
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ERR_FETCH_PROT,
    UC_ERR_WRITE_PROT,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x01800000
DRIVE_MODE_ADDR = 0x0127B520


def find_cpapp():
    for var in ("FX3_CPAPP_B", "FX3_CPAPP"):
        env = os.environ.get(var)
        if env and Path(env).is_file():
            return Path(env)
    cand = ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"
    return cand if cand.is_file() else None


def parse_elf64(path: Path) -> dict:
    elf = path.read_bytes()
    assert len(elf) <= 65520, f"{path.name}: {len(elf)} > 65520"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff, _ in loads if pva <= va < pva + pfsz)
    cstr = lambda off: elf[off : elf.index(b"\0", off)].decode("ascii")
    dyns = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns.append((t, v))
    dmap = {t: v for t, v in dyns}
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    assert [cstr(strtab + v) for t, v in dyns if t == 1] == ["libsencore.so"]
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms, undef = {}, set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, undef
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dmap[25], "syms": syms, "relas": relas}


def run_elf_on_ram(elf_info: dict, ram: bytearray, fail_on_write_num=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    SO_BASE, STUB_BASE, DMA_BUF, DMA_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK, STOP = 0x40000000, 0x50000000
    for b, sz in ((SO_BASE, 0x100000), (STUB_BASE, 0x1000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(b, sz)
    mu.mem_map(DMA_BUF, 0x2000, UC_PROT_READ)
    elf = elf_info["bytes"]
    for pva, pfsz, _, poff, _ in elf_info["loads"]:
        mu.mem_write(SO_BASE + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB_BASE, "_Z8dmm_freej": STUB_BASE + 16, "sen_dma_transfer": STUB_BASE + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        if r_type == 1027:
            val = SO_BASE + r_add
        elif r_type in (1025, 1026):
            val = stubs[elf_info["syms"][r_sym]] + r_add
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
        mu.mem_write(SO_BASE + r_off, struct.pack("<Q", val))

    st = {"dma_reads": [], "dma_writes": [], "alloc": 0, "files": {}, "mmap_rw": 0, "mmap_ro": 0, "dma_prot": UC_PROT_READ}
    xs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]

    def ret(v):
        mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(UC_ARM64_REG_PC, mu.reg_read(UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(DMA_PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(r) for r in xs[:4])
        if d == 0:
            assert dst == DMA_PHYS and src % 64 == 0 and n % 64 == 0 and n <= 4096
            st["dma_reads"].append((src, n))
            mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
            mu.mem_write(DMA_BUF, bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            ret(0)
        elif d == 1:
            assert src == DMA_PHYS and dst % 64 == 0 and n == 64
            st["dma_writes"].append(dst)
            if fail_on_write_num and len(st["dma_writes"]) == fail_on_write_num:
                ret(1)
                return
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = mu.mem_read(DMA_BUF, n)
            ret(0)
        else:
            raise AssertionError(f"invalid dma dir {d}")

    mu.hook_add(UC_HOOK_CODE, on_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def on_svc(*_):
        nr = mu.reg_read(UC_ARM64_REG_X8)
        a = [mu.reg_read(r) for r in xs]
        r = 0
        if nr == 56:  # openat
            p = bytearray()
            while (b := mu.mem_read(a[1] + len(p), 1)[0]) != 0:
                p.append(b)
            path = p.decode("utf8", "replace")
            if path == "/tmp_wbshd/readcheck_result.txt":
                st["files"][10] = bytearray()
                r = 10
            elif path == "/dev/mem":
                r = 11
            else:
                r = -2
        elif nr == 64:  # write
            if a[0] == 10:
                st["files"][10] += mu.mem_read(a[1], a[2])
                r = a[2]
            else:
                r = -9
        elif nr == 63:
            r = 0
        elif nr == 222:  # mmap
            assert a[4] == 11 and a[5] == (DMA_PHYS & ~0xFFF)
            if a[2] & 2:
                st["mmap_rw"] += 1
                st["dma_prot"] = UC_PROT_READ | UC_PROT_WRITE
            else:
                st["mmap_ro"] += 1
                st["dma_prot"] = UC_PROT_READ
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            r = DMA_BUF
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(UC_ARM64_REG_X0, r)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    ctor = struct.unpack("<Q", mu.mem_read(SO_BASE + elf_info["init_array_va"], 8))[0]
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["alloc"] == 0, "DMA buffer leaked"
    return st["files"][10].decode("utf8"), st


def make_ram_from_designs(cpapp=None) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    if cpapp is not None:
        img = cpapp.read_bytes()
        ram[CP_BASE - CP_RAM_BASE : CP_BASE - CP_RAM_BASE + len(img)] = img
    else:
        for fname in ("hdmi32_fx3_v1.json", "hdmi32_pro_fx3_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            seen_sites = set()
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                if a not in seen_sites:
                    seen_sites.add(a)
                    ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def apply_design_to_ram(ram: bytearray, design_name: str):
    d = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
    for s in d["sites"]:
        a = int(s["ram_address"], 16)
        ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])


def make_thumb_uc(ram: bytearray):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Enforce XN on .rodata (0xacb000..0xed4000) and .data (>= 0xed4000) matching cpapp-b.bin MMU table 0x12812c.
    mu.mem_map(0x100000, 0xACB000 - 0x100000, UC_PROT_ALL)
    mu.mem_map(0xACB000, 0xED4000 - 0xACB000, UC_PROT_READ)
    mu.mem_map(0xED4000, 0x1800000 - 0xED4000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_write(0x100000, bytes(ram[:0x1700000]))
    STACK, STUB, STOP = 0x20000000, 0x21000000, 0x22000000
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(STUB, 0x1000)
    mu.mem_map(STOP, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    return mu, STACK, STUB, STOP


def setup_fake_obj(mu, stub_base: int, dsq_code=0, dsq_active=0, aspect=2, aspect_alt=2, interlace=0):
    vtable = stub_base + 0x200
    obj = stub_base + 0xA00
    dsq_buf = stub_base + 0xA40
    mu.mem_write(obj, struct.pack("<I", vtable))
    mu.mem_write(dsq_buf, bytes([dsq_code, dsq_active, 0, 0]))
    handlers = {}
    for idx, (off, val) in enumerate((
        (0x758, dsq_buf),
        (0x468, aspect),
        (0x428, aspect_alt),
        (0x698, interlace),
    )):
        fn_addr = stub_base + 0x80 + idx * 8
        mu.mem_write(fn_addr, bytes.fromhex("704700bf"))  # bx lr; nop
        mu.mem_write(vtable + off, struct.pack("<I", fn_addr | 1))
        handlers[fn_addr] = val

    def on_stub(uc, addr, size, _):
        if addr in handlers:
            uc.reg_write(UC_ARM_REG_R0, handlers[addr])

    mu.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base + 0x80, end=stub_base + 0x100)
    return obj


def walk_thumb_cfg(ram: bytearray, entries: list, code_ranges: list, allowed_store_fn, baseline_tbb=(0x1DF7A6, 0x1DFB3A)):
    """Static Thumb-2 CFG walker checking decode integrity, PC-as-store-source, stray stores, and unguarded TBB."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    in_ranges = lambda a: any(lo <= a < hi for lo, hi in code_ranges)

    visited = set()
    decoded_insns = {}  # addr -> (size, mnemonic, op_str, bytes)
    issues = []
    work = [(e, None) for e in entries]

    while work:
        addr, cmp_state = work.pop()
        key = (addr, cmp_state)
        if key in visited or not in_ranges(addr):
            continue
        visited.add(key)

        off = addr - CP_RAM_BASE
        insns = list(md.disasm(bytes(ram[off : off + 4]), addr, count=1))
        if not insns or insns[0].address != addr:
            issues.append(("decode_failure", addr, ram[off : off + 4].hex()))
            continue
        insn = insns[0]
        mnem = insn.mnemonic
        op_str = insn.op_str
        decoded_insns[addr] = (insn.size, mnem, op_str, bytes(insn.bytes))
        next_addr = addr + insn.size

        # Check overlap with already-decoded instruction spans
        for b_off in range(1, insn.size):
            if addr + b_off in decoded_insns:
                issues.append(("mid_insn_overlap", addr, f"{mnem} {op_str}"))

        base_mnem = mnem.split(".")[0]
        is_store = base_mnem in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "push")
        if is_store:
            # Check for PC as store source
            ops = insn.operands
            src_ops = ops[:-1] if base_mnem.startswith("str") else ops
            if base_mnem == "strd":
                src_ops = ops[:2]
            for o in src_ops:
                if o.type == ARM_OP_REG and o.reg == ARM_REG_PC:
                    issues.append(("pc_store_source", addr, f"{mnem} {op_str}"))
            if not allowed_store_fn(addr, insn):
                issues.append(("stray_store", addr, f"{mnem} {op_str}"))

        # Handle TBB [pc, rX]
        if base_mnem == "tbb":
            idx_reg = insn.operands[0].mem.index
            strict_ok = (
                cmp_state is not None
                and cmp_state[0] == ARM_REG_R0
                and cmp_state[2] is True
                and cmp_state[3] is True
            )
            if not strict_ok and addr not in baseline_tbb:
                issues.append(("unguarded_tbb", addr, f"{mnem} {op_str} cmp_state={cmp_state}"))
            if cmp_state is not None and cmp_state[0] == idx_reg and cmp_state[2] is True:
                limit = cmp_state[1]
                for idx in range(limit + 1):
                    tb = ram[(addr + 4 + idx) - CP_RAM_BASE]
                    tgt = (addr + 4) + 2 * tb
                    work.append((tgt, None))
            continue

        # Control flow transitions
        if insn.id == ARM_INS_BX:
            continue
        if base_mnem == "pop" and any(o.type == ARM_OP_REG and o.reg == ARM_REG_PC for o in insn.operands):
            continue
        if insn.group(CS_GRP_JUMP) and insn.operands and insn.operands[-1].type == ARM_OP_IMM:
            tgt = insn.operands[-1].imm
            if insn.id == ARM_INS_B and insn.cc == ARM_CC_AL:
                if in_ranges(tgt):
                    work.append((tgt, None))
                continue
            # Conditional branch (b<cc>, b<cc>.w, cbz, cbnz)
            if in_ranges(tgt):
                work.append((tgt, None))
            if mnem in ("bhi", "bhi.w") and cmp_state is not None:
                next_cmp = (cmp_state[0], cmp_state[1], True, insn.size == 2)
            else:
                next_cmp = None
            work.append((next_addr, next_cmp))
            continue
        if base_mnem == "bl":
            tgt = insn.operands[0].imm
            if in_ranges(tgt):
                work.append((tgt, None))
            work.append((next_addr, None))
            continue
        if base_mnem == "blx":
            work.append((next_addr, None))
            continue

        # Track cmp rX, #imm -> bhi guard state
        next_cmp = cmp_state
        if base_mnem == "cmp" and len(insn.operands) == 2 and insn.operands[0].type == ARM_OP_REG and insn.operands[1].type == ARM_OP_IMM:
            next_cmp = (insn.operands[0].reg, insn.operands[1].imm, False, False)
        elif cmp_state is not None:
            _, written_regs = insn.regs_access()
            if cmp_state[0] in written_regs:
                next_cmp = None

        work.append((next_addr, next_cmp))

    return decoded_insns, issues


def _hdmi32_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if 0x1DF794 <= addr < 0x1DF884:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_IP and m.index == 0 and m.disp in (0, 2, 4, 6)
        return False
    if 0x1DFB18 <= addr < 0x1DFCB0:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_SB and m.index == 0 and m.disp in (2, 6)
        return False
    if 0x5FAF04 <= addr < 0x5FAFF6:
        if base_mnem == "str" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_SP and -16 <= m.disp <= 16
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_R8 and m.index == 0 and m.disp in (0xC, 0x10)
        return False
    return False


def _hdmi32_pro_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if base_mnem in ("str", "strd", "strh") and insn.operands[-1].type == ARM_OP_MEM:
        m = insn.operands[-1].mem
        if m.base == ARM_REG_SP and 0 <= m.disp <= 0x60:
            return True
    if 0x00ACA960 <= addr < 0x00ACAA90:
        if base_mnem == "strh" and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return (m.base == ARM_REG_R0 and m.index == 0 and m.disp in (0, 2, 4, 6)) or (
                m.base == ARM_REG_SP and 0 <= m.disp <= 0x60
            )
    return False


class Hdmi32Fx3Tests(unittest.TestCase):
    def test_libraries_present_pinned_and_audited(self):
        for step in ("m43", "m44", "m45", "m46", "m47", "m48"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            p = fx3_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            parse_elf64(p)

    def test_levels_unique_and_zero_design_overlap_or_fx3a_page(self):
        lvls = [fx3_run.LEVELS[k] for k in fx3_run.WRITE_STEPS]
        self.assertEqual(len(lvls), len(set(lvls)))

        ours = []
        for fname in ("hdmi32_fx3_v1.json", "hdmi32_pro_fx3_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            hdr = (HELPER / f"expected_words_{d['design']}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{d["design"]}"', hdr)
            self.assertIn("#define WORDS_ORDERED 1", hdr)
            if fname == "hdmi32_pro_fx3_v1.json":
                c0, c1 = (int(x, 16) for x in d["summary"]["cave_range"])
                self.assertGreaterEqual(c0, 0x00ACA960)
                self.assertLessEqual(c1, 0x00ACAA90)
                self.assertLess(c1, 0x00ACB000)
                self.assertEqual(int(d["guards"][0]["ram_address"], 16), 0x00ACA950)
            seen = set()
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                self.assertEqual(a % 4, 0, s)
                self.assertNotEqual(a & ~0xFFF, 0x4A8000, f"touches FX3A timestamp page: {s}")
                seen.add(a)
                ours.append((d["design"], a, a + 4))
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                n = len(bytes.fromhex(g["bytes"]))
                for sa in seen:
                    self.assertFalse(a < sa + 4 and sa < a + n, f"{fname} guard {a:#x} overlaps site {sa:#x}")

        for path in sorted(DESIGNS.glob("*.json")):
            if path.name in ("hdmi32_fx3_v1.json", "hdmi32_pro_fx3_v1.json"):
                continue
            other = json.loads(path.read_text(encoding="utf8"))
            other_ranges = []
            for p in other.get("patches", []) + other.get("sites", []):
                if p.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = p.get("ram_address") or p.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = p.get("length", len(bytes.fromhex(p["old"])) if "old" in p else 4)
                other_ranges.append((a, a + l))
            for g in other.get("guards", []):
                if g.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = g.get("ram_address") or g.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = g.get("length", len(bytes.fromhex(g["bytes"])) if "bytes" in g else 16)
                other_ranges.append((a, a + l))
            for my_name, ma, mb in ours:
                for oa, ob in other_ranges:
                    self.assertFalse(ma < ob and oa < mb, f"{my_name} [{ma:#x},{mb:#x}) overlaps {path.name} [{oa:#x},{ob:#x})")

    def test_aarch64_elf_emulation_roundtrip_and_refusals(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        elves = {k: parse_elf64(fx3_run.S3 / fx3_run.WRITE_STEPS[k][0]) for k in ("m43", "m44", "m45", "m46", "m47", "m48")}

        for check_k, apply_k, put_k in (("m43", "m44", "m45"), ("m46", "m47", "m48")):
            ram = bytearray(ram0)
            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(st["mmap_rw"], 0)
            self.assertGreaterEqual(st["mmap_ro"], 1)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: READY:", txt)

            txt, _ = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("DONE:", txt)

            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: APPLIED:", txt)

            txt, _ = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("NOTHING TO DO", txt)

            txt, _ = run_elf_on_ram(elves[put_k], ram)
            self.assertIn("DONE:", txt)

            txt, _ = run_elf_on_ram(elves[check_k], ram)
            self.assertIn("verdict: READY:", txt)
            self.assertEqual(ram, ram0)

            # Corrupt a guard -> check NOT READY & apply refuses without writing
            d = json.loads((DESIGNS / ("hdmi32_fx3_v1.json" if check_k == "m43" else "hdmi32_pro_fx3_v1.json")).read_text(encoding="utf8"))
            ga = int(d["guards"][0]["ram_address"], 16)
            bad = bytearray(ram0)
            bad[ga - CP_RAM_BASE] ^= 0xFF
            txt, _ = run_elf_on_ram(elves[check_k], bad)
            self.assertIn("verdict: NOT READY:", txt)
            txt, st = run_elf_on_ram(elves[apply_k], bad)
            self.assertIn("nothing is written", txt)
            self.assertEqual(len(st["dma_writes"]), 0)

            # Mid-apply DMA failure -> complete undo back to stock
            fail_ram = bytearray(ram0)
            txt, _ = run_elf_on_ram(elves[apply_k], fail_ram, fail_on_write_num=3)
            self.assertIn("NOT DONE:", txt)
            self.assertEqual(fail_ram, ram0)

        # Verify Unicorn UC_PROT_READ catches guest writes to the read-only DMA buffer
        probe = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        probe.mem_map(0x10000000, 0x1000)
        probe.mem_map(0x30000000, 0x1000, UC_PROT_READ)
        probe.mem_write(0x10000000, struct.pack("<II", 0x39000020, 0xD65F03C0))  # strb w0, [x1]; ret
        probe.reg_write(UC_ARM64_REG_X0, 0xEE)
        probe.reg_write(UC_ARM64_REG_X1, 0x30000000)
        with self.assertRaises(UcError) as ctx:
            probe.emu_start(0x10000000, 0x10000008)
        self.assertEqual(ctx.exception.errno, UC_ERR_WRITE_PROT)

    def test_phase1_order_and_chain_validation(self):
        d = json.loads((DESIGNS / "hdmi32_fx3_v1.json").read_text(encoding="utf8"))
        expected_m44 = [
            ("0x1df800", "0020acf8", "080c1de0"),
            ("0x1df7f8", "0020acf8", "080c21e0"),
            ("0x1df7fc", "04102de0", "0320ece7"),
            ("0x1df80c", "1de08ab2", "f4e78ab2"),
            ("0x1df808", "0200080c", "002bf7d0"),
            ("0x1df804", "0000acf8", "4ff0020e"),
            ("0x1df800", "080c1de0", "022af9d1"),
            ("0x1dfb70", "0824dfe8", "24d8dfe8"),
            ("0x1dfb6c", "26d80325", "09240728"),
            ("0x1dfb68", "88470728", "88470425"),
            ("0x1dfbcc", "04d00528", "15d00528"),
            ("0x1dfbd8", "03250824", "01250324"),
            ("0x1dfc60", "2d256824", "14252724"),
            ("0x1dfc64", "c9e70f25", "c9e72825"),
            ("0x1dfc68", "2c24c6e7", "6324c6e7"),
            ("0x5faf18", "012869d1", "012869e0"),
        ]
        got_m44 = [(s["ram_address"], s["old"], s["new"]) for s in d["sites"]]
        self.assertEqual(got_m44, expected_m44)
        # Mirrored reverse order for m45 putback: sites[15..0] with (new -> old)
        got_m45 = [(a, n, o) for a, o, n in reversed(got_m44)]
        self.assertEqual(got_m45, [(a, n, o) for a, o, n in reversed(expected_m44)])

        # Phase-1 word 080c1de0 at 0x1df800 must disassemble with Capstone to lsrs r0, r1, #16; b #0x1df840
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        dis = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(bytes.fromhex("080c1de0"), 0x1DF800)]
        self.assertEqual(dis, ["lsrs r0, r1, #0x10", "b #0x1df840"])

        # Generator chain validation rejects broken chains
        sys.path.insert(0, str(ROOT / "windows/tools/modding/fx3"))
        import gen_fx3_hdmi32  # noqa: E402
        bad_design = {
            "design": "bad_chain_test",
            "generated_by": "test",
            "status": "TEST",
            "sites": [
                {"ram_address": "0x1df800", "old": "0020acf8", "new": "080c1de0", "note": "p1"},
                {"ram_address": "0x1df800", "old": "deadbeef", "new": "022af9d1", "note": "broken"},
            ],
            "guards": [],
        }
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(AssertionError):
                gen_fx3_hdmi32.write_expected_header(bad_design, Path(td) / "unused_bad_chain.h")

    def test_aarch64_elf_two_phase_partly_resume_and_rollback(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        d = json.loads((DESIGNS / "hdmi32_fx3_v1.json").read_text(encoding="utf8"))
        elves = {k: parse_elf64(fx3_run.S3 / fx3_run.WRITE_STEPS[k][0]) for k in ("m43", "m44", "m45")}
        ram_final = bytearray(ram0)
        apply_design_to_ram(ram_final, "hdmi32_fx3_v1")

        # 1. Phase-1 PARTLY check (m43) after 1 write and after 4 writes
        for k in (1, 4):
            part = bytearray(ram0)
            for s in d["sites"][:k]:
                a = int(s["ram_address"], 16)
                part[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            txt, st = run_elf_on_ram(elves["m43"], part)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: PARTLY APPLIED:", txt)
            self.assertNotIn("!! OTHER", txt)
            self.assertIn("site 0x001df800: PARTLY", txt)
            site_lines = [ln for ln in txt.splitlines() if ln.startswith("site ")]
            self.assertEqual(len(site_lines), 15)

        # 2. Resume apply (m44) from k=1 (phase-1 only), k=4 (mid phase-1), and k=7 (phase-2 done)
        for k in (1, 4, 7):
            res = bytearray(ram0)
            for s in d["sites"][:k]:
                a = int(s["ram_address"], 16)
                res[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            txt, _ = run_elf_on_ram(elves["m44"], res)
            self.assertIn("DONE:", txt)
            self.assertEqual(res, ram_final)
            chk, _ = run_elf_on_ram(elves["m43"], res)
            self.assertIn("verdict: APPLIED:", chk)

        # 3. Resume putback (m45) from interrupted apply (k=4) and interrupted putback (m45 k=12, where 0x1df800=phase-1)
        for source_writes in (d["sites"][:4], list(reversed(d["sites"]))[:12]):
            res = bytearray(ram0) if source_writes is d["sites"][:4] else bytearray(ram_final)
            for s in source_writes:
                a = int(s["ram_address"], 16)
                val = s["new"] if source_writes is d["sites"][:4] else s["old"]
                res[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(val)
            txt, _ = run_elf_on_ram(elves["m45"], res)
            self.assertIn("DONE:", txt)
            self.assertEqual(res, ram0)
            chk, _ = run_elf_on_ram(elves["m43"], res)
            self.assertIn("verdict: READY:", chk)

        # 4. Mid-apply write-failure rollback after phase-2 already wrote 0x1df800 twice (write 8)
        fail_apply = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["m44"], fail_apply, fail_on_write_num=8)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_apply, ram0)

        # 5. Mid-putback write-failure rollback after 0x1df800 reverted to phase-1 (write 11)
        fail_put = bytearray(ram_final)
        txt, _ = run_elf_on_ram(elves["m45"], fail_put, fail_on_write_num=11)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_put, ram_final)

        # 6. Unknown bytes at 0x1df800 -> m43 NOT READY (!! OTHER) and m44/m45 refuse without writing
        bad = bytearray(ram0)
        bad[0x1DF800 - CP_RAM_BASE : 0x1DF800 - CP_RAM_BASE + 4] = bytes.fromhex("deadbeef")
        txt, _ = run_elf_on_ram(elves["m43"], bad)
        self.assertIn("verdict: NOT READY:", txt)
        self.assertIn("site 0x001df800: !! OTHER", txt)
        for step in ("m44", "m45"):
            txt, st = run_elf_on_ram(elves[step], bad)
            self.assertIn("nothing is written", txt)
            self.assertEqual(len(st["dma_writes"]), 0)

    def test_intermediate_states_cfg_and_unicorn_simulation(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX3 cpapp-b.bin not present on machine")
        ram0 = make_ram_from_designs(cpapp)
        d = json.loads((DESIGNS / "hdmi32_fx3_v1.json").read_text(encoding="utf8"))
        sites = d["sites"]
        ram_final = bytearray(ram0)
        apply_design_to_ram(ram_final, "hdmi32_fx3_v1")

        # Collect baseline stock and final instruction sets for picture_ratio + hdmi_desqueeze_ratio + crop_2x
        h32_entries = [0x1DF794, 0x1DFB18, 0x5FAF04]
        h32_ranges = [(0x1DF794, 0x1DF884), (0x1DFB18, 0x1DFCB0), (0x5FAF04, 0x5FAFF6)]
        stock_insns, stock_issues = walk_thumb_cfg(ram0, h32_entries, h32_ranges, _hdmi32_allowed_store)
        final_insns, final_issues = walk_thumb_cfg(ram_final, h32_entries, h32_ranges, _hdmi32_allowed_store)
        self.assertEqual(stock_issues, [])
        self.assertEqual(final_issues, [])

        # Prove our CFG walker catches the old unchained order's torn states & unguarded TBB
        old_order = [
            ("0x1df7f8", "080c21e0"), ("0x1df7fc", "0320ece7"), ("0x1df80c", "f4e78ab2"),
            ("0x1df808", "002bf7d0"), ("0x1df804", "4ff0020e"), ("0x1df800", "022af9d1"),
            ("0x1dfb68", "88470425"), ("0x1dfb6c", "09240728"), ("0x1dfb70", "24d8dfe8"),
        ]
        old_ram = bytearray(ram0)
        old_issue_kinds = set()
        for addr_s, val_s in old_order:
            a = int(addr_s, 16)
            old_ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(val_s)
            _, issues_k = walk_thumb_cfg(old_ram, h32_entries, h32_ranges, _hdmi32_allowed_store)
            old_issue_kinds.update(k for k, _, _ in issues_k)
        self.assertIn("stray_store", old_issue_kinds)
        self.assertIn("pc_store_source", old_issue_kinds)
        self.assertIn("unguarded_tbb", old_issue_kinds)

        # Build all 17 apply states (k=0..16) and all 17 putback states (k=0..16)
        apply_states = [bytearray(ram0)]
        for s in sites:
            nxt = bytearray(apply_states[-1])
            a = int(s["ram_address"], 16)
            nxt[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            apply_states.append(nxt)
        self.assertEqual(apply_states[-1], ram_final)

        putback_states = [bytearray(ram_final)]
        for s in reversed(sites):
            nxt = bytearray(putback_states[-1])
            a = int(s["ram_address"], 16)
            nxt[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            putback_states.append(nxt)
        self.assertEqual(putback_states[-1], ram0)

        expected_phase1 = {
            0x1DF800: (2, "lsrs", "r0, r1, #0x10", bytes.fromhex("080c")),
            0x1DF802: (2, "b", "#0x1df840", bytes.fromhex("1de0")),
        }

        for direction, states in (("apply", apply_states), ("putback", putback_states)):
            for k, ram_k in enumerate(states):
                insns_k, issues_k = walk_thumb_cfg(ram_k, h32_entries, h32_ranges, _hdmi32_allowed_store)
                self.assertEqual(issues_k, [], f"{direction} k={k} CFG issues: {issues_k}")

                # Check every reachable instruction is stock, final, or planned phase-1 at 0x1df800..0x1df802
                for addr, val in insns_k.items():
                    if val == stock_insns.get(addr) or val == final_insns.get(addr):
                        continue
                    self.assertIn(addr, expected_phase1, f"{direction} k={k} unexpected insn @ {addr:#x}: {val}")
                    self.assertEqual(val, expected_phase1[addr], f"{direction} k={k} bad phase-1 @ {addr:#x}: {val}")

                # Unicorn functional execution at intermediate state k
                mu, STACK, STUB, STOP = make_thumb_uc(ram_k)
                rect_buf = STUB + 0x900
                guard_sentinel = bytes.fromhex("a55a5aa5") * 4
                mu.mem_write(rect_buf - 16, guard_sentinel)
                mu.mem_write(rect_buf + 8, guard_sentinel)

                def call_pict(panel_w, panel_h, panel_type, aspect_idx, fit):
                    sp = STACK + 0x10000
                    mu.mem_write(rect_buf, b"\x00" * 8)
                    mu.mem_write(sp, struct.pack("<II", fit, rect_buf))
                    mu.reg_write(UC_ARM_REG_SP, sp)
                    mu.reg_write(UC_ARM_REG_R1, (panel_h << 16) | panel_w)
                    mu.reg_write(UC_ARM_REG_R2, panel_type)
                    mu.reg_write(UC_ARM_REG_R3, aspect_idx)
                    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
                    mu.emu_start(0x1DF794 | 1, STOP, count=5000)
                    self.assertEqual(mu.mem_read(rect_buf - 16, 16), guard_sentinel)
                    self.assertEqual(mu.mem_read(rect_buf + 8, 16), guard_sentinel)
                    return struct.unpack("<4H", mu.mem_read(rect_buf, 8))

                # Full-rect paths & LCD letterbox must always behave cleanly across all 17 intermediate states
                self.assertEqual(call_pict(1920, 1080, 2, 2, 2), (0, 0, 1920, 1080), f"{direction} k={k}")
                self.assertEqual(call_pict(1920, 1080, 2, 2, 1), (0, 0, 1920, 1080), f"{direction} k={k}")
                self.assertEqual(call_pict(1440, 1080, 1, 0, 0), (0, 0, 1440, 1080), f"{direction} k={k}")
                self.assertEqual(call_pict(1440, 1080, 1, 2, 3), (0, 135, 1440, 810), f"{direction} k={k}")
                hdmi_rect = call_pict(1920, 1080, 2, 2, 0)
                is_phase2 = (k >= 7) if direction == "apply" else (k < 10)
                self.assertEqual(hdmi_rect, (150, 0, 1620, 1080) if is_phase2 else (0, 0, 1920, 1080), f"{direction} k={k}")

                # Desqueeze execution across all 4 codes & aspect values (0, 2 -> noop; 3, 8, 9 -> scaled)
                for code, out_w, stock_yh, final_yh in (
                    (1, 1920, (124, 832), (48, 984)),
                    (2, 1920, (180, 720), (114, 852)),
                    (3, 1920, (212, 656), (152, 776)),
                    (4, 1920, (180, 720), (220, 640)),
                    (1, 1620, (190, 700), (124, 832)),
                    (2, 1620, (236, 608), (180, 720)),
                    (3, 1620, (264, 552), (212, 656)),
                    (4, 1620, (236, 608), (270, 540)),
                ):
                    for aspect_val in (0, 3, 8, 9):
                        mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram_k)
                        obj = setup_fake_obj(mu2, STUB2, dsq_code=code, dsq_active=1, aspect=aspect_val, aspect_alt=2, interlace=0)
                        out_r = STUB2 + 0x900
                        mu2.mem_write(out_r - 16, guard_sentinel)
                        mu2.mem_write(out_r, struct.pack("<4H", (1920 - out_w) // 2, 0, out_w, 1080))
                        mu2.mem_write(out_r + 8, guard_sentinel)
                        sp2 = STACK2 + 0x10000
                        mu2.mem_write(sp2, struct.pack("<I", obj))
                        mu2.reg_write(UC_ARM_REG_SP, sp2)
                        mu2.reg_write(UC_ARM_REG_R2, (1080 << 16) | 1920)
                        mu2.reg_write(UC_ARM_REG_R3, out_r)
                        mu2.reg_write(UC_ARM_REG_LR, STOP2 | 1)
                        mu2.emu_start(0x1DFB18 | 1, STOP2, count=10000)
                        self.assertEqual(mu2.mem_read(out_r - 16, 16), guard_sentinel)
                        self.assertEqual(mu2.mem_read(out_r + 8, 16), guard_sentinel)
                        _, y, _, h = struct.unpack("<4H", mu2.mem_read(out_r, 8))
                        if aspect_val == 0 and code != 4:
                            self.assertEqual((y, h), (0, 1080), f"{direction} k={k} code={code} aspect=0")
                        else:
                            split_165 = (code == 3) and ((direction == "apply" and k == 14) or (direction == "putback" and k == 2))
                            if split_165:
                                exp_split = (65204, 1744) if out_w == 1920 else (65340, 1472)
                                self.assertEqual((y, h), exp_split, f"{direction} k={k} code={code} out_w={out_w}")
                            else:
                                self.assertIn((y, h), (stock_yh, final_yh), f"{direction} k={k} code={code} out_w={out_w} aspect={aspect_val}")

        # Also check all intermediate states (apply + putback) of every other ordered design (hdmi32_pro_fx3_v1)
        pro_entries = [0x1DF984, 0x5F934C, 0x5F9468]
        pro_ranges = [(0x1DF984, 0x1DF9D4), (0x5F934C, 0x5F9374), (0x5F9468, 0x5F9490), (0x00ACA960, 0x00ACAA90)]
        for path in sorted(DESIGNS.glob("*.json")):
            other = json.loads(path.read_text(encoding="utf8"))
            if not other.get("ordered") or path.name == "hdmi32_fx3_v1.json":
                continue
            self.assertEqual(path.name, "hdmi32_pro_fx3_v1.json")
            cur = bytearray(ram0)
            _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
            self.assertEqual(issues, [])
            for k, s in enumerate(other["sites"], 1):
                a = int(s["ram_address"], 16)
                cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
                _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
                self.assertEqual(issues, [], f"{path.name} apply k={k}: {issues}")
            for k, s in enumerate(reversed(other["sites"]), 1):
                a = int(s["ram_address"], 16)
                cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
                _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
                self.assertEqual(issues, [], f"{path.name} putback k={k}: {issues}")

    def test_arm32_picture_ratio_hdmi_desqueeze_and_crop(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX3 cpapp-b.bin not present on machine")
        ram = make_ram_from_designs(cpapp)
        apply_design_to_ram(ram, "hdmi32_fx3_v1")
        mu, STACK, STUB, STOP = make_thumb_uc(ram)
        rect_buf = STUB + 0x900

        def call_picture_ratio(panel_w, panel_h, panel_type, aspect_idx, fit):
            sp = STACK + 0x10000
            mu.mem_write(rect_buf, b"\x00" * 8)
            mu.mem_write(sp, struct.pack("<II", fit, rect_buf))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R1, (panel_h << 16) | panel_w)
            mu.reg_write(UC_ARM_REG_R2, panel_type)
            mu.reg_write(UC_ARM_REG_R3, aspect_idx)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1DF794 | 1, STOP, count=5000)
            return struct.unpack("<4H", mu.mem_read(rect_buf, 8))

        self.assertEqual(call_picture_ratio(1920, 1080, 2, 2, 0), (150, 0, 1620, 1080))
        self.assertEqual(call_picture_ratio(3840, 2160, 2, 2, 0), (300, 0, 3240, 2160))
        self.assertEqual(call_picture_ratio(1920, 1080, 2, 2, 2), (0, 0, 1920, 1080))
        self.assertEqual(call_picture_ratio(1440, 1080, 1, 2, 3), (0, 135, 1440, 810))

        # Test hdmi_desqueeze_ratio (0x1dfb18) across all 4 stock codes on 1920x1080 (active 1620) & 3840x2160 (active 3240)
        for code, out_w, panel_w, panel_h, exp_y, exp_h in (
            (1, 1920, 1920, 1080, 48, 984),
            (2, 1920, 1920, 1080, 114, 852),
            (3, 1920, 1920, 1080, 152, 776),
            (4, 1920, 1920, 1080, 220, 640),
            (1, 1620, 1920, 1080, 124, 832),
            (2, 1620, 1920, 1080, 180, 720),
            (3, 1620, 1920, 1080, 212, 656),
            (4, 1620, 1920, 1080, 270, 540),
            (1, 3840, 3840, 2160, 96, 1968),
            (2, 3840, 3840, 2160, 226, 1708),
            (3, 3840, 3840, 2160, 304, 1552),
            (4, 3840, 3840, 2160, 440, 1280),
        ):
            mu, STACK, STUB, STOP = make_thumb_uc(ram)
            obj = setup_fake_obj(mu, STUB, dsq_code=code, dsq_active=1, aspect=8, aspect_alt=2, interlace=0)
            out_r = STUB + 0x900
            mu.mem_write(out_r, struct.pack("<4H", (panel_w - out_w) // 2, 0, out_w, panel_h))
            sp = STACK + 0x10000
            mu.mem_write(sp, struct.pack("<I", obj))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R2, (panel_h << 16) | panel_w)
            mu.reg_write(UC_ARM_REG_R3, out_r)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1DFB18 | 1, STOP, count=10000)
            _, y, _, h = struct.unpack("<4H", mu.mem_read(out_r, 8))
            self.assertEqual((y, h), (exp_y, exp_h), f"code={code} out_w={out_w}")

        # Verify 2.0x 4:3 centre crop at 0x5faf04 is disabled cleanly
        mu, STACK, STUB, STOP = make_thumb_uc(ram)
        obj = setup_fake_obj(mu, STUB, dsq_code=4, dsq_active=1)
        rect_a = STUB + 0xB00
        rect_b = STUB + 0xB80
        mu.mem_write(rect_a, b"\x00" * 8 + struct.pack("<HHHHHH", 1920, 1080, 0, 0, 1920, 1080))
        mu.mem_write(rect_b, b"\x00" * 0x20)
        mu.reg_write(UC_ARM_REG_R0, rect_a)
        mu.reg_write(UC_ARM_REG_R1, rect_b)
        mu.reg_write(UC_ARM_REG_R2, obj)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(0x5FAF04 | 1, STOP, count=5000)
        crop_w = struct.unpack_from("<H", mu.mem_read(rect_a, 0x14), 0x10)[0]
        self.assertEqual(crop_w, 1920)

    def test_arm32_hdmi32_pro_cave_and_hooks(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("FX3 cpapp-b.bin not present on machine")
        d = json.loads((DESIGNS / "hdmi32_pro_fx3_v1.json").read_text(encoding="utf8"))
        cave_addr = int(d["summary"]["cave_range"][0], 16)

        ram = make_ram_from_designs(cpapp)
        apply_design_to_ram(ram, "hdmi32_pro_fx3_v1")
        mu, STACK, STUB, STOP = make_thumb_uc(ram)

        # Verify XN=1 enforcement on .rodata (>= 0xacb000) catches any non-.text cave placement
        for xn_target in (0x00ACB000, 0x00B5FB00):
            mu_xn, _, _, STOP_XN = make_thumb_uc(ram)
            with self.assertRaises(UcError) as ctx:
                mu_xn.emu_start(xn_target | 1, STOP_XN, count=10)
            self.assertEqual(ctx.exception.errno, UC_ERR_FETCH_PROT)

        # Test pillarbox_rect_3x2 directly @ cave_addr (first function in cave)
        rect_p = STUB + 0x900
        for (x, y, w, h), exp in (
            ((0, 0, 1920, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 3840, 2160), (300, 0, 3240, 2160)),
            ((150, 0, 1620, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 1440, 1080), (0, 60, 1440, 960)),
        ):
            mu.mem_write(rect_p, struct.pack("<4H", x, y, w, h))
            mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, rect_p)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(cave_addr | 1, STOP, count=2000)
            self.assertEqual(struct.unpack("<4H", mu.mem_read(rect_p, 8)), exp)

        # Test Hook 1 @ 0x1df994 (stops at 0x1df9c6 for normal/3:2, stops at 0x1df9aa when desqueeze active!)
        for drv, applied_h32, panel_sl, osd_flag, dsq_on, exp_rect, exp_stop in (
            (0x08C0, False, 4, 0, False, (150, 0, 1620, 1080), 0x1DF9C6),
            (0x28C0, False, 4, 0, False, (150, 0, 1620, 1080), 0x1DF9C6),
            (0x0820, False, 4, 0, False, (150, 0, 1620, 1080), 0x1DF9C6),
            (0x0810, True,  4, 0, False, (150, 0, 1620, 1080), 0x1DF9C6),
            (0x0810, False, 4, 0, False, (0, 0, 1920, 1080),   0x1DF9C6),  # stock drive mode & hdmi32 off -> 0x1df9a0->0x60eb6e->0x1df9c6 untouched
            (0x08C0, False, 4, 0, True,  (0, 0, 1920, 1080),   0x1DF9AA),  # de-squeeze ON -> passes to stock 0x1df9aa
            (0x08C0, False, 1, 0, False, (0, 0, 1920, 1080),   0x1DF9C6),  # non-HDMI sl != 4 -> untouched
            (0x08C0, False, 4, 1, False, (0, 0, 1920, 1080),   0x1DF9C6),  # osd_flag != 0 -> untouched
        ):
            r2 = bytearray(ram)
            if applied_h32:
                apply_design_to_ram(r2, "hdmi32_fx3_v1")
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(r2)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_active=(1 if dsq_on else 0))
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x30, struct.pack("<H", osd_flag))
            mu2.mem_write(sp + 0x38, struct.pack("<4H", 0, 0, 1920, 1080))
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_R10, panel_sl)
            mu2.reg_write(UC_ARM_REG_R9, obj)
            mu2.emu_start(0x1DF994 | 1, exp_stop, count=5000)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_PC), exp_stop)
            self.assertEqual(struct.unpack("<4H", mu2.mem_read(sp + 0x38, 8)), exp_rect)

        # Test Hook 2a @ 0x5f935c + Hook 2b @ 0x5f9478
        for panel_aspect, drv, dsq_on, exp_rect in (
            (2, 0x08C0, False, (150, 0, 1620, 1080)),  # 16:9 HDMI open gate -> 3:2
            (0, 0x08C0, False, (0, 0, 1440, 1080)),    # 4:3 rear/EVF -> untouched
            (2, 0x0810, False, (0, 0, 1920, 1080)),    # stock drive mode -> untouched
            (2, 0x08C0, True,  (0, 0, 1920, 1080)),    # de-squeeze active -> untouched
        ):
            w_init = 1440 if panel_aspect == 0 else 1920
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_active=(1 if dsq_on else 0))
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x30, struct.pack("<4H", 0, 0, w_init, 1080))
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_R0, panel_aspect)
            mu2.reg_write(UC_ARM_REG_R4, obj)
            # Step 2a: 0x5f935c..0x5f9360
            mu2.emu_start(0x5F935C | 1, 0x5F9360, count=500)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_R8), panel_aspect)
            # Step 2b: 0x5f9478..0x5f947c
            mu2.emu_start(0x5F9478 | 1, 0x5F947C, count=5000)
            self.assertEqual(struct.unpack("<4H", mu2.mem_read(sp + 0x30, 8)), exp_rect)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_R0), exp_rect[2])

    def test_fx3_apply_cli_selftest_and_dry_run(self):
        apply_py = CT6 / "fx3_apply.py"
        for argv in (
            ["hdmi32-check", "--selftest"],
            ["hdmi32", "--selftest"],
            ["hdmi32-putback", "--selftest"],
            ["hdmi32-pro-check", "--selftest"],
            ["hdmi32-pro", "--selftest"],
            ["hdmi32-pro-putback", "--selftest"],
            ["apply", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["putback", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["hdmi32", "--dry-run"],
            ["hdmi32-pro", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, str(apply_py)] + argv, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{argv}: {r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()

"""Prepare the offline test of the FX3 7.02 start-up loader: build stand-in libs and capture step models.

  FX3_DEV=/path/to/0700_part_image/dev python3 -B prepare_emu.py

1. Compiles into emu/out/:
     libosal_uipc.so        model_osal.c (AArch64 glibc D-Bus/UIPC stand-in for /usr/lib/libosal_uipc.so)
     fx3boot_hook_broken.so fx3boot_hook.c with -DBROKEN_CLAIM (for AGENTS.md section 5.3 broken-claim test)
     btproperty.elf         btproperty_stub.c (stand-in for /usr/bin/btproperty.elf in startBTCore.sh)
2. Runs each of the 6 pinned coprocessor step libraries (L5, L16, S16, H5, N16, K16)
   in Unicorn against FX3 7.02 cpapp-b.bin + seeded runtime tables + NTSC/PAL stored records,
   verifies every byte changed matches the expected header and zero unexpected bytes move,
   and writes emu/out/model_<STEP>.json.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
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

HERE = Path(__file__).resolve().parent
SD = HERE.parent
KIT = SD.parent
HELPER = KIT.parent / "helper"
REPO = KIT.parents[4]
OUT = HERE / "out"

DEV = Path(os.environ["FX3_DEV"]) if os.environ.get("FX3_DEV") else REPO / "work/extracted/fx3_702/0700_part_image/dev"
CPAPP_PATH = next(p for p in (DEV / "nflasha8_unpacked/cpapp-b.bin", DEV / "nflasha8/cpapp-b.bin") if p.is_file())
DES_DIR = REPO / "windows/tools/modding/designs"
REF_PATH = KIT / "fx3_reference.json"

CP_RAM_BASE = 0x000C0000
CP_RAM_END = 0x02700000
CP_RAM_SIZE = CP_RAM_END - CP_RAM_BASE
IMG_BASE = 0x00108000
REC_BASE = 0x01FDD574
REC_SIZE = 0x15C
NMODES = 40
IDS_ADDR = 0x00C53790
IMAGER_ADDR = 0x0127AB68
CTRL_PTR = 0x01500000
CTRL_DRVPARAM = 0x698
OBJ_PTR = 0x01500800
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"

STEP_SPEC = {
    "L5":  ("sites", 0, HELPER / "expected_sites_ogsq_fx3_v2.h"),
    "L16": ("words", 0, HELPER / "expected_words_outsz2560_fx3_v1.h"),
    "S16": ("words", 0, HELPER / "expected_words_lcd32dsq_fx3_v1.h"),
    "H5":  ("sites", 0, HELPER / "expected_sites_ogh2816_fx3_v1.h"),
    "N16": ("words", 0, HELPER / "expected_words_dmm7slot_fx3_v2.h"),
    "K16": ("words", 0, HELPER / "expected_words_outsz4224_fx3_v1.h"),
}


def _zig_cc():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    return [sys.executable, "-m", "ziglang", "cc"]


def compile_helpers():
    zig = _zig_cc()
    cmd_osal = zig + [
        "-target", "aarch64-linux-gnu.2.25", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-g0", "-s", "-Wl,-soname,libosal_uipc.so",
        str(HERE / "model_osal.c"), "-o", str(OUT / "libosal_uipc.so"),
    ]
    r = subprocess.run(cmd_osal, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("STOP: model_osal.c did not compile:\n" + r.stderr)

    cmd_broken = zig + [
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
        "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
        "-DBROKEN_CLAIM", "-Wl,-soname,fx3boot_hook.so",
        "-I", str(SD), str(SD / "fx3boot_hook.c"), "-o", str(OUT / "fx3boot_hook_broken.so"),
    ]
    r = subprocess.run(cmd_broken, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("STOP: fx3boot_hook.c (-DBROKEN_CLAIM) did not compile:\n" + r.stderr)

    cmd_bt = zig + [
        "-target", "aarch64-linux-gnu.2.25", "-O1", "-Wall", "-Wextra", "-Werror",
        "-g0", "-s", str(HERE / "btproperty_stub.c"), "-o", str(OUT / "btproperty.elf"),
    ]
    r = subprocess.run(cmd_bt, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("STOP: btproperty_stub.c did not compile:\n" + r.stderr)


def _parse_int_list(text):
    return [int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", text)]


def _parse_3d_bytes(txt: str, name: str):
    """Parse static const u8 <name>[N_RECS][REC_VARIANTS][REC_BYTES] = { ... };"""
    m = re.search(rf"{name}\[N_RECS\]\[REC_VARIANTS\]\[REC_BYTES\]\s*=\s*\{{(.*?)\}};", txt, re.S)
    assert m, name
    body = m.group(1)
    recs = []
    # Split per mode: { { ... }, { ... } }
    depth = 0
    mode_start = None
    for i, ch in enumerate(body):
        if ch == "{":
            if depth == 0:
                mode_start = i + 1
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and mode_start is not None:
                variants = []
                for inner in re.findall(r"\{([^{}]+)\}", body[mode_start:i]):
                    variants.append(_parse_int_list(inner))
                recs.append(variants)
                mode_start = None
    return recs


def parse_allowed(kind, hdr_path: Path, recs_by_mode: dict, hz: int = 0) -> dict:
    txt = hdr_path.read_text(encoding="utf8")
    allowed = {}

    def put_bytes(addr: int, old_b: bytes, new_b: bytes):
        for i, (ob, nb) in enumerate(zip(old_b, new_b)):
            if ob != nb:
                allowed[addr + i] = (ob, nb)

    if kind == "words":
        m = re.search(r"ram_words\[\]\s*=\s*\{(.*?)\};", txt, re.S)
        assert m, hdr_path.name
        for addr_s, old_s, new_s in re.findall(r"\{\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*\{([^}]+)\}\s*,\s*\{([^}]+)\}\s*\}", m.group(1)):
            put_bytes(int(addr_s, 0), bytes(_parse_int_list(old_s)), bytes(_parse_int_list(new_s)))
        return allowed

    assert kind == "sites", kind
    arrays = {}
    for name, body in re.findall(r"static const (?:u8|unsigned short) (\w+)\[\w+\]\s*=\s*\{([^}]+)\};", txt):
        arrays[name] = _parse_int_list(body)
    msites = re.search(r"cp_sites\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    assert msites, hdr_path.name
    for addr_s, len_s, old_name, new_name, offs_name, _ in re.findall(
        r"\{\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(\d+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\d+)\s*\}",
        msites.group(1),
    ):
        addr = int(addr_s, 0)
        ln = int(len_s)
        ob = bytes(arrays[old_name][:ln])
        nb = bytes(arrays[new_name][:ln])
        if offs_name != "0":
            for off in arrays[offs_name]:
                if ob[off] != nb[off]:
                    allowed[addr + off] = (ob[off], nb[off])
        else:
            put_bytes(addr, ob, nb)

    rec_offs = arrays["rec_offs"]
    mmodes = re.search(r"rec_modes\[N_RECS\]\s*=\s*\{([^}]+)\};", txt)
    assert mmodes, hdr_path.name
    modes = _parse_int_list(mmodes.group(1))
    rec_stock = _parse_3d_bytes(txt, "rec_stock")
    rec_new = _parse_3d_bytes(txt, "rec_new")
    for k, mode_id in enumerate(modes):
        ridx, _ = recs_by_mode[mode_id]
        raddr = REC_BASE + ridx * REC_SIZE
        rold = rec_stock[k][hz]
        rnew = rec_new[k][hz]
        for off, ob, nb in zip(rec_offs, rold, rnew):
            if ob != nb:
                allowed[raddr + off] = (ob, nb)
    return allowed


def parse_seed_chunks(hdr_path: Path):
    """Return [(ram_addr, stock_bytes)] from words expected headers."""
    txt = hdr_path.read_text(encoding="utf8")
    chunks = []
    mw = re.search(r"ram_words\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    if mw:
        for addr_s, old_s, _ in re.findall(r"\{\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*\{([^}]+)\}\s*,\s*\{([^}]+)\}\s*\}", mw.group(1)):
            chunks.append((int(addr_s, 0), bytes(_parse_int_list(old_s))))
    mg = re.search(r"ram_guards\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    if mg:
        for addr_s, len_s, bytes_s in re.findall(r"\{\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(\d+)\s*,\s*\{([^}]+)\}\s*\}", mg.group(1)):
            chunks.append((int(addr_s, 0), bytes(_parse_int_list(bytes_s)[:int(len_s)])))
    return chunks


def load_fx3_records(system: str = "ntsc") -> dict:
    """Return {mode_id: (index, stock_bytes)} matching ogsq_fx3_v2 + fx3_reference.json."""
    ref = json.loads(REF_PATH.read_text(encoding="utf8"))
    og = json.loads((DES_DIR / "ogsq_fx3_v2.json").read_text(encoding="utf8"))
    mode_ids = [int(x, 16) for x in ref["mode_ids"]]
    em = ref["emulated_stock_records"]
    out = {}
    for idx, mid in enumerate(mode_ids):
        hex_s = em[f"0x{mid:x}"]
        out[mid] = (idx, bytes.fromhex(hex_s))
    for k, v in og["stored_records"].items():
        mid = int(k, 16)
        idx = v["index"]
        out[mid] = (idx, bytes.fromhex(v[system]["stock"]))
    return out


def build_stock_ram(img: bytes, seed_chunks: list, recs_by_mode: dict) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    ram[IMG_BASE - CP_RAM_BASE : IMG_BASE - CP_RAM_BASE + len(img)] = img

    for addr, b in seed_chunks:
        if IMG_BASE <= addr < IMG_BASE + len(img):
            assert ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + len(b)] == b, f"image mismatch at {hex(addr)}"
        else:
            ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + len(b)] = b

    for _, (idx, rec_bytes) in recs_by_mode.items():
        addr = REC_BASE + idx * REC_SIZE
        ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + REC_SIZE] = rec_bytes
    struct.pack_into("<I", ram, IMAGER_ADDR - CP_RAM_BASE, CTRL_PTR)
    struct.pack_into("<I", ram, (CTRL_PTR + CTRL_DRVPARAM) - CP_RAM_BASE, OBJ_PTR)
    struct.pack_into("<6I", ram, OBJ_PTR - CP_RAM_BASE, 0x00C5501C, NMODES, IDS_ADDR, 0, REC_BASE, 0x00C53830)
    return ram


def load_elf(path: Path):
    elf = path.read_bytes()
    assert len(elf) <= 65520 and elf[:4] == b"\x7fELF", path.name
    e_phoff, = struct.unpack_from("<Q", elf, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None, path.name

    def va_to_off(va: int) -> int:
        for pva, pfsz, _, poff, _ in loads:
            if pva <= va < pva + pfsz:
                return poff + (va - pva)
        raise KeyError(hex(va))

    dyns = {}
    rel_list = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns[t] = v

    str_off = va_to_off(dyns[5])
    sym_off = va_to_off(dyns[6])
    _, nchain = struct.unpack_from("<II", elf, va_to_off(dyns[4]))
    syms = {}
    for i in range(nchain):
        st_name, = struct.unpack_from("<I", elf, sym_off + i * 24)
        if st_name:
            end = elf.find(b"\x00", str_off + st_name)
            assert end >= 0 and end - (str_off + st_name) <= 256
            syms[i] = elf[str_off + st_name : end].decode("ascii")
        else:
            syms[i] = ""

    for btag, stag in ((7, 8), (23, 2)):
        if btag in dyns:
            roff = va_to_off(dyns[btag])
            for j in range(0, dyns[stag], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + j)
                rel_list.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dyns[25], "syms": syms, "relas": rel_list}


def run_step_in_unicorn(so_path: Path, ram: bytearray, stock_img: bytes):
    info = load_elf(so_path)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (0x3 << 20))

    LOAD_BASE, STUB_BASE, BUF_VA, BUF_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK_BASE, STACK_SIZE, STOP_ADDR = 0x40000000, 0x00100000, 0x50000000
    for a, s in ((LOAD_BASE, 0x100000), (STUB_BASE, 0x1000), (BUF_VA, 0x2000), (STACK_BASE, STACK_SIZE), (STOP_ADDR, 0x1000)):
        mu.mem_map(a, s)

    raw = info["bytes"]
    for pva, pfsz, _, poff, _ in info["loads"]:
        mu.mem_write(LOAD_BASE + pva, raw[poff : poff + pfsz])

    stubs = {"_Z9dmm_allocjPj": STUB_BASE + 0x00, "_Z8dmm_freej": STUB_BASE + 0x10, "sen_dma_transfer": STUB_BASE + 0x20}
    ret_insn = struct.pack("<I", 0xD65F03C0)
    for va in stubs.values():
        mu.mem_write(va, ret_insn)
    for r_off, r_type, r_sym, r_add in info["relas"]:
        if r_type == 1027:
            mu.mem_write(LOAD_BASE + r_off, struct.pack("<Q", (LOAD_BASE + r_add) & 0xFFFFFFFFFFFFFFFF))
        elif r_type in (1025, 1026):
            nm = info["syms"][r_sym]
            mu.mem_write(LOAD_BASE + r_off, struct.pack("<Q", stubs[nm]))
        else:
            raise AssertionError(f"unsupported reloc {r_type}")

    ctor = struct.unpack("<Q", mu.mem_read(LOAD_BASE + info["init_array_va"], 8))[0]
    before_snap = bytes(ram)
    touched_pages = set()
    state = {"handles": {}, "next_h": 1, "out_open": False, "mmap": False, "result": bytearray()}

    def page_mark(addr: int, n: int):
        a = addr & ~0xFFF
        end = (addr + n + 0xFFF) & ~0xFFF
        while a < end:
            touched_pages.add(a)
            a += 0x1000

    def hook_alloc(uc, _a, _s, _u):
        sz = uc.reg_read(UC_ARM64_REG_X0)
        hp = uc.reg_read(UC_ARM64_REG_X1)
        assert 0 < sz <= 0x2000, sz
        h = state["next_h"]
        state["next_h"] += 1
        state["handles"][h] = True
        uc.mem_write(hp, struct.pack("<I", h))
        uc.reg_write(UC_ARM64_REG_X0, BUF_PHYS)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def hook_free(uc, _a, _s, _u):
        h = uc.reg_read(UC_ARM64_REG_X0)
        assert state["handles"].get(h) is True, h
        state["handles"][h] = False
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def hook_dma(uc, _a, _s, _u):
        d, src, dst, n = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        assert n % 64 == 0 and 0 < n <= 4096 and d in (0, 1)
        if d == 0:
            assert CP_RAM_BASE <= src and src + n <= CP_RAM_END, hex(src)
            assert BUF_PHYS <= dst and dst + n <= BUF_PHYS + 4096, hex(dst)
            page_mark(src, n)
            uc.mem_write(BUF_VA + (dst - BUF_PHYS), bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
        else:
            assert BUF_PHYS <= src and src + n <= BUF_PHYS + 4096, hex(src)
            assert CP_RAM_BASE <= dst and dst + n <= CP_RAM_END, hex(dst)
            page_mark(dst, n)
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = bytes(uc.mem_read(BUF_VA + (src - BUF_PHYS), n))
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, hook_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, hook_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def read_cstr(va: int) -> str:
        out = bytearray()
        while len(out) < 512:
            b = mu.mem_read(va + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def hook_svc(uc, _intno, _u):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        a0, a1, a2 = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)
        if nr == 56:
            p = read_cstr(a1)
            if p == RESULT_PATH:
                state["out_open"] = True
                uc.reg_write(UC_ARM64_REG_X0, 10)
            elif p == "/dev/mem":
                uc.reg_write(UC_ARM64_REG_X0, 11)
            elif p.startswith("/proc/") or p.startswith("/sys/"):
                uc.reg_write(UC_ARM64_REG_X0, 12)
            else:
                raise AssertionError(f"unexpected openat {p!r}")
        elif nr == 57:
            if a0 == 10:
                state["out_open"] = False
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (61, 63):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            assert a0 == 10 and state["out_open"]
            state["result"].extend(uc.mem_read(a1, a2))
            uc.reg_write(UC_ARM64_REG_X0, a2)
        elif nr == 175:
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 222:
            assert uc.reg_read(UC_ARM64_REG_X4) == 11 and uc.reg_read(UC_ARM64_REG_X5) == BUF_PHYS
            state["mmap"] = True
            uc.reg_write(UC_ARM64_REG_X0, BUF_VA)
        elif nr == 215:
            assert a0 == BUF_VA and state["mmap"]
            state["mmap"] = False
            uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unhandled svc {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
    mu.emu_start(ctor, STOP_ADDR, count=80_000_000)
    assert all(not v for v in state["handles"].values()) and not state["mmap"] and not state["out_open"]

    def page_slice(buf: bytes, paddr: int) -> bytes:
        o = paddr - CP_RAM_BASE
        return bytes(buf[o : o + 0x1000])

    def page_from_img(paddr: int) -> bytes:
        out = bytearray(0x1000)
        for i in range(0x1000):
            io = (paddr + i) - IMG_BASE
            if 0 <= io < len(stock_img):
                out[i] = stock_img[io]
        return bytes(out)

    before_pages, after_pages = {}, {}
    for paddr in sorted(touched_pages):
        bp = page_slice(before_snap, paddr)
        ap = page_slice(ram, paddr)
        if bp != ap or bp != page_from_img(paddr):
            before_pages["%x" % paddr] = bp.hex()
            after_pages["%x" % paddr] = ap.hex()

    changed = {}
    for i, (ob, nb) in enumerate(zip(before_snap, ram)):
        if ob != nb:
            changed[CP_RAM_BASE + i] = (ob, nb)

    return state["result"].decode("utf8", "replace"), before_pages, after_pages, changed


def main():
    OUT.mkdir(exist_ok=True)
    compile_helpers()
    print("PASS compile stand-in libs: libosal_uipc.so, fx3boot_hook_broken.so, btproperty.elf")

    img = CPAPP_PATH.read_bytes()
    ntsc_recs = load_fx3_records("ntsc")
    pal_recs = load_fx3_records("pal")

    seed_chunks = []
    for step, (kind, _hz, hdr) in STEP_SPEC.items():
        if kind == "words":
            seed_chunks.extend(parse_seed_chunks(hdr))

    for step, (kind, hz, hdr) in STEP_SPEC.items():
        so_path = SD / f"libJit_fx3_{step}.so"
        h = hashlib.sha256(so_path.read_bytes()).hexdigest()
        recs = pal_recs if hz else ntsc_recs
        allowed = parse_allowed(kind, hdr, recs, hz=hz)
        ram = build_stock_ram(img, seed_chunks, recs)
        text, before_p, after_p, changed = run_step_in_unicorn(so_path, ram, img)

        if not any(ln.startswith("DONE: ") for ln in text.splitlines()):
            raise SystemExit(f"STOP: {step} did not reach DONE:\n{text}")
        if changed != allowed:
            extra = set(changed) - set(allowed)
            missing = set(allowed) - set(changed)
            mismatch = [a for a in set(changed) & set(allowed) if changed[a] != allowed[a]]
            raise SystemExit(f"STOP: {step} changed != allowed: extra={len(extra)} missing={len(missing)} mismatch={len(mismatch)}")

        # For NTSC/PAL shared steps (L5, H5), also verify PAL variant in Unicorn
        if kind == "sites":
            allowed_pal = parse_allowed(kind, hdr, pal_recs, hz=1)
            ram_pal = build_stock_ram(img, seed_chunks, pal_recs)
            txt_pal, _, _, chg_pal = run_step_in_unicorn(so_path, ram_pal, img)
            assert any(ln.startswith("DONE: ") for ln in txt_pal.splitlines()) and chg_pal == allowed_pal, f"{step} PAL failed"

        model = {
            "step": step,
            "hz": hz,
            "library_sha256": h,
            "result": text,
            "before": before_p,
            "after": after_p,
            "allowed": {"%x" % a: [ob, nb] for a, (ob, nb) in sorted(allowed.items())},
        }
        (OUT / f"model_{step}.json").write_bytes((json.dumps(model) + "\n").encode("utf8"))
        done = next(ln for ln in text.splitlines() if ln.startswith("DONE: "))
        print("%-4s hz=%d %3d pages before, %3d after, %4d bytes may change   %s" % (step, hz, len(before_p), len(after_p), len(allowed), done))
    return 0


if __name__ == "__main__":
    sys.exit(main())

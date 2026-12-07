"""Offline AArch64 Unicorn emulation and consistency tests for nrmenu_fx3_v1 (n36/n37/n38)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HFX = CT6 / "helper_fx3"
DES = ROOT / "windows/tools/modding/designs"
DESIGN = DES / "nrmenu_fx3_v1.json"
HEADER = CT6 / "helper/expected_pb_nrmenu_fx3_v1.h"

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402

try:
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
    from unicorn.arm64_const import *  # noqa: F403

    HAS_EMU = True
except ImportError:
    HAS_EMU = False

RW_DELTA = 0x10000
LINE_NRV = 0x01435CC0
LINE_NRS = 0x01A45740
MAX_LIB_BYTES = 65520
EXPECTED_APPFW_SHA256 = "545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f"
EXPECTED_LIBOBJ_SHA256 = "c4681d209a7fe2ed63752be3b0be89ab7b7ce400679c00068c8c6e47d39f83ae"


def _align_up(val: int, align: int = 0x1000) -> int:
    return (val + align - 1) & ~(align - 1)


def _find_fw_lib(env_name: str, rel: str) -> Path | None:
    if os.environ.get(env_name):
        p = Path(os.environ[env_name])
        if p.is_file():
            return p
    for base in ("windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15/lib",
                 "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15_unpacked/lib"):
        cand = ROOT / base / rel
        if cand.is_file():
            return cand
    return None


def _build_sparse_appfw(design: dict) -> tuple[bytearray, bytearray, dict[int, int]]:
    seg0_size = 0x30A0000
    seg1_base, seg1_size = 0x4370000, 0x10000
    seg0 = bytearray(seg0_size)
    seg1 = bytearray(seg1_size)

    def wr(va: int, data: bytes) -> None:
        if va < seg0_size:
            seg0[va:va + len(data)] = data
        else:
            off = va - seg1_base
            assert 0 <= off and off + len(data) <= seg1_size, hex(va)
            seg1[off:off + len(data)] = data

    for g in design["s0_guards"]:
        wr(int(g["va"], 16), bytes.fromhex(g["bytes"]))
    for p in design["s0_patches"]:
        wr(int(p["va"], 16), bytes.fromhex(p["old"]))
    for g in design["ds_guards"]:
        wr(int(g["va"], 16), bytes.fromhex(g["bytes"]))
    for p in design["ds_patches"]:
        wr(int(p["va"], 16), bytes.fromhex(p["old"]))
    for lb in design["label_slots"]:
        wr(int(lb["va"], 16), bytes.fromhex(lb["old"]))
    ptr_targets = {int(ptr["va"], 16): int(ptr["old_target"], 16) for ptr in design["pointers"]}
    return seg0, seg1, ptr_targets


def _run_pb_elf(
    lib_path: Path,
    seg0: bytearray,
    seg1: bytearray,
    ptr_targets: dict[int, int],
    tree_vals: dict[int, int],
    *,
    include_maps: bool = True,
    fail_pwrite_nth: int | None = None,
    extra_maps: dict[int, bytes] | None = None,
) -> tuple[str, int]:
    raw = lib_path.read_bytes()
    ef = ELFFile(io.BytesIO(raw))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    lib_base = 0x40000000
    app_base = 0x10000000
    seg1_va = app_base + 0x4370000
    seg1_size = len(seg1)

    max_v = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    uc.mem_map(lib_base, _align_up(max_v + 0x10000))
    for s in ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            uc.mem_write(lib_base + s["p_vaddr"], s.data())

    rela = ef.get_section_by_name(".rela.dyn")
    if rela is not None:
        for rel in rela.iter_relocations():
            if rel["r_info_type"] == 1027:
                uc.mem_write(lib_base + rel["r_offset"], struct.pack("<Q", lib_base + rel["r_addend"]))

    uc.mem_map(app_base, _align_up(len(seg0)))
    uc.mem_write(app_base, bytes(seg0))
    uc.mem_map(seg1_va, _align_up(seg1_size))
    uc.mem_write(seg1_va, bytes(seg1))
    for va, tgt in ptr_targets.items():
        val = (app_base + tgt) if tgt < 0x10000000 else tgt
        uc.mem_write(app_base + va, struct.pack("<Q", val))

    tree_base = 0x60000000
    uc.mem_map(app_base + 0x78AB000, 0x2000)
    uc.mem_map(tree_base, 0x2000)
    node_addrs = {0x1C0078: tree_base + 0x100, 0x1C0079: tree_base + 0x200}
    uc.mem_write(app_base + 0x78AB0A0 + 0x10, struct.pack("<Q", node_addrs[0x1C0078]))
    uc.mem_write(node_addrs[0x1C0078] + 0x10, struct.pack("<QQII", 0, node_addrs[0x1C0079], 0x1C0078, tree_vals[0x1C0078]))
    uc.mem_write(node_addrs[0x1C0079] + 0x10, struct.pack("<QQII", 0, 0, 0x1C0079, tree_vals[0x1C0079]))

    new_mmaps: list[tuple[int, int]] = []
    if extra_maps:
        for addr, blob in extra_maps.items():
            uc.mem_map(addr, len(blob))
            uc.mem_write(addr, blob)
            new_mmaps.append((addr, len(blob)))
    mmap_next = [max([0x70000000] + [a + len(b) + 0x1000 for a, b in (extra_maps or {}).items()])]

    if include_maps:
        maps_text = (
            f"{app_base:x}-{app_base + 0x3d10000:x} r-xp 00000000 00:00 0 /usr/lib/appFw.so\n"
            f"{seg1_va:x}-{seg1_va + seg1_size:x} rw-p 04360000 00:00 0 /usr/lib/appFw.so\n"
        ).encode("ascii")
    else:
        maps_text = b"7f000000-7f010000 r-xp 00000000 00:00 0 /usr/lib/libsencore.so\n"

    fds: dict[int, dict] = {}
    next_fd = [10]
    pwrite_count = [0]
    out_chunks: list[bytes] = []
    halt_addr = 0x50000000
    uc.mem_map(halt_addr, 0x1000)
    stack_base = 0x51000000
    uc.mem_map(stack_base, 0x20000)
    uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x1F000)

    def _hook_intr(uc_, intno, _):
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0 = uc_.reg_read(UC_ARM64_REG_X0)
        x1 = uc_.reg_read(UC_ARM64_REG_X1)
        x2 = uc_.reg_read(UC_ARM64_REG_X2)
        x3 = uc_.reg_read(UC_ARM64_REG_X3)

        if nr == 56:
            raw_p = bytearray()
            while True:
                b = bytes(uc_.mem_read(x1 + len(raw_p), 1))
                if b == b"\x00" or len(raw_p) > 256:
                    break
                raw_p.extend(b)
            path = raw_p.decode("latin1")
            if path in ("/proc/self/maps", "/proc/self/mem") or path.endswith("readcheck_result.txt"):
                fd = next_fd[0]
                next_fd[0] += 1
                fds[fd] = {"path": path, "pos": 0, "flags": x2}
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/maps":
                pos = info["pos"]
                chunk = maps_text[pos:pos + x2]
                uc_.mem_write(x1, chunk)
                info["pos"] += len(chunk)
                uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            if x0 in (1, 2) or (x0 in fds and fds[x0]["path"].endswith("readcheck_result.txt")):
                out_chunks.append(bytes(uc_.mem_read(x1, x2)))
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem":
                try:
                    data = bytes(uc_.mem_read(x3, x2))
                    uc_.mem_write(x1, data)
                    uc_.reg_write(UC_ARM64_REG_X0, len(data))
                except Exception:
                    uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem" and (fds[x0]["flags"] & 3) != 0:
                pwrite_count[0] += 1
                if fail_pwrite_nth is not None and pwrite_count[0] == fail_pwrite_nth:
                    uc_.reg_write(UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                else:
                    try:
                        data = bytes(uc_.mem_read(x1, x2))
                        uc_.mem_write(x3, data)
                        uc_.reg_write(UC_ARM64_REG_X0, len(data))
                    except Exception:
                        uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 222:
            size = _align_up(x1 or 0x1000)
            addr = mmap_next[0]
            mmap_next[0] += size + 0x1000
            uc_.mem_map(addr, size)
            new_mmaps.append((addr, size))
            uc_.reg_write(UC_ARM64_REG_X0, addr)
        elif nr == 215:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (48, 83, 175, 178):
            uc_.reg_write(UC_ARM64_REG_X0, 0 if nr == 175 else 1000 if nr == 178 else (-2 & 0xFFFFFFFFFFFFFFFF))
        elif nr in (93, 94):
            uc_.emu_stop()
        else:
            uc_.reg_write(UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, _hook_intr)
    init_arr = ef.get_section_by_name(".init_array")
    assert init_arr is not None
    (init_fn,) = struct.unpack("<Q", uc.mem_read(lib_base + init_arr["sh_addr"], 8))
    assert init_fn >= lib_base
    uc.reg_write(UC_ARM64_REG_LR, halt_addr)
    uc.emu_start(init_fn, halt_addr, count=10_000_000)

    seg0[:] = bytes(uc.mem_read(app_base, len(seg0)))
    seg1[:] = bytes(uc.mem_read(seg1_va, seg1_size))
    for va in list(ptr_targets):
        (val,) = struct.unpack("<Q", uc.mem_read(app_base + va, 8))
        ptr_targets[va] = (val - app_base) if app_base <= val < app_base + 0x10000000 else val
    for k in (0x1C0078, 0x1C0079):
        (tree_vals[k],) = struct.unpack("<I", uc.mem_read(node_addrs[k] + 0x24, 4))
    if extra_maps is not None:
        for addr, sz in new_mmaps:
            extra_maps[addr] = bytes(uc.mem_read(addr, sz))
    return b"".join(out_chunks).decode("utf8", "replace"), 0


class NrMenuFx3Tests(unittest.TestCase):
    def tearDown(self):
        fx3_run.set_target_firmware("7.02")
        fx3_run.use("check")

    def test_pins_levels_and_elf_audit(self):
        for step in ("n36", "n37", "n38"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            p = HFX / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), MAX_LIB_BYTES)
            self.assertEqual(c.sha256(blob), sha, step)
            with p.open("rb") as f:
                ef = ELFFile(f)
                needed = [
                    t.needed
                    for s in ef.iter_sections()
                    if s["sh_type"] == "SHT_DYNAMIC"
                    for t in s.iter_tags()
                    if t.entry.d_tag == "DT_NEEDED"
                ]
                relocs = [
                    r["r_info_type"]
                    for s in ef.iter_sections()
                    if s["sh_type"] == "SHT_RELA"
                    for r in s.iter_relocations()
                ]
            self.assertEqual(needed, [])
            self.assertEqual(set(relocs), {1027})
            for marker in (b"/Users/", b"paradev", b"camera_private", b"D08D601F53D9"):
                self.assertNotIn(marker, blob)
        self.assertEqual(len(set(fx3_run.LEVELS.values())), len(fx3_run.LEVELS))
        self.assertEqual(fx3_run.LEVELS["n36"], 8336)

    def test_design_header_sync_disjoint_and_no_forbidden_refs(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        hdr = HEADER.read_text(encoding="utf8")
        self.assertEqual(design["design"], "nrmenu_fx3_v1")
        self.assertFalse(design["persistent_writes"])
        self.assertIn('#define PB_DESIGN "nrmenu_fx3_v1"', hdr)

        blob = bytes.fromhex(design["block"]["image"])
        self.assertEqual(len(blob), design["block"]["bytes"])
        for u in (0x01E44ABC, 0x01E4F114):
            self.assertNotIn(struct.pack("<I", u), blob)
        for bad_s in (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload"):
            self.assertNotIn(bad_s, blob)

        ours = (
            [(int(p["file_off"], 16), len(bytes.fromhex(p["old"]))) for p in design["s0_patches"]]
            + [(int(p["file_off"], 16), len(bytes.fromhex(p["old"]))) for p in design["ds_patches"]]
            + [(int(lb["file_off"], 16), 4) for lb in design["label_slots"]]
            + [(int(pt["file_off"], 16), 8) for pt in design["pointers"]]
        )
        for g in design["s0_guards"]:
            go, gl = int(g["file_off"], 16), g["len"]
            self.assertEqual(go % 16, 0)
            self.assertLessEqual(gl, 16)
            for po, pl in ours:
                self.assertFalse(go < po + pl and po < go + gl)
        for jf in sorted(DES.glob("*.json")):
            if jf == DESIGN:
                continue
            other = json.loads(jf.read_text(encoding="utf8"))
            if other.get("target_library") != "appFw.so":
                continue
            for key in ("patches", "s0_patches", "ds_patches", "label_slots"):
                for it in other.get(key, []):
                    oo = int(it["file_off"], 16)
                    ol = len(bytes.fromhex(it["old"])) if isinstance(it.get("old"), str) else int(it.get("length", 4))
                    for po, pl in ours:
                        self.assertFalse(oo < po + pl and po < oo + ol, f"{jf.name} overlaps {po:#x}")

    def test_cli_launchers_fx3a_and_kit_options(self):
        self.assertEqual(fx3_apply.STEPS["nrmenu-check"], ("n36",))
        self.assertEqual(fx3_apply.STEPS["nrmenu"], ("n36", "n37"))
        self.assertEqual(fx3_apply.STEPS["nrmenu-putback"], ("n38",))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["nrmenu"], True), ("n36", "n37"))

        fx3_run.set_target_firmware("2.02")
        self.assertEqual(fx3_run.BUILD, "fx3a_202")
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["nrmenu"], True), ("n36", "n37"))

        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn("--nr-menu", ui["extra"])
        self.assertIn(["--nr-menu"], [b["args"] for b in ui["boxes"]])
        for act in (("nrmenu-check",), ("nrmenu",), ("nrmenu-putback",)):
            self.assertIn(act, [tuple(a["args"]) for a in ui["actions"]])
        for rel in ("linux/nrmenu_check.sh", "linux/nrmenu_apply.sh", "linux/nrmenu_putback.sh",
                    "macos/nrmenu_check.command", "macos/nrmenu_apply.command", "macos/nrmenu_putback.command",
                    "windows/nrmenu_check.cmd", "windows/nrmenu_apply.cmd", "windows/nrmenu_putback.cmd"):
            p = ROOT / rel
            self.assertTrue(p.is_file(), rel)
            if rel.endswith((".sh", ".command")):
                self.assertTrue(os.access(p, os.X_OK), rel)

        for cmd in (["nrmenu", "--selftest"], ["nrmenu-putback", "--selftest"],
                    ["nrmenu-check", "--dry-run"], ["nrmenu", "--dry-run"],
                    ["apply", "--nr-menu", "--dry-run"], ["putback", "--nr-menu", "--dry-run"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *cmd],
                               capture_output=True, text=True, check=True)
            self.assertEqual(r.returncode, 0, cmd)

    @unittest.skipUnless(HAS_EMU, "unicorn/pyelftools not installed")
    def test_pb_block_async_nr_get_dma_commit_and_label_make(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        blob = bytearray(bytes.fromhex(design["block"]["image"]))
        entries = {k: int(v, 16) for k, v in design["block"]["entries"].items()}

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

        APP, LIBOBJ = 0x10000000, 0x20000000
        BLOCK, DATA_PG = 0x30000000, 0x31000000
        HEAP, DMM_PHYS = 0x32000000, 0x410000000
        STACK, HALT = 0x50000000, 0x60000000
        STUBS = 0x2F000000
        for a, sz in ((APP, 0x5000000), (LIBOBJ, 0x400000), (BLOCK, 0x4000),
                      (DATA_PG, 0x1000), (HEAP, 0x10000), (STACK, 0x20000), (HALT, 0x1000), (STUBS, 0x1000)):
            uc.mem_map(a, sz)

        struct.pack_into("<QQ", blob, 8, APP, DATA_PG)
        uc.mem_write(BLOCK, bytes(blob))
        for lb in design["label_slots"]:
            uc.mem_write(APP + int(lb["va"], 16), bytes.fromhex(lb["old"]))

        # libObj.so guards & table impl + 0x20
        g_inst = struct.pack("<7I", 0xB0000B00, 0xF9408000, 0xF100001F, 0xB0000B00, 0x91042000, 0x9A9F1000, 0xD65F03C0)
        g_mktext = struct.pack("<8I", 0xA9BB7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4, 0xAA0103E0, 0xA9025BF5, 0xAA0103F5, 0xAA0203F6)
        uc.mem_write(LIBOBJ + 0x16EBB8, g_inst)
        uc.mem_write(LIBOBJ + 0x11EBF4, g_mktext)
        uc.mem_write(LIBOBJ + 0x2CF100, struct.pack("<Q", LIBOBJ + 0x300000))
        uc.mem_write(LIBOBJ + 0x300020, struct.pack("<Q", HEAP + 0x1000))

        # APPFW_SYSTEM_MODE stub + sysmode BSS
        sysmode_ptr = APP + 0x4F00000
        uc.mem_write(sysmode_ptr, struct.pack("<I", 3))  # movie shooting mode
        uc.mem_write(APP + 0x2936114, struct.pack("<III", 0x58000040, 0xD65F03C0, 0))  # ldr x0, .+8; ret
        uc.mem_write(APP + 0x293611C, struct.pack("<Q", sysmode_ptr))
        # APPFW_DLSYM + stub returns: keep real `ret` insns at stubs so hook_code never writes PC
        uc.mem_write(APP + 0x1592CC0, struct.pack("<I", 0xD65F03C0))
        for off in (0x00, 0x20, 0x40):
            uc.mem_write(STUBS + off, struct.pack("<I", 0xD65F03C0))
        # Right after G_MKTEXT[8] (0x11ebf4 + 32), restore callee-saved x19..x22, x29, x30 and sp (+0x50) and ret
        uc.mem_write(LIBOBJ + 0x11EC14, struct.pack("<4I", 0xA94153F3, 0xA9425BF5, 0xA8C57BFD, 0xD65F03C0))

        cp_lines = {
            LINE_NRV: bytearray(64),
            LINE_NRS: bytearray(64),
        }
        stats = {"dma": 0, "alloc": 0, "open_devmem": 0, "labels": [], "mktext_calls": 0}
        next_label_id = [0x01001000]
        next_fd = [20]
        pm_fds: set[int] = set()

        def hook_code(u, addr, _sz, _):
            if addr == APP + 0x1592CC0:
                p_name = u.reg_read(UC_ARM64_REG_X1)
                raw_s = bytearray()
                while len(raw_s) < 96:
                    ch = u.mem_read(p_name + len(raw_s), 1)[0]
                    if ch == 0:
                        break
                    raw_s.append(ch)
                s = raw_s.decode("ascii")
                u.reg_write(UC_ARM64_REG_X0, {
                    "_Z9dmm_allocjPj": STUBS + 0x00,
                    "_Z8dmm_freej": STUBS + 0x20,
                    "sen_dma_transfer": STUBS + 0x40,
                    "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv": LIBOBJ + 0x16EBB8,
                }.get(s, 0))
            elif addr == STUBS + 0x00:
                stats["alloc"] += 1
                u.mem_write(u.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 77))
                u.reg_write(UC_ARM64_REG_X0, DMM_PHYS)
            elif addr == STUBS + 0x20:
                stats["alloc"] -= 1
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif addr == STUBS + 0x40:
                stats["dma"] += 1
                d, src, dst, sz = (u.reg_read(UC_ARM64_REG_X0 + i) for i in range(4))
                assert sz == 64
                if d == 0:
                    assert dst == DMM_PHYS and src in cp_lines
                    u.mem_write(HEAP, bytes(cp_lines[src]))
                elif d == 1:
                    assert src == DMM_PHYS and dst in cp_lines
                    cp_lines[dst][:] = bytes(u.mem_read(HEAP, 64))
                else:
                    raise AssertionError(f"bad dma dir {d}")
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif addr == LIBOBJ + 0x11EC14:
                stats["mktext_calls"] += 1
                txt_ptr = u.reg_read(UC_ARM64_REG_X21)
                raw_s = bytearray()
                while len(raw_s) < 32:
                    ch = u.mem_read(txt_ptr + len(raw_s), 1)[0]
                    if ch == 0:
                        break
                    raw_s.append(ch)
                stats["labels"].append(raw_s.decode("ascii"))
                lid = next_label_id[0]
                next_label_id[0] += 1
                u.reg_write(UC_ARM64_REG_X0, lid)

        def hook_intr(u, _intno, _):
            nr = u.reg_read(UC_ARM64_REG_X8)
            x0, x1, x2, x3, x5 = (u.reg_read(UC_ARM64_REG_X0 + i) for i in (0, 1, 2, 3, 5))
            if nr == 56:
                raw_p = bytearray()
                while len(raw_p) < 128:
                    ch = u.mem_read(x1 + len(raw_p), 1)[0]
                    if ch == 0:
                        break
                    raw_p.append(ch)
                p = raw_p.decode("ascii")
                if p == "/dev/mem":
                    stats["open_devmem"] += 1
                    u.reg_write(UC_ARM64_REG_X0, 8)
                elif p == "/proc/self/mem":
                    fd = next_fd[0]
                    next_fd[0] += 1
                    pm_fds.add(fd)
                    u.reg_write(UC_ARM64_REG_X0, fd)
                else:
                    u.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
            elif nr == 57:
                pm_fds.discard(x0)
                u.reg_write(UC_ARM64_REG_X0, 0)
            elif nr == 68:
                assert x0 in pm_fds
                u.mem_write(x3, bytes(u.mem_read(x1, x2)))
                u.reg_write(UC_ARM64_REG_X0, x2)
            elif nr == 222:
                assert x5 == DMM_PHYS
                u.reg_write(UC_ARM64_REG_X0, HEAP)
            elif nr == 215:
                u.reg_write(UC_ARM64_REG_X0, 0)
            else:
                raise AssertionError(f"unexpected syscall {nr}")

        uc.hook_add(UC_HOOK_CODE, hook_code, begin=APP + 0x1592CC0, end=APP + 0x1592CC0)
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=STUBS, end=STUBS + 0x44)
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=LIBOBJ + 0x11EC14, end=LIBOBJ + 0x11EC14)
        uc.hook_add(UC_HOOK_INTR, hook_intr)

        def call(sym: str, *args: int) -> int:
            for idx, arg in enumerate(args):
                uc.reg_write(UC_ARM64_REG_X0 + idx, arg & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_SP, STACK + 0x10000)
            uc.reg_write(UC_ARM64_REG_LR, HALT)
            uc.emu_start(BLOCK + entries[sym], HALT, count=2_000_000)
            return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

        # v2 invariant: nr_avail and nr_get NEVER invoke DMA / DMM / /dev/mem
        self.assertEqual(call("nr_avail"), 0)  # enabled in movie shooting mode
        self.assertEqual(stats["labels"], ["Stock NR", "NR Off", "NR+LIM Off", "3DNR Off", "Spatial Off"])
        self.assertEqual(call("nr_get"), 0)
        self.assertEqual(stats["dma"], 0)
        self.assertEqual(stats["open_devmem"], 0)
        self.assertEqual(stats["alloc"], 0)

        # Verify all 5 NR modes commit properly and update cached active state
        expected = [
            (2395, 0x00000000, 0x00000000),
            (2396, 0x01000000, 0x00000100),
            (2397, 0x01000000, 0x01000100),
            (2398, 0x01000000, 0x00000000),
            (2399, 0x00000000, 0x00000100),
        ]
        for idx, (alias, nrv, nrs) in enumerate(expected):
            call("nr_set", idx)
            self.assertEqual(call("nr_get"), idx)  # staged returns idx with 0 DMA
            dma_before = stats["dma"]
            self.assertEqual(call("nr_commit", alias), 1)
            self.assertGreater(stats["dma"], dma_before)
            self.assertEqual(stats["alloc"], 0)
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRV], 8 * 4)[0], nrv)
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRS], 12 * 4)[0], nrs)
            dma_after = stats["dma"]
            self.assertEqual(call("nr_get"), idx)
            self.assertEqual(stats["dma"], dma_after)

        # Adjacent guard word non-zero refuses DMA write cleanly
        cp_lines[LINE_NRV][9 * 4:10 * 4] = struct.pack("<I", 1)
        self.assertEqual(call("nr_commit", 2395), 0)
        cp_lines[LINE_NRV][9 * 4:10 * 4] = struct.pack("<I", 0)

        # Playback mode (sysmode=0) or NULL sysmode disables availability & refuses commit
        uc.mem_write(sysmode_ptr, struct.pack("<I", 0))
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(call("nr_commit", 2395), 0)
        uc.mem_write(APP + 0x2936114, struct.pack("<II", 0xD2800000, 0xD65F03C0))  # mov x0, #0; ret
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(call("nr_commit", 2395), 0)

    @unittest.skipUnless(HAS_EMU, "unicorn/pyelftools not installed")
    def test_pb_elf_lifecycle_refusals_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        n36, n37, n38 = (HFX / fx3_run.PINS[k][0] for k in ("n36", "n37", "n38"))
        seg0, seg1, ptrs = _build_sparse_appfw(design)
        snap0, snap1, snap_ptrs = bytearray(seg0), bytearray(seg1), dict(ptrs)
        tvals = {0x1C0078: 27, 0x1C0079: 27}

        out, _ = _run_pb_elf(n36, seg0, seg1, ptrs, tvals)
        fx3_run.use("n36")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "CHECK READY")

        mapped_blocks: dict[int, bytes] = {}
        out, _ = _run_pb_elf(n37, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx3_run.use("n37")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "DONE")
        self.assertEqual(tvals, {0x1C0078: 806, 0x1C0079: 806})

        # Simulate runtime label IDs installed by label_make() -> n36 APPLIED & n37 NOTHING TO DO
        for idx, lb in enumerate(design["label_slots"]):
            off = int(lb["va"], 16) - 0x4370000
            seg1[off:off + 4] = struct.pack("<I", 0x01001234 + idx)
        out, _ = _run_pb_elf(n36, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx3_run.use("n36")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "CHECK APPLIED")
        out, _ = _run_pb_elf(n37, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx3_run.use("n37")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

        out, _ = _run_pb_elf(n38, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        fx3_run.use("n38")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "DONE")
        self.assertEqual(seg0, snap0)
        ptr_offs = {int(ptr["va"], 16) - 0x4370000 for ptr in design["pointers"]}
        for off in range(len(snap1)):
            if any(po <= off < po + 8 for po in ptr_offs):
                continue
            self.assertEqual(seg1[off], snap1[off], f"seg1 mismatch at off {off:#x}")
        self.assertEqual(ptrs, snap_ptrs)
        self.assertEqual(tvals, {0x1C0078: 27, 0x1C0079: 27})

        # Idempotent putback
        out, _ = _run_pb_elf(n38, seg0, seg1, ptrs, tvals, extra_maps=mapped_blocks)
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

        # Missing appFw.so in /proc/self/maps refuses
        out, _ = _run_pb_elf(n37, bytearray(snap0), bytearray(snap1), dict(snap_ptrs), {0x1C0078: 27, 0x1C0079: 27}, include_maps=False)
        fx3_run.use("n37")
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING WRITTEN")

        # Guard mismatch refuses with 0 writes
        bad0 = bytearray(snap0)
        g0 = int(design["s0_guards"][1]["va"], 16)
        bad0[g0] ^= 0xFF
        bad1 = bytearray(snap1)
        bad_ptrs = dict(snap_ptrs)
        bad_tv = {0x1C0078: 27, 0x1C0079: 27}
        out, _ = _run_pb_elf(n37, bad0, bad1, bad_ptrs, bad_tv)
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOTHING WRITTEN")
        for off in range(len(snap1)):
            if any(po <= off < po + 8 for po in ptr_offs):
                continue
            self.assertEqual(bad1[off], snap1[off], f"bad1 mismatch at off {off:#x}")
        self.assertEqual(bad_ptrs, snap_ptrs)

        # Rollback on mid-apply pwrite64 failure restores everything
        rb0, rb1, rb_p = bytearray(snap0), bytearray(snap1), dict(snap_ptrs)
        rb_tv = {0x1C0078: 27, 0x1C0079: 27}
        out, _ = _run_pb_elf(n37, rb0, rb1, rb_p, rb_tv, fail_pwrite_nth=6)
        self.assertEqual(fx3_run.check_result(out.encode("utf8"))["s3"]["outcome"], "NOT DONE (everything put back)")
        self.assertEqual(rb0, snap0)
        for off in range(len(snap1)):
            if any(po <= off < po + 8 for po in ptr_offs):
                continue
            self.assertEqual(rb1[off], snap1[off], f"rb1 mismatch at off {off:#x}")
        self.assertEqual(rb_p, snap_ptrs)
        self.assertEqual(rb_tv, {0x1C0078: 27, 0x1C0079: 27})

    @unittest.skipUnless(HAS_EMU, "unicorn/pyelftools not installed")
    def test_real_fx3_appfw_menu_engine_and_playback_classifier(self):
        appfw_path = _find_fw_lib("FX3_APPFW", "appFw.so")
        libobj_path = _find_fw_lib("FX3_LIBOBJ", "libObj.so")
        if appfw_path is None or libobj_path is None:
            self.skipTest("FX3 appFw.so / libObj.so not present on host")

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        libobj = libobj_path.read_bytes()
        self.assertEqual(hashlib.sha256(libobj).hexdigest(), EXPECTED_LIBOBJ_SHA256)
        g_inst = bytes.fromhex("000b00b0008040f91f0000f1000b00b00020049100109f9ac0035fd6")
        g_mktext = bytes.fromhex("fd7bbba9fd030091f35301a9f40300aae00301aaf55b02a9f50301aaf60302aa")
        self.assertEqual(libobj[0x16EBB8:0x16EBB8 + len(g_inst)], g_inst)
        self.assertEqual(libobj[0x11EBF4:0x11EBF4 + len(g_mktext)], g_mktext)

        appfw = appfw_path.read_bytes()
        self.assertEqual(hashlib.sha256(appfw).hexdigest(), EXPECTED_APPFW_SHA256)

        ef = ELFFile(io.BytesIO(appfw))
        segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"], s["p_memsz"]) for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        plt = ef.get_section_by_name(".plt")
        rela_plt = ef.get_section_by_name(".rela.plt")
        dynsym = ef.get_section(rela_plt["sh_link"])
        plt_names = {plt["sh_addr"] + 0x20 + 0x10 * idx: dynsym.get_symbol(r["r_info_sym"]).name for idx, r in enumerate(rela_plt.iter_relocations())}

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        top = max(va + msz for va, _, _, msz in segs)
        uc.mem_map(0, _align_up(top, 0x10000))
        for va, off, fsz, _ in segs:
            uc.mem_write(va, appfw[off:off + fsz])
        for rel in ef.get_section_by_name(".rela.dyn").iter_relocations():
            if rel["r_info_type"] == 1027:
                uc.mem_write(rel["r_offset"], struct.pack("<Q", rel["r_addend"] & 0xFFFFFFFFFFFFFFFF))

        HEAP, STACK, RET = 0x10000000, 0x19080000, 0x190F0000
        BLOCK, DATA_PAGE = 0x40000000, 0x40100000
        uc.mem_map(HEAP, 0x4000000)
        uc.mem_map(STACK - 0x80000, 0x100000)
        uc.mem_map(BLOCK, 0x4000)
        uc.mem_map(DATA_PAGE, 0x1000)
        brk = [HEAP + 0x1000]

        r64 = lambda a: struct.unpack("<Q", uc.mem_read(a, 8))[0]
        r32 = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
        w64 = lambda a, v: uc.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))
        w32 = lambda a, v: uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

        def ret(val: int | None = None) -> None:
            if val is not None:
                uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: u.emu_stop(), begin=RET, end=RET)
        for lock_va in (0x2AA1EA8, 0x2AA1AB4):
            uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: ret(), begin=lock_va, end=lock_va)
        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: (_ for _ in ()).throw(AssertionError(f"call 0 lr={u.reg_read(UC_ARM64_REG_LR):#x}")), begin=0, end=3)

        def _plt_hook(u, addr, size, _):
            if (addr - plt["sh_addr"]) % 0x10 or addr < plt["sh_addr"] + 0x20:
                return
            name = plt_names.get(addr, "")
            if addr == 0x1592CC0 or name == "dlsym":
                return ret(0)
            if name in ("_Znwm", "_Znam"):
                p = brk[0]
                brk[0] += (u.reg_read(UC_ARM64_REG_X0) + 0x1F) & ~0xF
                return ret(p)
            if name in ("__cxa_atexit", "_ZdlPv", "_ZdaPv", "_ZdlPvm"):
                return ret(0)
            if name in ("memcpy", "memmove"):
                sz = u.reg_read(UC_ARM64_REG_X2)
                if sz:
                    u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes(u.mem_read(u.reg_read(UC_ARM64_REG_X1), sz)))
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "memset":
                sz = u.reg_read(UC_ARM64_REG_X2)
                u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes([u.reg_read(UC_ARM64_REG_X1) & 0xFF]) * sz)
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_":
                left, n, p, h = u.reg_read(UC_ARM64_REG_X0) & 1, u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X2), u.reg_read(UC_ARM64_REG_X3)
                w32(n, 1)
                w64(n + 8, p); w64(n + 0x10, 0); w64(n + 0x18, 0)
                if left:
                    w64(p + 0x10, n)
                    if p == h:
                        w64(h + 8, n); w64(h + 0x18, n)
                    elif p == r64(h + 0x10):
                        w64(h + 0x10, n)
                else:
                    w64(p + 0x18, n)
                    if p == r64(h + 0x18):
                        w64(h + 0x18, n)
                return ret()
            if name in ("_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base"):
                n = u.reg_read(UC_ARM64_REG_X0)
                if r64(n + 0x18):
                    n = r64(n + 0x18)
                    while r64(n + 0x10):
                        n = r64(n + 0x10)
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x18):
                        n, y = y, r64(y + 8)
                    if r64(n + 0x18) != y:
                        n = y
                return ret(n)
            if name in ("_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base"):
                n = u.reg_read(UC_ARM64_REG_X0)
                if r32(n) == 0 and r64(r64(n + 8) + 8) == n:
                    n = r64(n + 0x18)
                elif r64(n + 0x10):
                    y = r64(n + 0x10)
                    while r64(y + 0x18):
                        y = r64(y + 0x18)
                    n = y
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x10):
                        n, y = y, r64(y + 8)
                    n = y
                return ret(n)
            raise AssertionError(f"Unhandled PLT call: {name} at {addr:#x}")

        uc.hook_add(UC_HOOK_CODE, _plt_hook, begin=plt["sh_addr"], end=plt["sh_addr"] + plt["sh_size"])

        def call(fn: int, *args: int) -> int:
            for idx, arg in enumerate(args):
                uc.reg_write(UC_ARM64_REG_X0 + idx, arg & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_LR, RET)
            uc.emu_start(fn, RET, count=200_000_000)
            return uc.reg_read(UC_ARM64_REG_X0)

        # Stock 2560p playback classifiers reject 2560p before patching
        self.assertEqual(call(0x27043B8, 2160) & 0xFFFFFFFF, 1)
        self.assertEqual(call(0x27043B8, 2560) & 0xFFFFFFFF, 0)
        self.assertEqual(call(0x27043C4, 2560) & 0xFFFFFFFF, 1)  # >4K bucket
        self.assertEqual(call(0x2A4F260, 0, 3840, 2160) & 0xFFFFFFFF, 2)
        self.assertEqual(call(0x2A4F260, 0, 3840, 2560) & 0xFFFFFFFF, 3)

        # Init FX3 event_container (0x78ab0a0)
        call(0x15F8418)

        # Apply nrmenu_fx3_v1 into live relocated appFw.so memory & flush Unicorn JIT cache
        for p in design["s0_patches"] + design["ds_patches"]:
            uc.mem_write(int(p["va"], 16), bytes.fromhex(p["new"]))
        uc.ctl_remove_cache(0x2704000, 0x2705000)
        uc.ctl_remove_cache(0x2A4F000, 0x2A50000)
        for tv in design["trees"]:
            root, stack, matches = r64(int(tv["container"], 16) + 0x10), [], []
            n = root
            while stack or n:
                while n:
                    stack.append(n)
                    n = r64(n + 0x10)
                n = stack.pop()
                if struct.unpack("<i", uc.mem_read(n + 0x20, 4))[0] == tv["key"]:
                    matches.append(n)
                n = r64(n + 0x18)
            self.assertEqual(len(matches), 1)
            self.assertEqual(r32(matches[0] + 0x24), tv["old"])
            w32(matches[0] + 0x24, tv["new"])

        blk = bytearray(bytes.fromhex(design["block"]["image"]))
        struct.pack_into("<QQ", blk, 8, 0, DATA_PAGE)
        uc.mem_write(BLOCK, bytes(blk))
        uc.mem_write(DATA_PAGE, bytes(0x200))
        entries = {k: int(v, 16) for k, v in design["block"]["entries"].items()}
        for ptr in design["pointers"]:
            va = int(ptr["va"], 16)
            self.assertEqual(r64(va), int(ptr["old_target"], 16))
            w64(va, BLOCK + entries[ptr["sym"]])

        # Verify patched 2560p playback classifiers accept 2160 and 2560 as 4K and reject >2560 as >4K
        for h, want_4k, want_gt4k, want_cls in (
            (2159, 0, 0, 1),
            (2160, 1, 0, 2),
            (2560, 1, 0, 2),
            (2561, 0, 1, 3),
            (2816, 0, 1, 3),
        ):
            self.assertEqual(call(0x27043B8, h) & 0xFFFFFFFF, want_4k, f"h={h}")
            self.assertEqual(call(0x27043C4, h) & 0xFFFFFFFF, want_gt4k, f"h={h}")
            self.assertEqual(call(0x2A4F260, 0, 3840, h) & 0xFFFFFFFF, want_cls, f"h={h}")

        # Construct FX3 MenuUtility object (VTABLE=0x4316888), PRODUCT=6 (FX3 -> model_idx=6)
        obj = brk[0]
        brk[0] += 0x400
        VTABLE = 0x4316888
        w64(obj, VTABLE)
        w32(0x47CE0A8, 6)  # 0x2f99b00[6]=2 -> 0x30857d0[1]=6
        vt = lambda slot: r64(VTABLE + 8 * slot)

        self.assertEqual(call(vt(136), obj) & 0xFF, 6)
        self.assertEqual(call(vt(2), obj, 806), 0x4373528)
        self.assertEqual(call(0x1DD2940, 0x4373528) & 0xFF, 1)  # leaf visible for model_idx 6

        out = brk[0]
        brk[0] += 0x200
        n_rows = call(vt(77), obj, 806, out, 0x4B) & 0xFFFFFFFF
        self.assertEqual(n_rows, 5)
        self.assertEqual(list(struct.unpack(f"<{n_rows}i", uc.mem_read(out, 4 * n_rows))), [2395, 2396, 2397, 2398, 2399])

        self.assertEqual(call(vt(116), obj, 806) & 0xFFFFFFFF, 0x1C0078)
        self.assertEqual(call(vt(117), obj, 806) & 0xFFFFFFFF, 0x1C0079)
        self.assertEqual(call(vt(33), obj, 806) & 0xFFFFFFFF, 0xB1)
        self.assertEqual(call(vt(120), obj, 0x1C0078) & 0xFFFFFFFF, 806)
        self.assertEqual(call(vt(120), obj, 0x1C0079) & 0xFFFFFFFF, 806)
        self.assertEqual(call(vt(55), obj, 806) & 0xFF, 1, "CustomKey Shooting group 806 visible for model_idx=6")


if __name__ == "__main__":
    unittest.main()

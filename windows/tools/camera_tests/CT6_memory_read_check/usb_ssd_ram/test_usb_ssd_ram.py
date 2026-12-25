"""Offline verification tests for RAM-only USB-C 3.0 SSD loader & target patches.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X22,
)

HERE = Path(__file__).resolve().parent
SO_PATH = HERE / "libJit_fx3_usb_ssd_ram.so"
HDR_PATH = HERE / "usb_ssd_target.h"
RUNNER_PATH = HERE / "run_usb_ssd_ram.py"
DAEMON_C = HERE / "usb_ssd_ram_daemon.c"
LOADER_C = HERE / "usb_ssd_ram_loader.c"


def parse_defines(text: str) -> dict[str, int | str]:
    out: dict[str, int | str] = {}
    for m in re.finditer(r'^#define\s+([A-Z0-9_]+)\s+(.+?)\s*(?:/\*.*\*/)?$', text, re.M):
        k, v = m.group(1), m.group(2).strip()
        if v.startswith('"') and v.endswith('"'):
            out[k] = v[1:-1]
        elif re.fullmatch(r"0x[0-9a-fA-F]+(?:ULL|UL|u)?|\d+(?:ULL|UL|u)?", v):
            out[k] = int(re.sub(r"(?:ULL|UL|u)$", "", v), 0)
    return out


def _read_cstr(uc: Uc, addr: int, limit: int = 256) -> str:
    raw = bytearray()
    for i in range(limit):
        b = bytes(uc.mem_read(addr + i, 1))
        if b == b"\x00":
            break
        raw.extend(b)
    return raw.decode("ascii", "replace")


def _emulate_loader(so_bytes: bytes, euid: int = 0, prev_log: bytes | None = None) -> dict:
    """Load real freestanding AArch64 .so into Unicorn and invoke its DT_INIT_ARRAY ctor."""
    base = 0x10000000
    stub_base = 0x20000000
    stack_base = 0x30000000
    stack_size = 0x100000
    ret_trap = 0x40000000

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, 0x200000, UC_PROT_ALL)
    uc.mem_map(stub_base, 0x10000, UC_PROT_ALL)
    uc.mem_map(stack_base, stack_size, UC_PROT_ALL)
    uc.mem_map(ret_trap, 0x1000, UC_PROT_ALL)
    uc.mem_write(ret_trap, struct.pack("<I", 0xD65F03C0))

    from io import BytesIO
    ef = ELFFile(BytesIO(so_bytes))
    for seg in ef.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            uc.mem_write(base + seg["p_vaddr"], seg.data())

    # Map external PLT/GOT symbols to unique RET stubs
    stubs: dict[int, str] = {}
    next_stub = stub_base
    ret_ins = struct.pack("<I", 0xD65F03C0)

    dynsym = ef.get_section_by_name(".dynsym")
    for secname in (".rela.plt", ".rela.dyn"):
        sec = ef.get_section_by_name(secname)
        if not sec:
            continue
        for rel in sec.iter_relocations():
            r_off = rel["r_offset"]
            r_type = rel["r_info_type"]
            if r_type == 1027:  # R_AARCH64_RELATIVE
                uc.mem_write(base + r_off, struct.pack("<Q", base + rel["r_addend"]))
            elif r_type in (1025, 1026):  # ABS64 / JUMP_SLOT
                sym = dynsym.get_symbol(rel["r_info_sym"])
                if sym.name:
                    addr = next_stub
                    next_stub += 0x10
                    uc.mem_write(addr, ret_ins)
                    stubs[addr] = sym.name
                    uc.mem_write(base + r_off, struct.pack("<Q", addr))

    init_arr = ef.get_section_by_name(".init_array")
    assert init_arr is not None, "missing .init_array"
    ctor = struct.unpack("<Q", uc.mem_read(base + init_arr["sh_addr"], 8))[0]
    assert ctor >= base, f"unrelocated ctor 0x{ctor:x}"

    fs: dict[str, bytearray] = {}
    if prev_log is not None:
        defs = parse_defines(HDR_PATH.read_text(encoding="utf8"))
        fs[str(defs["TARGET_LOG_PATH"])] = bytearray(prev_log)
    fds: dict[int, tuple[str, int]] = {}
    next_fd = 10
    events: list[tuple] = []

    def hook_code(uc_: Uc, addr: int, _size: int, _ud) -> None:
        nonlocal next_fd
        if addr == ret_trap:
            uc_.emu_stop()
            return
        name = stubs.get(addr)
        if not name:
            return
        if name == "open":
            path = _read_cstr(uc_, uc_.reg_read(UC_ARM64_REG_X0))
            flags = uc_.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            events.append(("open", path, flags))
            if flags & 0x40:  # O_CREAT
                if (flags & 0x80) and path in fs:
                    uc_.reg_write(UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                else:
                    if (flags & 0x200) or path not in fs:
                        fs[path] = bytearray()
                    fd = next_fd
                    next_fd += 1
                    fds[fd] = (path, 0)
                    uc_.reg_write(UC_ARM64_REG_X0, fd)
            elif path in fs:
                fd = next_fd
                next_fd += 1
                fds[fd] = (path, 0)
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
        elif name == "write":
            fd = uc_.reg_read(UC_ARM64_REG_X0)
            buf = uc_.reg_read(UC_ARM64_REG_X1)
            cnt = uc_.reg_read(UC_ARM64_REG_X2)
            if fd in fds:
                path, pos = fds[fd]
                data = bytes(uc_.mem_read(buf, cnt))
                fs[path][pos:pos + cnt] = data
                fds[fd] = (path, pos + cnt)
                uc_.reg_write(UC_ARM64_REG_X0, cnt)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
        elif name == "read":
            fd = uc_.reg_read(UC_ARM64_REG_X0)
            buf = uc_.reg_read(UC_ARM64_REG_X1)
            cnt = uc_.reg_read(UC_ARM64_REG_X2)
            if fd in fds:
                path, pos = fds[fd]
                chunk = bytes(fs[path][pos:pos + cnt])
                uc_.mem_write(buf, chunk)
                fds[fd] = (path, pos + len(chunk))
                uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "close":
            fd = uc_.reg_read(UC_ARM64_REG_X0)
            fds.pop(fd, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "fork":
            events.append(("fork",))
            uc_.reg_write(UC_ARM64_REG_X0, 1234)  # parent branch
        else:
            events.append(("call", name))
            uc_.reg_write(UC_ARM64_REG_X0, 0)

    def hook_intr(uc_: Uc, intno: int, _ud) -> None:
        if intno != 2:  # SVC on AArch64
            uc_.emu_stop()
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        if nr == 175:  # geteuid
            uc_.reg_write(UC_ARM64_REG_X0, euid)
        elif nr == 35:  # unlinkat
            path = _read_cstr(uc_, uc_.reg_read(UC_ARM64_REG_X1))
            events.append(("unlink", path))
            fs.pop(path, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 53:  # fchmodat
            path = _read_cstr(uc_, uc_.reg_read(UC_ARM64_REG_X1))
            mode = uc_.reg_read(UC_ARM64_REG_X2)
            events.append(("chmod", path, mode))
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"Unexpected raw syscall nr={nr}")

    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.reg_write(UC_ARM64_REG_SP, stack_base + stack_size - 0x100)
    uc.reg_write(UC_ARM64_REG_LR, ret_trap)
    uc.emu_start(ctor, ret_trap)
    return {"fs": fs, "events": events}


def _strip_c_comments(src: str) -> str:
    return re.sub(
        r'"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*',
        lambda m: m.group(0) if m.group(0).startswith('"') else "",
        src,
        flags=re.S,
    )


def test_source_safety_invariants() -> None:
    daemon = _strip_c_comments(DAEMON_C.read_text(encoding="utf8"))
    loader = _strip_c_comments(LOADER_C.read_text(encoding="utf8"))
    for forbidden in ("/dev/mem", "/proc/udm", "/setting", "/etc/ld.so.preload", "Backup.bin", "nflash", "SIGKILL"):
        assert forbidden not in daemon, f"forbidden token {forbidden!r} found in daemon"
        assert forbidden not in loader, f"forbidden token {forbidden!r} found in loader"
    assert "O_RDONLY" in daemon and "BLKGETSIZE64" in daemon


def test_so_pin_and_size() -> None:
    sb = SO_PATH.read_bytes()
    assert sb[:4] == b"\x7fELF" and sb[4] == 2 and sb[18] == 0xB7
    assert len(sb) <= 65520
    sha = hashlib.sha256(sb).hexdigest()
    runner = RUNNER_PATH.read_text(encoding="utf8")
    assert f'LIB_SHA256 = "{sha}"' in runner


def test_loader_unicorn_arm_and_prev_log_fetch() -> None:
    sb = SO_PATH.read_bytes()
    defs = parse_defines(HDR_PATH.read_text(encoding="utf8"))

    # 1. Non-root must abort with zero staging and zero fork
    r_nr = _emulate_loader(sb, euid=1000)
    res_nr = r_nr["fs"]["/tmp_wbshd/readcheck_result.txt"].decode()
    assert "ABORT: not root" in res_nr
    assert str(defs["TARGET_BIN_PATH"]) not in r_nr["fs"]
    assert ("fork",) not in r_nr["events"]

    # 2. Root stages daemon into /tmp_wbshd/ only, forks once, emits DAEMON_STARTED (not ARMED)
    r_ok = _emulate_loader(sb, euid=0)
    res_ok = r_ok["fs"]["/tmp_wbshd/readcheck_result.txt"].decode()
    assert "OUTCOME: USB_SSD_DAEMON_STARTED" in res_ok
    assert "OUTCOME: USB_SSD_RAM_ARMED" not in res_ok
    assert r_ok["events"].count(("fork",)) == 1
    assert set(r_ok["fs"].keys()) == {"/tmp_wbshd/readcheck_result.txt", str(defs["TARGET_BIN_PATH"])}

    # 3. Previous log fetch copies log into result and unlinks log without staging
    r_lg = _emulate_loader(sb, euid=0, prev_log=b"OUTCOME: USB_SSD_RAM_ARMED\n")
    res_lg = r_lg["fs"]["/tmp_wbshd/readcheck_result.txt"].decode()
    assert "OUTCOME: USB_SSD_LOG_FETCHED" in res_lg
    assert str(defs["TARGET_LOG_PATH"]) not in r_lg["fs"]
    assert ("fork",) not in r_lg["events"]


def _extract_c_exfat_helper() -> str:
    src = DAEMON_C.read_text(encoding="utf8")
    m = re.search(
        r"/\* ======================== Strict exFAT Disk Validation ======================== \*/(.*?)"
        r"/\* ======================== UDC Cable Check & Disk Monitors ======================== \*/",
        src,
        flags=re.S,
    )
    assert m is not None, "could not extract validate_exfat_disk block"
    return m.group(1)


def test_exfat_validation_real_c_helper() -> None:
    """Compile the actual validate_exfat_disk() C code on host and test all disk layouts."""
    helper = _extract_c_exfat_helper()
    harness = f"""
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
{helper}
int main(int argc, char **argv) {{
    if (argc != 2) return 99;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return 98;
    off_t sz = lseek(fd, 0, SEEK_END);
    char kind[32];
    uint32_t vol_serial = 0u;
    uint64_t vbr_lba = 0ULL;
    int rc = validate_exfat_disk(fd, (uint64_t)(sz > 0 ? sz : 0), kind, sizeof(kind), &vol_serial, &vbr_lba);
    close(fd);
    printf("%d:%s:%llu:0x%08x\\n", rc, kind, (unsigned long long)vbr_lba, vol_serial);
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        c_path = tdir / "exfat_test.c"
        bin_path = tdir / "exfat_test"
        c_path.write_text(harness, encoding="utf8")
        cc = shutil.which("cc")
        cmd = [cc] if cc else [sys.executable, "-m", "ziglang", "cc"]
        subprocess.run(
            cmd + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", str(c_path), "-o", str(bin_path)],
            check=True,
        )

        def run_img(name: str, data: bytes) -> str:
            p = tdir / name
            p.write_bytes(data)
            r = subprocess.run([str(bin_path), str(p)], check=True, capture_output=True, text=True)
            return r.stdout.strip()

        def exfat_vbr(vol_serial: int) -> bytes:
            b = bytearray(512)
            b[3:11] = b"EXFAT   "
            struct.pack_into("<I", b, 0x64, vol_serial)
            b[510:512] = b"\x55\xaa"
            return bytes(b)

        # (a) Superfloppy exFAT at LBA 0
        assert run_img("superfloppy.img", exfat_vbr(0x11223344) + b"\x00" * 512) == "1:superfloppy:0:0x11223344"

        # (b) MBR partition 2 -> exFAT VBR at LBA 4
        mbr = bytearray(512 * 8)
        mbr[510:512] = b"\x55\xaa"
        p2 = 446 + 16
        mbr[p2 + 4] = 0x07
        struct.pack_into("<II", mbr, p2 + 8, 4, 4)
        mbr[4 * 512:5 * 512] = exfat_vbr(0xAABBCCDD)
        assert run_img("mbr_exfat.img", bytes(mbr)) == "1:mbr_p2:4:0xaabbccdd"

        # (c) Protective MBR (0xEE) -> GPT with empty entry 0 and exFAT entry 1 at LBA 34
        gpt_img = bytearray(512 * 40)
        gpt_img[510:512] = b"\x55\xaa"
        gpt_img[446 + 4] = 0xEE
        struct.pack_into("<II", gpt_img, 446 + 8, 1, 39)
        gpt_img[512:520] = b"EFI PART"
        struct.pack_into("<QII", gpt_img, 512 + 72, 2, 128, 128)
        ent1 = 2 * 512 + 128
        gpt_img[ent1:ent1 + 16] = b"\xa2\xa0\xd0\xeb\xe5\xb9\x33\x44\x87\xc0\x68\xb6\xb7\x26\x99\xc7"
        struct.pack_into("<QQ", gpt_img, ent1 + 32, 34, 39)
        gpt_img[34 * 512:35 * 512] = exfat_vbr(0x55667788)
        assert run_img("gpt_exfat.img", bytes(gpt_img)) == "1:gpt_p2:34:0x55667788"

        # Refusal: protective MBR + GPT with non-exFAT partition
        gpt_bad = bytearray(gpt_img)
        gpt_bad[34 * 512 + 3:34 * 512 + 11] = b"MSDOS5.0"
        assert run_img("gpt_fat.img", bytes(gpt_bad)) == "0:non_exfat:0:0x00000000"

        # Refusal: MBR with FAT32/NTFS (non-exFAT)
        mbr_bad = bytearray(mbr)
        mbr_bad[4 * 512 + 3:4 * 512 + 11] = b"NTFS    "
        assert run_img("mbr_ntfs.img", bytes(mbr_bad)) == "0:non_exfat:0:0x00000000"

        # Refusal: no MBR signature
        assert run_img("zeros.img", b"\x00" * 1024) == "0:no_mbr_sig:0:0x00000000"

        # Refusal: unreadable/truncated sector 0
        assert run_img("short.img", b"\x00" * 128) == "-1:unreadable_lba0:0:0x00000000"


def _extract_c_stage45_block() -> str:
    src = DAEMON_C.read_text(encoding="utf8")
    m = re.search(
        r"/\* ======================== Stage 45 State & Recovery Classification ======================== \*/(.*?)"
        r"/\* ======================== End Stage 45 Classification ======================== \*/",
        src,
        flags=re.S,
    )
    assert m is not None, "could not extract Stage 45 classification block"
    return m.group(1)


def test_stage45_classification_real_c_block() -> None:
    """Compile the actual Stage-45 C classification helpers on host and test every matrix."""
    block = _extract_c_stage45_block()
    harness = f"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
{block}
static int g_fail = 0;
static void chk_str(const char *label, const char *got, const char *exp) {{
    if (strcmp(got, exp) != 0) {{
        fprintf(stderr, "FAIL %s: got=%s exp=%s\\n", label, got, exp);
        g_fail++;
    }}
}}
static void chk_int(const char *label, int got, int exp) {{
    if (got != exp) {{
        fprintf(stderr, "FAIL %s: got=%d exp=%d\\n", label, got, exp);
        g_fail++;
    }}
}}
int main(void) {{
    chk_str("name_stock", start_state_name(START_VERIFIED_STOCK), "VERIFIED_STOCK");
    chk_str("name_full", start_state_name(START_PRE_MODIFIED_FULL), "PRE_MODIFIED_FULL");
    chk_str("name_part", start_state_name(START_PRE_MODIFIED_PARTIAL), "PRE_MODIFIED_PARTIAL");
    chk_str("name_unexp", start_state_name(START_UNEXPECTED), "UNEXPECTED");

    /* Starting-state classification */
    chk_int("ss_verified_stock", classify_starting_state(1, 0, 5, 0, 5), START_VERIFIED_STOCK);
    chk_int("ss_pre_full", classify_starting_state(0, 1, 0, 5, 5), START_PRE_MODIFIED_FULL);
    chk_int("ss_partial_devinfo_only", classify_starting_state(0, 1, 5, 0, 5), START_PRE_MODIFIED_PARTIAL);
    for (int r = 1; r <= 4; r++) {{
        chk_int("ss_partial_stock_dev", classify_starting_state(1, 0, 5 - r, r, 5), START_PRE_MODIFIED_PARTIAL);
        chk_int("ss_partial_repl_dev", classify_starting_state(0, 1, 5 - r, r, 5), START_PRE_MODIFIED_PARTIAL);
    }}
    chk_int("ss_unexp_total_zero", classify_starting_state(1, 0, 0, 0, 0), START_UNEXPECTED);
    chk_int("ss_unexp_total_neg", classify_starting_state(1, 0, 0, 0, -1), START_UNEXPECTED);
    chk_int("ss_unexp_no_flag", classify_starting_state(0, 0, 5, 0, 5), START_UNEXPECTED);
    chk_int("ss_unexp_both_flags", classify_starting_state(1, 1, 5, 0, 5), START_UNEXPECTED);
    chk_int("ss_unexp_word_sum", classify_starting_state(1, 0, 3, 1, 5), START_UNEXPECTED);
    chk_int("ss_unexp_neg_word", classify_starting_state(1, 0, 6, -1, 5), START_UNEXPECTED);

    /* RAM recovery classification */
    chk_str("ram_untouched_0", classify_ram_recovery(0, RESTORE_NOTHING_TO_RESTORE), "Nothing to restore");
    chk_str("ram_touched_1", classify_ram_recovery(1, RESTORE_VERIFIED), "Verified");
    chk_str("ram_touched_ext", classify_ram_recovery(1, RESTORE_UNKNOWN_EXTERNAL), "Unknown");
    chk_str("ram_touched_0", classify_ram_recovery(1, RESTORE_NOTHING_TO_RESTORE), "Failed");
    for (int rc = -7; rc <= -1; rc++) {{
        chk_str("ram_touched_err", classify_ram_recovery(1, rc), "Failed");
    }}

    /* USB recovery classification */
    chk_str("usb_untouched_0", classify_usb_recovery(0, 0), "Nothing to restore");
    chk_str("usb_touched_0", classify_usb_recovery(1, 0), "Verified");
    chk_str("usb_touched_neg1", classify_usb_recovery(1, -1), "Failed");
    chk_str("usb_touched_neg8", classify_usb_recovery(1, -8), "Failed");

    /* Combine priority matrix: Failed > Unknown > Verified > Nothing to restore */
    const char *vals[4] = {{"Nothing to restore", "Verified", "Unknown", "Failed"}};
    for (int i = 0; i < 4; i++) {{
        for (int j = 0; j < 4; j++) {{
            const char *exp = vals[i > j ? i : j];
            chk_str("combine", combine_recovery_status(vals[i], vals[j]), exp);
        }}
    }}

    /* Final exit code precedence */
    chk_int("exit_0_verified", compute_final_exit_code(0, "Verified"), 0);
    chk_int("exit_0_nothing", compute_final_exit_code(0, "Nothing to restore"), 0);
    chk_int("exit_0_failed", compute_final_exit_code(0, "Failed"), 5);
    chk_int("exit_0_unknown", compute_final_exit_code(0, "Unknown"), 6);
    chk_int("exit_4_failed", compute_final_exit_code(4, "Failed"), 4);
    chk_int("exit_4_verified", compute_final_exit_code(4, "Verified"), 4);
    chk_int("exit_2_failed", compute_final_exit_code(2, "Failed"), 2);

    /* Storage identity continuity checks (Topic #5) */
    struct ssd_identity base_id;
    memset(&base_id, 0, sizeof(base_id));
    base_id.size_bytes = 1000000000ULL;
    base_id.vbr_lba = 34ULL;
    base_id.vol_serial = 0x11223344u;
    snprintf(base_id.vendor, sizeof(base_id.vendor), "ACME");
    snprintf(base_id.model, sizeof(base_id.model), "SSD-PRO");
    snprintf(base_id.sysfs_devpath, sizeof(base_id.sysfs_devpath), "../../devices/pci0/usb1/sda");
    snprintf(base_id.fs_kind, sizeof(base_id.fs_kind), "gpt_p2");
    char reason[32];

    struct ssd_identity cur_id = base_id;
    chk_int("id_match", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 1);
    chk_str("id_match_reason", reason, "");

    chk_int("id_null_expected", ssd_identity_matches(NULL, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_null_expected_r", reason, "null_identity");
    chk_int("id_null_current", ssd_identity_matches(&base_id, NULL, reason, sizeof(reason)), 0);
    chk_str("id_null_current_r", reason, "null_identity");

    cur_id = base_id; cur_id.size_bytes += 512ULL;
    chk_int("id_size", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_size_r", reason, "size_bytes");

    cur_id = base_id; cur_id.vbr_lba = 0ULL;
    chk_int("id_lba", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_lba_r", reason, "vbr_lba");

    cur_id = base_id; cur_id.vol_serial = 0xAABBCCDDu;
    chk_int("id_serial", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_serial_r", reason, "vol_serial");

    cur_id = base_id; snprintf(cur_id.vendor, sizeof(cur_id.vendor), "OTHER");
    chk_int("id_vendor", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_vendor_r", reason, "vendor");

    cur_id = base_id; snprintf(cur_id.model, sizeof(cur_id.model), "SSD-MINI");
    chk_int("id_model", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_model_r", reason, "model");

    cur_id = base_id; snprintf(cur_id.sysfs_devpath, sizeof(cur_id.sysfs_devpath), "../../devices/pci0/usb2/sda");
    chk_int("id_devpath", ssd_identity_matches(&base_id, &cur_id, reason, sizeof(reason)), 0);
    chk_str("id_devpath_r", reason, "sysfs_devpath");

    /* Operator log truncation & checkpoint assessment (Topic #1) */
    chk_str("log_null", assess_operator_log_report(NULL), "Unknown");
    chk_str("log_empty", assess_operator_log_report(""), "Unknown");
    chk_str("log_garbage", assess_operator_log_report("random output\\n"), "Unknown");
    chk_str("log_trunc_pre_usb",
            assess_operator_log_report("CHECKPOINT: PRE_USB_HOST (switching)\\n"),
            "Unknown");
    chk_str("log_trunc_pre_ram",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RAM_PATCH (/dev/rm1)\\n"),
            "Unknown");
    chk_str("log_trunc_post_ram",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RAM_PATCH (/dev/rm1)\\n"
                "CHECKPOINT: POST_RAM_PATCH (pr=0 state=VERIFIED_STOCK)\\n"),
            "Unknown");
    chk_str("log_missing_exit",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RAM_PATCH (/dev/rm1)\\n"
                "CHECKPOINT: PRE_RECOVERY (SIGNAL_STOP)\\n"
                "RECOVERY_STATUS: Verified\\n"
                "CHECKPOINT: POST_RECOVERY (Verified)\\n"),
            "Unknown");
    chk_str("log_full_verified",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RAM_PATCH (/dev/rm1)\\n"
                "CHECKPOINT: POST_RAM_PATCH (pr=0 state=VERIFIED_STOCK)\\n"
                "CHECKPOINT: PRE_RECOVERY (SIGNAL_STOP)\\n"
                "RECOVERY_STATUS: Verified\\n"
                "EXIT_CODE: 0\\n"
                "CHECKPOINT: POST_RECOVERY (Verified)\\n"),
            "Verified");
    chk_str("log_full_failed",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RECOVERY (SSD_DISCONNECTED)\\n"
                "RECOVERY_STATUS: Failed\\n"
                "EXIT_CODE: 5\\n"
                "CHECKPOINT: POST_RECOVERY (Failed)\\n"),
            "Failed");
    chk_str("log_full_unknown",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "CHECKPOINT: PRE_RECOVERY (SIGNAL_STOP)\\n"
                "RECOVERY_STATUS: Unknown\\n"
                "EXIT_CODE: 6\\n"
                "CHECKPOINT: POST_RECOVERY (Unknown)\\n"),
            "Unknown");
    chk_str("log_full_nothing",
            assess_operator_log_report(
                "CHECKPOINT: PRE_RECOVERY (NO_SSD_DETECTED)\\n"
                "RECOVERY_STATUS: Nothing to restore\\n"
                "EXIT_CODE: 3\\n"
                "CHECKPOINT: POST_RECOVERY (Nothing to restore)\\n"),
            "Nothing to restore");
    chk_str("log_bad_status",
            assess_operator_log_report(
                "CHECKPOINT: PRE_USB_HOST (switching)\\n"
                "RECOVERY_STATUS: Partial\\n"
                "EXIT_CODE: 0\\n"
                "CHECKPOINT: POST_RECOVERY (Partial)\\n"),
            "Unknown");

    if (g_fail) return 1;
    printf("STAGE45_OK\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        c_path = tdir / "stage45_test.c"
        bin_path = tdir / "stage45_test"
        c_path.write_text(harness, encoding="utf8")
        cc = shutil.which("cc")
        cmd = [cc] if cc else [sys.executable, "-m", "ziglang", "cc"]
        subprocess.run(
            cmd + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", str(c_path), "-o", str(bin_path)],
            check=True,
        )
        r = subprocess.run([str(bin_path)], check=True, capture_output=True, text=True)
        assert r.stdout.strip() == "STAGE45_OK"


def test_daemon_hardening_invariants() -> None:
    src = _strip_c_comments(DAEMON_C.read_text(encoding="utf8"))
    # Fix 1: ptrace waitpid status checks & dead-tracee guard
    for tok in ("WIFEXITED", "WIFSIGNALED", "WIFSTOPPED", "SIGTRAP | 0x80", "tracee_dead", "PTRACE_DETACH"):
        assert tok in src, f"missing Fix 1 token: {tok}"
    # Fix 2: strict exFAT refusal outcome
    assert "validate_exfat_disk" in src
    assert "OUTCOME: REFUSED_NON_EXFAT_SSD" in src
    # Fix 3: remote otgcore STOP teardown
    assert "remote_otgcore_stop" in src
    assert "hs->remote_started" in src
    # Fix 4: guarded restore on exit
    assert "restore_slot_from_scsi_in_ram" in src
    assert "cur_fn == bk->new_open_fn" in src
    assert "cur == g_patches[i].repl" in src
    # Fix 5: hold-loop disconnect & re-enumeration warnings
    assert "scan_other_sd_disk" in src
    assert "WARN: SSD_DISCONNECTED" in src
    assert "WARN: SSD_RENUMBERED" in src
    # Fix 6: UDC cable-disconnect check
    assert "/sys/class/udc" in src
    assert "configured" in src and "attached" in src
    assert "OUTCOME: REFUSED_USB_HOST_CABLE_ATTACHED" in src
    # Fix 8: daemon still emits ARMED only after patch
    assert "OUTCOME: USB_SSD_RAM_ARMED" in src
    assert src.index("patch_slot_to_scsi_in_ram(fd_mem") < src.index("OUTCOME: USB_SSD_RAM_ARMED")
    # Stage 45: non-ignored recovery + separated summary + non-stock start refusal
    assert "(void)restore_slot_from_scsi_in_ram" not in src
    assert "int teardown_usb(" in src
    for tok in ("STARTING_STATE:", "END_REASON:", "RECOVERY_STATUS:", "EXIT_CODE:", "OUTCOME: REFUSED_NON_STOCK_START"):
        assert tok in src, f"missing Stage 45 token: {tok}"
    # Stage 45+: storage identity continuity & sync checkpoints
    for tok in (
        "SSD_IDENTITY:",
        "WARN: SSD_IDENTITY_CHANGED",
        "CHECKPOINT: %s (%s)",
        'log_checkpoint("PRE_USB_HOST"',
        'log_checkpoint("PRE_RAM_PATCH"',
        'log_checkpoint("POST_RAM_PATCH"',
        'log_checkpoint("PRE_RECOVERY"',
        'log_checkpoint("POST_RECOVERY"',
        "fsync(fileno(stderr))",
    ):
        assert tok in src, f"missing Stage 45+ token: {tok}"


def test_runner_outcomes_and_clear_result() -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_usb_ssd_ram", RUNNER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Fix 8: separate outcomes recognized properly
    r_start = mod.check_result(b"readcheck 1 level 95\neuid 0\nOUTCOME: USB_SSD_DAEMON_STARTED\n== done\n")
    assert r_start["done"] and r_start["daemon_started"] and not r_start["armed"]
    r_arm = mod.check_result(b"readcheck 1 level 95\neuid 0\nOUTCOME: USB_SSD_RAM_ARMED\n== done\n")
    assert r_arm["done"] and r_arm["armed"] and not r_arm["daemon_started"]
    r_log = mod.check_result(b"readcheck 1 level 95\neuid 0\nOUTCOME: USB_SSD_LOG_FETCHED\n== done\n")
    assert r_log["done"] and r_log["log_fetched"]
    assert mod.canned_helper(b"")[0].decode().find("OUTCOME: USB_SSD_DAEMON_STARTED") >= 0

    # Fix 7: --clear-result SHA resolution (auto from manifest.json, explicit valid, invalid rejected)
    sha_a = "a" * 64
    sha_b = "B" * 64
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        assert mod.latest_saved_result_sha(root) is None
        with pytest.raises(SystemExit):
            mod.resolve_clear_sha("auto", root)
        d1 = root / "CT6_20261201_000001"
        d1.mkdir()
        (d1 / "manifest.json").write_text(
            json.dumps({"results": {"ct6": {"result": {"sha256": sha_a}}}}),
            encoding="utf8",
        )
        assert mod.resolve_clear_sha("auto", root) == sha_a
        assert mod.resolve_clear_sha(sha_b, root) == sha_b.lower()
        with pytest.raises(SystemExit):
            mod.resolve_clear_sha("not-a-sha", root)


def test_patched_scsi_open_in_unicorn() -> None:
    """Emulate the patched ADRP+ADD+XFER+SPD+TYPE words directly in Unicorn ARM64."""
    defs = parse_defines(HDR_PATH.read_text(encoding="utf8"))
    base = 0x50000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, 0x100000, UC_PROT_ALL)

    adrp_off = int(defs["MCMN_PATCH_ADRP_OFF"])
    add_off = int(defs["MCMN_PATCH_ADD_OFF"])
    adrp_new = int(defs["MCMN_PATCH_ADRP_NEW"])
    add_new = int(defs["MCMN_PATCH_ADD_NEW"])

    # Decode target page+imm12 and place "/dev/sda\0" there
    immlo = (adrp_new >> 29) & 3
    immhi = (adrp_new >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    sda_page = (adrp_off & ~0xFFF) + (imm << 12)
    sda_off = sda_page + ((add_new >> 10) & 0xFFF)
    uc.mem_write(base + sda_off, b"/dev/sda\x00")

    # Execute patched ADRP + ADD + 1MB-DMA + V90 + SDXC
    uc.mem_write(base + 0x1000, struct.pack("<IIIII",
        adrp_new,
        add_new,
        int(defs["MCMN_PATCH_XFER_NEW"]),
        int(defs["MCMN_PATCH_SPD_NEW"]),
        int(defs["MCMN_PATCH_TYPE_NEW"]),
    ))
    # Map ADRP at its exact relative offset so PC-relative delta matches real binary
    uc.mem_write(base + adrp_off, struct.pack("<I", adrp_new))
    uc.emu_start(base + adrp_off, base + adrp_off + 4)
    uc.mem_write(base + adrp_off + 4, struct.pack("<IIII",
        add_new,
        int(defs["MCMN_PATCH_XFER_NEW"]),
        int(defs["MCMN_PATCH_SPD_NEW"]),
        int(defs["MCMN_PATCH_TYPE_NEW"]),
    ))
    uc.emu_start(base + adrp_off + 4, base + adrp_off + 20)

    x22 = uc.reg_read(UC_ARM64_REG_X22)
    assert _read_cstr(uc, x22) == "/dev/sda"
    # Note: XFER -> x0=0x100000, SPD -> w1=0x2d0, TYPE -> w0=0x8202 (overwrites x0 last)
    assert uc.reg_read(UC_ARM64_REG_X1) == 0x2D0
    assert uc.reg_read(UC_ARM64_REG_X0) == 0x8202

    # Check XFER separately so x0=0x100000 is asserted too
    uc.emu_start(base + adrp_off + 8, base + adrp_off + 12)
    assert uc.reg_read(UC_ARM64_REG_X0) == 0x100000


def _extract_c_patch_types_and_table() -> str:
    src = DAEMON_C.read_text(encoding="utf8")
    m = re.search(
        r"(struct scsi_patch_entry \{.*?static const struct scsi_patch_entry g_patches\[5\] = \{.*?\};)",
        src,
        flags=re.S,
    )
    assert m is not None, "could not extract scsi_patch_entry / scsi_patch_backup / g_patches"
    # Drop struct usb_host_state since the mock-mem harness only tests RAM patch/restore.
    return re.sub(r"struct usb_host_state \{.*?\};\s*", "", m.group(1), flags=re.S)


def _extract_c_mem_helpers() -> str:
    src = DAEMON_C.read_text(encoding="utf8")
    m = re.search(
        r"(static int mem_rd\(int fd, uint64_t addr, void \*buf, size_t n\).*?)"
        r"static int find_im_pid\(void\)",
        src,
        flags=re.S,
    )
    assert m is not None, "could not extract mem_rd/mem_wr helpers"
    return m.group(1)


def _extract_c_patch_and_restore() -> str:
    src = DAEMON_C.read_text(encoding="utf8")
    m = re.search(
        r"(static int restore_slot_from_scsi_in_ram\(int im_pid, struct scsi_patch_backup \*bk\).*?)"
        r"/\* ======================== Read-Only Sysfs USB/SSD Diagnostics ======================== \*/",
        src,
        flags=re.S,
    )
    assert m is not None, "could not extract restore_slot_from_scsi_in_ram / patch_slot_to_scsi_in_ram"
    return m.group(1)


def test_recovery_scenarios_real_c_mock_mem() -> None:
    """Host-compiled C unit test running real patch/restore functions against mock /proc/<pid>/mem.

    OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
    """
    types_and_tbl = _extract_c_patch_types_and_table()
    stage45_block = _extract_c_stage45_block()
    mem_helpers = _extract_c_mem_helpers()
    patch_restore = _extract_c_patch_and_restore()

    harness = f"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "usb_ssd_target.h"

#ifdef TARGET_SLOT_FALLBACK
#define MOCK_TARGET_PATH TARGET_SLOT_FALLBACK
#else
#define MOCK_TARGET_PATH "/dev/mmcblk0"
#endif

static ssize_t raw_pread(int fd, void *buf, size_t n, off_t off) {{ return pread(fd, buf, n, off); }}
static ssize_t raw_pwrite(int fd, const void *buf, size_t n, off_t off) {{ return pwrite(fd, buf, n, off); }}
static int raw_close(int fd) {{ return close(fd); }}

static void log_msg(const char *fmt, ...) {{
    (void)fmt;
}}

{types_and_tbl}
{stage45_block}

static const int MOCK_PID = 4242;
static const uint64_t MOCK_BASE = 0x10000ULL;
static int g_mock_fd = -1;
static uint64_t g_mock_size = 0;
static int g_fail_open_errno = 0;
static int g_fail_pwrite_on_call = 0;
static int g_fail_pwrite_errno = EIO;
static int g_pwrite_calls = 0;
static uint64_t g_write_events = 0;

static void mock_reset_faults(void) {{
    g_fail_open_errno = 0;
    g_fail_pwrite_on_call = 0;
    g_fail_pwrite_errno = EIO;
    g_pwrite_calls = 0;
    g_write_events = 0;
}}

static int mock_open(const char *path, int flags) {{
    (void)flags;
    if (!path || strstr(path, "/proc/4242/mem") == NULL) {{
        errno = ENOENT;
        return -1;
    }}
    if (g_fail_open_errno != 0) {{
        errno = g_fail_open_errno;
        return -1;
    }}
    return g_mock_fd;
}}

static int mock_close(int fd) {{
    if (fd == g_mock_fd) return 0;
    return raw_close(fd);
}}

static ssize_t mock_pread(int fd, void *buf, size_t n, off_t off) {{
    if (fd != g_mock_fd) return raw_pread(fd, buf, n, off);
    if ((uint64_t)off < MOCK_BASE) {{ errno = EIO; return -1; }}
    uint64_t rel = (uint64_t)off - MOCK_BASE;
    if (rel > g_mock_size || n > g_mock_size - rel) {{ errno = EIO; return -1; }}
    return raw_pread(fd, buf, n, (off_t)rel);
}}

static ssize_t mock_pwrite(int fd, const void *buf, size_t n, off_t off) {{
    if (fd != g_mock_fd) return raw_pwrite(fd, buf, n, off);
    g_pwrite_calls++;
    if (g_fail_pwrite_on_call > 0 && g_pwrite_calls == g_fail_pwrite_on_call) {{
        errno = g_fail_pwrite_errno;
        return -1;
    }}
    if ((uint64_t)off < MOCK_BASE) {{ errno = EIO; return -1; }}
    uint64_t rel = (uint64_t)off - MOCK_BASE;
    if (rel > g_mock_size || n > g_mock_size - rel) {{ errno = EIO; return -1; }}
    g_write_events++;
    return raw_pwrite(fd, buf, n, (off_t)rel);
}}

#define open mock_open
#define close mock_close
#define pread mock_pread
#define pwrite mock_pwrite

{mem_helpers}
{patch_restore}

#undef open
#undef close
#undef pread
#undef pwrite

struct mock_layout {{
    uint64_t mcmn_base;
    uint64_t devinfo_arr_va;
    uint64_t devinfo_open_va;
    uint64_t target_str_va;
    uint64_t fn_rm_open_va;
    uint64_t fn_scsi_open_va;
    uint64_t total_size;
}};

static uint64_t compute_mcmn_span(void) {{
    uint64_t m = 0;
    uint64_t cands[] = {{
        MCMN_DEVINFO_PTR_OFF + 8ULL,
        MCMN_DEVINFO_CNT_OFF + 4ULL,
        MCMN_FN_SCSI_OPEN_OFF + 4ULL,
        MCMN_FN_RM_OPEN_OFF + 4ULL,
        MCMN_PATCH_ADRP_OFF + 4ULL,
        MCMN_PATCH_ADD_OFF + 4ULL,
        MCMN_PATCH_XFER_OFF + 4ULL,
        MCMN_PATCH_SPD_OFF + 4ULL,
        MCMN_PATCH_TYPE_OFF + 4ULL,
    }};
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {{
        if (cands[i] > m) m = cands[i];
    }}
    return (m + 0x10000ULL) & ~0xFFFULL;
}}

static void ind_write(uint64_t va, const void *buf, size_t n) {{
    uint64_t rel = va - MOCK_BASE;
    if (raw_pwrite(g_mock_fd, buf, n, (off_t)rel) != (ssize_t)n) {{
        fprintf(stderr, "ind_write failed at 0x%llx\\n", (unsigned long long)va);
        exit(2);
    }}
}}

static void ind_read(uint64_t va, void *buf, size_t n) {{
    uint64_t rel = va - MOCK_BASE;
    if (raw_pread(g_mock_fd, buf, n, (off_t)rel) != (ssize_t)n) {{
        fprintf(stderr, "ind_read failed at 0x%llx\\n", (unsigned long long)va);
        exit(2);
    }}
}}

static uint32_t ind_rd32(uint64_t va) {{
    uint32_t v = 0;
    ind_read(va, &v, 4);
    return v;
}}

static uint64_t ind_rd64(uint64_t va) {{
    uint64_t v = 0;
    ind_read(va, &v, 8);
    return v;
}}

static void ind_wr32(uint64_t va, uint32_t v) {{ ind_write(va, &v, 4); }}
static void ind_wr64(uint64_t va, uint64_t v) {{ ind_write(va, &v, 8); }}

static void reset_stock_image(const struct mock_layout *lay) {{
    uint8_t zero[4096];
    memset(zero, 0, sizeof(zero));
    for (uint64_t off = 0; off < lay->total_size; off += sizeof(zero)) {{
        size_t chunk = (lay->total_size - off < sizeof(zero)) ? (size_t)(lay->total_size - off) : sizeof(zero);
        (void)raw_pwrite(g_mock_fd, zero, chunk, (off_t)off);
    }}
    uint32_t cnt = 1u;
    ind_wr64(lay->mcmn_base + MCMN_DEVINFO_PTR_OFF, lay->devinfo_arr_va);
    ind_wr32(lay->mcmn_base + MCMN_DEVINFO_CNT_OFF, cnt);
    ind_wr64(lay->devinfo_arr_va + 0x00ULL, lay->target_str_va);
    ind_wr64(lay->devinfo_open_va, lay->fn_rm_open_va);
    ind_write(lay->target_str_va, MOCK_TARGET_PATH, strlen(MOCK_TARGET_PATH) + 1u);
    for (int i = 0; i < 5; i++) {{
        ind_wr32(lay->mcmn_base + g_patches[i].off, g_patches[i].orig);
    }}
    mock_reset_faults();
}}

static int count_sites_matching(const struct mock_layout *lay, int want_repl) {{
    int n = 0;
    if (ind_rd64(lay->devinfo_open_va) == (want_repl ? lay->fn_scsi_open_va : lay->fn_rm_open_va)) n++;
    for (int i = 0; i < 5; i++) {{
        uint32_t exp = want_repl ? g_patches[i].repl : g_patches[i].orig;
        if (ind_rd32(lay->mcmn_base + g_patches[i].off) == exp) n++;
    }}
    return n;
}}

static int g_fail = 0;
static void report_row(const char *scen, const char *exp, const char *obs, int ok, const char *chk) {{
    printf("| %s | %s | %s | %s (%s) |\\n", scen, exp, obs, ok ? "PASS" : "FAIL", chk);
    if (!ok) g_fail++;
}}

static int ram_touched_of(const struct scsi_patch_backup *bk) {{
    if (bk->active || bk->devinfo_flipped) return 1;
    for (int i = 0; i < 5; i++) {{
        if (bk->word_patched[i]) return 1;
    }}
    return 0;
}}

int main(void) {{
    char tmpl[] = "/tmp/usb_ssd_mock_mem_XXXXXX";
    g_mock_fd = mkstemp(tmpl);
    if (g_mock_fd < 0) {{ perror("mkstemp"); return 2; }}
    (void)unlink(tmpl);

    uint64_t span = compute_mcmn_span();
    struct mock_layout lay;
    lay.mcmn_base = MOCK_BASE;
    lay.devinfo_arr_va = MOCK_BASE + span + 0x1000ULL;
    lay.devinfo_open_va = lay.devinfo_arr_va + 0x18ULL;
    lay.target_str_va = MOCK_BASE + span + 0x2000ULL;
    lay.fn_rm_open_va = MOCK_BASE + MCMN_FN_RM_OPEN_OFF;
    lay.fn_scsi_open_va = MOCK_BASE + MCMN_FN_SCSI_OPEN_OFF;
    lay.total_size = span + 0x3000ULL;
    g_mock_size = lay.total_size;
    if (ftruncate(g_mock_fd, (off_t)g_mock_size) != 0) {{ perror("ftruncate"); return 2; }}

    printf("RECOV_TABLE_START\\n");
    printf("| Scenario | Expected | Observed | Independent Check |\\n");
    printf("|---|---|---|---|\\n");

    /* Sanity exercise unused extracted helpers so strict -Wall -Wextra -Werror stays clean. */
    reset_stock_image(&lay);
    uint16_t dummy16 = 0;
    if (mem_rd16(g_mock_fd, lay.mcmn_base + MCMN_DEVINFO_CNT_OFF, &dummy16) != 0 || dummy16 != 1u) {{
        fprintf(stderr, "mem_rd16 sanity failed\\n");
        return 2;
    }}
    if (ssd_identity_matches(NULL, NULL, NULL, 0) != 0) {{
        fprintf(stderr, "ssd_identity_matches sanity failed\\n");
        return 2;
    }}

    /* 1. stock_full_patch_verified_restore */
    {{
        reset_stock_image(&lay);
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        int mod_sites = count_sites_matching(&lay, 1);
        int rrc = restore_slot_from_scsi_in_ram(MOCK_PID, &bk);
        int stock_sites = count_sites_matching(&lay, 0);
        const char *rst = combine_recovery_status(classify_ram_recovery(1, rrc), classify_usb_recovery(0, 0));
        int ex = compute_final_exit_code(0, rst);
        char obs[160];
        snprintf(obs, sizeof(obs), "state=%s pr=%d mod=%d/6 rrc=%d rst=\\"%s\\" exit=%d",
                 start_state_name(st), pr, mod_sites, rrc, rst, ex);
        int ok = (st == START_VERIFIED_STOCK && pr == 0 && mod_sites == 6 &&
                  rrc == RESTORE_VERIFIED && stock_sites == 6 &&
                  strcmp(rst, "Verified") == 0 && ex == 0);
        report_row("stock_full_patch_verified_restore",
                   "VERIFIED_STOCK pr=0 mod=6/6 rrc=1 Verified exit=0",
                   obs, ok, stock_sites == 6 ? "6/6 sites match stock" : "stock mismatch");
    }}

    /* 2. pre_modified_full_refused */
    {{
        reset_stock_image(&lay);
        ind_wr64(lay.devinfo_open_va, lay.fn_scsi_open_va);
        for (int i = 0; i < 5; i++) ind_wr32(lay.mcmn_base + g_patches[i].off, g_patches[i].repl);
        mock_reset_faults();
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        int touched = ram_touched_of(&bk);
        int rrc = touched ? restore_slot_from_scsi_in_ram(MOCK_PID, &bk) : RESTORE_NOTHING_TO_RESTORE;
        const char *rst = classify_ram_recovery(touched, rrc);
        int ex = compute_final_exit_code(4, rst);
        int still_repl = count_sites_matching(&lay, 1);
        char obs[160];
        snprintf(obs, sizeof(obs), "state=%s pr=%d writes=%llu rst=\\"%s\\" exit=%d",
                 start_state_name(st), pr, (unsigned long long)g_write_events, rst, ex);
        int ok = (st == START_PRE_MODIFIED_FULL && pr == -14 && g_write_events == 0 &&
                  still_repl == 6 && strcmp(rst, "Nothing to restore") == 0 && ex == 4);
        report_row("pre_modified_full_refused",
                   "PRE_MODIFIED_FULL pr=-14 writes=0 Nothing_to_restore exit=4",
                   obs, ok, g_write_events == 0 ? "0 bytes changed" : "unexpected write");
    }}

    /* 3. pre_modified_partial_refused */
    {{
        reset_stock_image(&lay);
        ind_wr32(lay.mcmn_base + g_patches[0].off, g_patches[0].repl);
        ind_wr32(lay.mcmn_base + g_patches[3].off, g_patches[3].repl);
        mock_reset_faults();
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        int touched = ram_touched_of(&bk);
        int rrc = touched ? restore_slot_from_scsi_in_ram(MOCK_PID, &bk) : RESTORE_NOTHING_TO_RESTORE;
        const char *rst = classify_ram_recovery(touched, rrc);
        int ex = compute_final_exit_code(4, rst);
        int untouched = (ind_rd32(lay.mcmn_base + g_patches[0].off) == g_patches[0].repl &&
                         ind_rd32(lay.mcmn_base + g_patches[3].off) == g_patches[3].repl &&
                         ind_rd32(lay.mcmn_base + g_patches[1].off) == g_patches[1].orig &&
                         ind_rd32(lay.mcmn_base + g_patches[2].off) == g_patches[2].orig &&
                         ind_rd32(lay.mcmn_base + g_patches[4].off) == g_patches[4].orig &&
                         ind_rd64(lay.devinfo_open_va) == lay.fn_rm_open_va);
        char obs[160];
        snprintf(obs, sizeof(obs), "state=%s pr=%d writes=%llu rst=\\"%s\\" exit=%d",
                 start_state_name(st), pr, (unsigned long long)g_write_events, rst, ex);
        int ok = (st == START_PRE_MODIFIED_PARTIAL && pr == -13 && g_write_events == 0 &&
                  untouched && strcmp(rst, "Nothing to restore") == 0 && ex == 4);
        report_row("pre_modified_partial_refused",
                   "PRE_MODIFIED_PARTIAL pr=-13 writes=0 Nothing_to_restore exit=4",
                   obs, ok, (g_write_events == 0 && untouched) ? "0 bytes changed" : "state altered");
    }}

    /* 4. mid_patch_write_fail_rollback */
    {{
        reset_stock_image(&lay);
        g_fail_pwrite_on_call = 3; /* fail on 3rd word (index 2) */
        g_fail_pwrite_errno = EIO;
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        int active_after_fail = bk.active;
        g_fail_pwrite_on_call = 0;
        int rrc = restore_slot_from_scsi_in_ram(MOCK_PID, &bk);
        const char *rst = classify_ram_recovery(1, rrc);
        int ex = compute_final_exit_code(4, rst);
        int all_stock = (count_sites_matching(&lay, 0) == 6);
        char obs[160];
        snprintf(obs, sizeof(obs), "pr=%d active=%d rrc=%d rst=\\"%s\\" exit=%d",
                 pr, active_after_fail, rrc, rst, ex);
        int ok = (pr == -9 && active_after_fail == 1 && bk.devinfo_flipped == 0 &&
                  rrc == RESTORE_VERIFIED && all_stock && strcmp(rst, "Verified") == 0 && ex == 4);
        report_row("mid_patch_write_fail_rollback",
                   "pr=-9 active=1 rrc=1 Verified exit=4",
                   obs, ok, all_stock ? "words 0..1 restored, devinfo untouched" : "rollback mismatch");
    }}

    /* 5. restore_open_fail_reports_failed */
    {{
        reset_stock_image(&lay);
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        g_fail_open_errno = EACCES;
        int rrc = restore_slot_from_scsi_in_ram(MOCK_PID, &bk);
        g_fail_open_errno = 0;
        const char *rst = classify_ram_recovery(1, rrc);
        int ex = compute_final_exit_code(0, rst);
        int still_mod = count_sites_matching(&lay, 1);
        char obs[160];
        snprintf(obs, sizeof(obs), "rrc=%d rst=\\"%s\\" exit=%d mod_left=%d/6",
                 rrc, rst, ex, still_mod);
        int ok = (pr == 0 && rrc == -1 && strcmp(rst, "Failed") == 0 && ex == 5 && still_mod == 6);
        report_row("restore_open_fail_reports_failed",
                   "rrc=-1 Failed exit=5 mod_left=6/6",
                   obs, ok, still_mod == 6 ? "target bytes still remain" : "unexpected change");
    }}

    /* 6. external_overwrite_reports_unknown */
    {{
        reset_stock_image(&lay);
        struct scsi_patch_backup bk;
        enum start_state_kind st = START_UNEXPECTED;
        int pr = patch_slot_to_scsi_in_ram(g_mock_fd, lay.mcmn_base, MOCK_TARGET_PATH, &bk, &st);
        ind_wr32(lay.mcmn_base + g_patches[2].off, 0xDEADBEEFu);
        int rrc = restore_slot_from_scsi_in_ram(MOCK_PID, &bk);
        const char *rst = classify_ram_recovery(1, rrc);
        int ex = compute_final_exit_code(0, rst);
        uint32_t ext_word = ind_rd32(lay.mcmn_base + g_patches[2].off);
        int other_stock = (ind_rd64(lay.devinfo_open_va) == lay.fn_rm_open_va &&
                           ind_rd32(lay.mcmn_base + g_patches[0].off) == g_patches[0].orig &&
                           ind_rd32(lay.mcmn_base + g_patches[1].off) == g_patches[1].orig &&
                           ind_rd32(lay.mcmn_base + g_patches[3].off) == g_patches[3].orig &&
                           ind_rd32(lay.mcmn_base + g_patches[4].off) == g_patches[4].orig);
        char obs[160];
        snprintf(obs, sizeof(obs), "rrc=%d rst=\\"%s\\" exit=%d word2=0x%08x",
                 rrc, rst, ex, ext_word);
        int ok = (pr == 0 && rrc == RESTORE_UNKNOWN_EXTERNAL && strcmp(rst, "Unknown") == 0 &&
                  ex == 6 && ext_word == 0xDEADBEEFu && other_stock);
        report_row("external_overwrite_reports_unknown",
                   "rrc=-8 Unknown exit=6 word2=0xdeadbeef",
                   obs, ok, (ext_word == 0xDEADBEEFu && other_stock) ? "external value preserved" : "clobbered");
    }}

    /* 7. truncated_or_missing_operator_log */
    {{
        const char *r_null = assess_operator_log_report(NULL);
        const char *r_empty = assess_operator_log_report("");
        const char *r_t_usb = assess_operator_log_report("CHECKPOINT: PRE_USB_HOST (switching)\\n");
        const char *r_t_ram = assess_operator_log_report(
            "CHECKPOINT: PRE_USB_HOST (switching)\\nCHECKPOINT: PRE_RAM_PATCH (slot)\\n");
        const char *r_t_post = assess_operator_log_report(
            "CHECKPOINT: PRE_USB_HOST (switching)\\nCHECKPOINT: PRE_RAM_PATCH (slot)\\n"
            "CHECKPOINT: POST_RAM_PATCH (pr=0 state=VERIFIED_STOCK)\\n");
        const char *r_no_ex = assess_operator_log_report(
            "CHECKPOINT: PRE_USB_HOST (switching)\\nCHECKPOINT: PRE_RAM_PATCH (slot)\\n"
            "CHECKPOINT: PRE_RECOVERY (SIGNAL_STOP)\\nRECOVERY_STATUS: Verified\\n"
            "CHECKPOINT: POST_RECOVERY (Verified)\\n");
        const char *r_ok = assess_operator_log_report(
            "CHECKPOINT: PRE_USB_HOST (switching)\\nCHECKPOINT: PRE_RAM_PATCH (slot)\\n"
            "CHECKPOINT: POST_RAM_PATCH (pr=0 state=VERIFIED_STOCK)\\n"
            "CHECKPOINT: PRE_RECOVERY (SIGNAL_STOP)\\nRECOVERY_STATUS: Verified\\n"
            "EXIT_CODE: 0\\nCHECKPOINT: POST_RECOVERY (Verified)\\n");
        const char *r_fail = assess_operator_log_report(
            "CHECKPOINT: PRE_USB_HOST (switching)\\nCHECKPOINT: PRE_RECOVERY (SSD_DISCONNECTED)\\n"
            "RECOVERY_STATUS: Failed\\nEXIT_CODE: 5\\nCHECKPOINT: POST_RECOVERY (Failed)\\n");
        const char *r_none = assess_operator_log_report(
            "CHECKPOINT: PRE_RECOVERY (NO_SSD_DETECTED)\\nRECOVERY_STATUS: Nothing to restore\\n"
            "EXIT_CODE: 3\\nCHECKPOINT: POST_RECOVERY (Nothing to restore)\\n");
        int ok = (strcmp(r_null, "Unknown") == 0 && strcmp(r_empty, "Unknown") == 0 &&
                  strcmp(r_t_usb, "Unknown") == 0 && strcmp(r_t_ram, "Unknown") == 0 &&
                  strcmp(r_t_post, "Unknown") == 0 && strcmp(r_no_ex, "Unknown") == 0 &&
                  strcmp(r_ok, "Verified") == 0 && strcmp(r_fail, "Failed") == 0 &&
                  strcmp(r_none, "Nothing to restore") == 0);
        report_row("truncated_or_missing_operator_log",
                   "6 truncated/missing->Unknown; 3 complete->exact",
                   ok ? "all 9 log classifications matched" : "classification mismatch",
                   ok, "pure assess_operator_log_report() C call");
    }}

    printf("RECOV_TABLE_END\\n");
    raw_close(g_mock_fd);
    if (g_fail) return 1;
    printf("RECOV_SIM_OK\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        c_path = tdir / "recov_sim_test.c"
        bin_path = tdir / "recov_sim_test"
        c_path.write_text(harness, encoding="utf8")
        cc = shutil.which("cc")
        cmd = [cc] if cc else [sys.executable, "-m", "ziglang", "cc"]
        subprocess.run(
            cmd + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(HERE), str(c_path), "-o", str(bin_path)],
            check=True,
        )
        r = subprocess.run([str(bin_path)], check=True, capture_output=True, text=True)
        print(r.stdout, end="")
        assert "RECOV_SIM_OK" in r.stdout
        for name in (
            "stock_full_patch_verified_restore",
            "pre_modified_full_refused",
            "pre_modified_partial_refused",
            "mid_patch_write_fail_rollback",
            "restore_open_fail_reports_failed",
            "external_overwrite_reports_unknown",
            "truncated_or_missing_operator_log",
        ):
            assert f"| {name} |" in r.stdout


def test_optional_firmware_libraries_match_defines() -> None:
    """When FX3_FW_ROOT or FX3A_FW_ROOT is set, verify every offset & original word against real .so files.

    kmod/*.ko files are checked only when kmod/ is unpacked under the FW root.
    """
    roots = [Path(p) for p in (os.environ.get("FX3_FW_ROOT"), os.environ.get("FX3A_FW_ROOT")) if p]
    if not roots:
        pytest.skip("FX3_FW_ROOT / FX3A_FW_ROOT not set (Sony firmware binaries are not redistributed in git)")
    defs = parse_defines(HDR_PATH.read_text(encoding="utf8"))
    for root in roots:
        mcmn = (root / "lib/libInfraMediaCommon.so").read_bytes()
        for prefix in ("ADRP", "ADD", "XFER", "SPD", "TYPE"):
            off = int(defs[f"MCMN_PATCH_{prefix}_OFF"])
            orig = int(defs[f"MCMN_PATCH_{prefix}_ORIG"])
            got = struct.unpack_from("<I", mcmn, off)[0]
            assert got == orig, f"{root} {prefix}@0x{off:x}: got 0x{got:08x}, expected 0x{orig:08x}"
        # Confirm encoded ADRP+ADD points straight to NUL-terminated "/dev/sda"
        adrp_off = int(defs["MCMN_PATCH_ADRP_OFF"])
        adrp_new = int(defs["MCMN_PATCH_ADRP_NEW"])
        add_new = int(defs["MCMN_PATCH_ADD_NEW"])
        imm = (((adrp_new >> 5) & 0x7FFFF) << 2) | ((adrp_new >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        sda_off = (adrp_off & ~0xFFF) + (imm << 12) + ((add_new >> 10) & 0xFFF)
        assert mcmn[sda_off:sda_off + 9] == b"/dev/sda\x00"
        # Confirm mp_infraIns symbol only when libInfraMediaConfig.so is present in this tree
        mcfg_path = root / "lib/libInfraMediaConfig.so"
        if mcfg_path.is_file():
            with mcfg_path.open("rb") as f:
                ef = ELFFile(f)
                dynsym = ef.get_section_by_name(".dynsym")
                ins_sym = [s for s in dynsym.iter_symbols() if s.name == "_ZN20InfraMediaConfigMcmd11mp_infraInsE"]
                assert ins_sym and ins_sym[0]["st_value"] == int(defs["MCFG_SINGLETON_PTR_OFF"])
        else:
            print(f"[info] lib/libInfraMediaConfig.so not present under {root}; skipping mp_infraIns symbol check")
        # Confirm all 7 stock kmods only when kmod/ is unpacked in this firmware root
        kmod_dir = root / "kmod"
        if kmod_dir.is_dir():
            for km in ("xhci-hcd.ko", "xhci-plat-hcd.ko", "usb_current.ko", "usb_buspwr.ko", "scsi_mod.ko", "sd_mod.ko", "usb-storage.ko"):
                assert (kmod_dir / km).is_file(), f"missing {km} in {root}"
        else:
            print(f"[info] kmod/ not present under {root}; skipping kmod file check")

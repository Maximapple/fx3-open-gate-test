#!/usr/bin/env python3
"""Offline Unicorn AArch64 full-stack emulation harness for the ZV-E1 2.02 start-up loader ("sdboot").

  FX3_DEV=/path/to/0700_part_image/dev python3 -B emu_fx3boot.py [--save-result]

Runs the real ZV-E1 2.02 /lib/ld-2.25.so, libc-2.25.so, /bin/busybox, startBTCore.sh, the static
freestanding fx3boot_helper binary, fx3boot_hook.so, fx3boot_cp.so, W1..W60 kit steps, X60..X71
outside steps, and L5..S16 coprocessor steps inside a pure-Python Unicorn AArch64 multi-process
Linux kernel + VFS + virtual-clock + raw FAT16/FAT32/exFAT block emulator.

Verifies every AGENTS.md section 5.1-5.5 offline gate. NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import posixpath
import struct
import sys
import time
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn import arm64_const as R

HERE = Path(__file__).resolve().parent
SD = HERE.parent
KIT = SD.parent
ROOT = KIT.parents[4]
OUT = HERE / "out"

DEV = Path(os.environ["FX3_DEV"]) if os.environ.get("FX3_DEV") else ROOT / "work/extracted/fx3_702/0700_part_image/dev"
PRELOAD_LINE = b"/etc/fx3boot/fx3boot_hook.so\n"
AVCAM_PHYS = 0x401000000
BUF_PHYS = 0x47F000000
CP_LO, CP_HI = 0x000C0000, 0x02700000
CP_SIZE = CP_HI - CP_LO
PCIDMA_TRANSFER = 0x40185001

IM_APP_LIBMPR_VA = 0x7F68000000

O_RDONLY, O_WRONLY, O_RDWR = 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_DIRECTORY, O_NOFOLLOW = 0o40000, 0o100000
AT_FDCWD, AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR = -100, 0x100, 0x200

ENOENT, EBADF, EACCES, EEXIST, ENOTDIR, EISDIR, EINVAL, ENOTEMPTY, ENOSYS, EPIPE, ECHILD, ELOOP, ENOTTY, ESPIPE = (
    2, 9, 13, 17, 20, 21, 22, 39, 38, 32, 10, 40, 25, 29
)

X_REG = [getattr(R, f"UC_ARM64_REG_X{i}") for i in range(31)]

RESULTS = []


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ok(cond, msg: str) -> bool:
    c = bool(cond)
    RESULTS.append((c, msg))
    print(("PASS  " if c else "FAIL  ") + msg, flush=True)
    return c


def outcome(text: str) -> str:
    for ln in text.splitlines():
        for tag in ("DONE", "NOTHING TO DO", "NOT DONE"):
            if ln.startswith(tag + ":"):
                return tag
        if ln.startswith("!!"):
            return "REFUSED"
    return "?"


def align_down(x, a=0x1000):
    return x & ~(a - 1)


def align_up(x, a=0x1000):
    return (x + a - 1) & ~(a - 1)


# ------------------------------------------------------------------ raw FAT16 / FAT32 / exFAT SD images

def wrap_mbr(part_bytes: bytes, ptype: int = 0x0C, lba_start: int = 2048) -> bytes:
    img = bytearray(lba_start * 512 + len(part_bytes))
    img[0x1BE] = 0x00
    img[0x1C2] = ptype
    struct.pack_into("<II", img, 0x1C6, lba_start, len(part_bytes) // 512)
    img[510] = 0x55
    img[511] = 0xAA
    img[lba_start * 512 :] = part_bytes
    return bytes(img)


def make_fat16_img(files: dict) -> bytes:
    bps, spc, rsvd, nfats, root_ents, fatsz = 512, 4, 4, 2, 512, 32
    clus_bytes = bps * spc
    fat_off = rsvd * bps
    root_off = fat_off + nfats * fatsz * bps
    root_secs = (root_ents * 32 + bps - 1) // bps
    data_off = root_off + root_secs * bps
    img = bytearray(data_off + 64 * clus_bytes)
    img[0:3] = b"\xEB\x3C\x90"
    struct.pack_into("<HBHBHHB", img, 0x0B, bps, spc, rsvd, nfats, root_ents, 0, 0xF8)
    struct.pack_into("<H", img, 0x16, fatsz)
    img[0x36:0x3E] = b"FAT16   "
    img[510:512] = b"\x55\xAA"
    # Root entries & clusters
    next_clus = 2
    for idx, (name83, content) in enumerate(files.items()):
        ent = bytearray(32)
        ent[0:11] = name83.ljust(11)[:11].encode("ascii")
        ent[0x0B] = 0x20
        struct.pack_into("<HI", ent, 0x1A, next_clus, len(content))
        img[root_off + idx * 32 : root_off + idx * 32 + 32] = ent
        off = data_off + (next_clus - 2) * clus_bytes
        img[off : off + len(content)] = content
        next_clus += max(1, (len(content) + clus_bytes - 1) // clus_bytes)
    return bytes(img)


def make_fat32_img(files: dict) -> bytes:
    bps, spc, rsvd, nfats, fatsz32, root_clus = 512, 4, 32, 2, 64, 2
    clus_bytes = bps * spc
    fat_off = rsvd * bps
    data_off = fat_off + nfats * fatsz32 * bps
    img = bytearray(data_off + 64 * clus_bytes)
    img[0:3] = b"\xEB\x58\x90"
    struct.pack_into("<HBHBH", img, 0x0B, bps, spc, rsvd, nfats, 0)
    struct.pack_into("<I", img, 0x24, fatsz32)
    struct.pack_into("<I", img, 0x2C, root_clus)
    img[0x52:0x5A] = b"FAT32   "
    img[510:512] = b"\x55\xAA"
    root_off = data_off + (root_clus - 2) * clus_bytes
    struct.pack_into("<I", img, fat_off + root_clus * 4, 0x0FFFFFFF)
    next_clus = 3
    for idx, (name83, content) in enumerate(files.items()):
        ent = bytearray(32)
        ent[0:11] = name83.ljust(11)[:11].encode("ascii")
        ent[0x0B] = 0x20
        struct.pack_into("<H", ent, 0x14, next_clus >> 16)
        struct.pack_into("<HI", ent, 0x1A, next_clus & 0xFFFF, len(content))
        img[root_off + idx * 32 : root_off + idx * 32 + 32] = ent
        off = data_off + (next_clus - 2) * clus_bytes
        img[off : off + len(content)] = content
        struct.pack_into("<I", img, fat_off + next_clus * 4, 0x0FFFFFFF)
        next_clus += max(1, (len(content) + clus_bytes - 1) // clus_bytes)
    return bytes(img)


def make_exfat_img(files: dict) -> bytes:
    bps_s, spc_s = 9, 3  # 512 B * 8 = 4096 B cluster
    bps = 1 << bps_s
    clus_bytes = 1 << (bps_s + spc_s)
    fat_sec, heap_sec, clus_cnt, root_clus = 24, 32, 64, 2
    fat_off = fat_sec * bps
    heap_off = heap_sec * bps
    img = bytearray(heap_off + clus_cnt * clus_bytes)
    img[0:3] = b"\xEB\x76\x90"
    img[3:11] = b"EXFAT   "
    struct.pack_into("<IIII", img, 0x50, fat_sec, 8, heap_sec, clus_cnt)
    struct.pack_into("<I", img, 0x60, root_clus)
    img[0x6C] = bps_s
    img[0x6D] = spc_s
    img[510:512] = b"\x55\xAA"
    root_off = heap_off + (root_clus - 2) * clus_bytes
    struct.pack_into("<I", img, fat_off + root_clus * 4, 0xFFFFFFFF)
    eoff = root_off
    next_clus = 3
    for fname, content in files.items():
        # File dir entry (0x85)
        e0 = bytearray(32)
        e0[0], e0[1] = 0x85, 2
        struct.pack_into("<H", e0, 4, 0x20)
        img[eoff : eoff + 32] = e0
        # Stream extension (0xC0)
        e1 = bytearray(32)
        e1[0], e1[1], e1[3] = 0xC0, 0x01, len(fname)
        struct.pack_into("<IQ", e1, 20, next_clus, len(content))
        img[eoff + 32 : eoff + 64] = e1
        # File name extension (0xC1)
        e2 = bytearray(32)
        e2[0] = 0xC1
        u16 = fname.encode("utf-16-le")[:30]
        e2[2 : 2 + len(u16)] = u16
        img[eoff + 64 : eoff + 96] = e2
        eoff += 96
        doff = heap_off + (next_clus - 2) * clus_bytes
        img[doff : doff + len(content)] = content
        struct.pack_into("<I", img, fat_off + next_clus * 4, 0xFFFFFFFF)
        next_clus += max(1, (len(content) + clus_bytes - 1) // clus_bytes)
    return bytes(img)


# ------------------------------------------------------------------ Kernel + VFS + Scheduler

class Node:
    def __init__(self, kind: str, ino: int, data: bytes = b"", mode: int = 0o100644, target: str = ""):
        self.kind = kind  # "file", "dir", "symlink", "special"
        self.ino = ino
        self.data = bytearray(data)
        self.mode = mode
        self.target = target


class Pipe:
    def __init__(self):
        self.buf = bytearray()
        self.readers = 1
        self.writers = 1


class Kernel:
    def __init__(self, host_cache: dict):
        self.host_cache = host_cache
        self.nodes = {}
        self.next_ino = 100
        self.next_pid = 200
        self.now_ns = 1_000_000_000
        self.suspend_success = 1
        self.avcam_mem = bytearray(host_cache["av-cam.bin"])
        self.cp_img = host_cache["cpapp-b.bin"]
        self.cpram = bytearray(CP_SIZE)
        self.buf_phys = bytearray(0x2000)
        self.cp_writes = {}
        self.pcidma_reads = []
        self.im_apps = {}
        self.next_im_pid = 400
        self.procs = {}
        self.trace = []
        self.trace_active = True
        self.events = []  # [(at_ns, callback)]
        self.boot_count = 0
        self._init_base_fs()

    def _ino(self) -> int:
        self.next_ino += 1
        return self.next_ino

    def _init_base_fs(self):
        for d in (
            "/", "/bin", "/usr", "/usr/bin", "/usr/lib", "/lib", "/etc", "/tmp",
            "/tmp_wbshd", "/tmp_bt", "/emu", "/dev", "/proc", "/sys",
            "/sys/kernel", "/sys/kernel/debug", "/sys/module", "/sys/module/liro",
            "/sys/module/liro/parameters", "/proc/driver", "/proc/driver/pcie",
            "/setting", "/setting/mode", "/log",
        ):
            self.mkdir_p(d, 0o755)

        hc = self.host_cache
        for p, key, mode in (
            ("/bin/busybox", "busybox", 0o100755),
            ("/lib/ld-2.25.so", "ld-2.25.so", 0o100755),
            ("/lib/libc-2.25.so", "libc-2.25.so", 0o100755),
            ("/lib/libm-2.25.so", "libm-2.25.so", 0o100755),
            ("/lib/libdl-2.25.so", "libdl-2.25.so", 0o100755),
            ("/lib/libpthread-2.25.so", "libpthread-2.25.so", 0o100755),
            ("/lib/libcrypt-2.25.so", "libcrypt-2.25.so", 0o100755),
            ("/lib/libgcc_s.so.1", "libgcc_s.so.1", 0o100755),
            ("/usr/lib/libmpr.so", "libmpr.so", 0o100755),
            ("/usr/lib/libsencore.so", "libsencore.so", 0o100755),
            ("/usr/lib/libJiritsu.so", "libJiritsu.so", 0o100755),
            ("/usr/lib/libosal_uipc.so", "libosal_uipc.so", 0o100755),
            ("/usr/bin/startBTCore.sh", "startBTCore.sh", 0o100755),
            ("/version.txt", "version.txt", 0o100644),
        ):
            self.write_file(p, hc[key], mode)

        for link, tgt in (
            ("/lib/ld-linux-aarch64.so.1", "ld-2.25.so"),
            ("/lib/libc.so.6", "libc-2.25.so"),
            ("/lib/libm.so.6", "libm-2.25.so"),
            ("/lib/libdl.so.2", "libdl-2.25.so"),
            ("/lib/libpthread.so.0", "libpthread-2.25.so"),
            ("/lib/libcrypt.so.1", "libcrypt-2.25.so"),
        ):
            self.nodes[link] = Node("symlink", self._ino(), mode=0o120777, target=tgt)

        for app in ("sh", "true", "false", "echo", "cat", "grep", "mv", "rm", "sleep", "kill", "[", "test"):
            self.nodes["/bin/" + app] = Node("symlink", self._ino(), mode=0o120777, target="busybox")

        self.nodes["/bin/pidof"] = Node("symlink", self._ino(), mode=0o120777, target="busybox")
        self.write_file("/usr/bin/btproperty.elf", hc["btproperty.elf"], 0o100755)
        self.write_file("/dev/null", b"", 0o20666)
        self.write_file("/dev/urandom", b"\x11\x22\x33\x44" * 64, 0o20666)
        self.write_file("/dev/mem", b"", 0o20600)
        self.write_file("/dev/pcidma", b"", 0o20666)
        self.write_file("/proc/version", b"Linux version 4.9.337\n", 0o100444)
        self.write_file("/proc/cmdline", b"console=ttyAMA0 root=/dev/nflasha7 memmap=0x1000000@0x401000000\n", 0o100444)
        self.write_file("/proc/mounts", b"/dev/nflasha7 / ext2 ro 0 0\n", 0o100444)
        self.write_file("/proc/iomem", b"401000000-47fffffff : System RAM\n", 0o100444)
        self.write_file("/proc/modules", b"liro 16384 0 - Live 0x0\n", 0o100444)
        self.write_file("/sys/kernel/debug/suspend_stats", b"success: 1\n", 0o100444)

    def norm(self, path: str, cwd: str = "/") -> str:
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        return posixpath.normpath(path)

    def resolve(self, path: str, cwd: str = "/", follow_last: bool = True):
        """Resolve path with symlink expansion (returns resolved_abs_path or None on ELOOP/missing)."""
        p = self.norm(path, cwd)
        if p == "/":
            return "/"
        parts = [x for x in p.split("/") if x]
        cur = "/"
        hops = 0
        i = 0
        while i < len(parts):
            nxt = "/" + parts[i] if cur == "/" else cur + "/" + parts[i]
            node = self.nodes.get(nxt)
            is_last = (i == len(parts) - 1)
            if node and node.kind == "symlink" and (not is_last or follow_last):
                hops += 1
                if hops > 16:
                    return None
                tgt = node.target
                rem = parts[i + 1 :]
                if tgt.startswith("/"):
                    parts = [x for x in posixpath.normpath(tgt).split("/") if x] + rem
                else:
                    base_parts = [x for x in cur.split("/") if x]
                    joined = posixpath.normpath("/" + "/".join(base_parts + [tgt]))
                    parts = [x for x in joined.split("/") if x] + rem
                cur = "/"
                i = 0
                continue
            cur = nxt
            i += 1
        return cur

    def mkdir_p(self, path: str, mode: int = 0o755):
        p = self.norm(path)
        if p == "/":
            self.nodes.setdefault("/", Node("dir", self._ino(), mode=0o040755))
            return
        cur = ""
        for part in p.strip("/").split("/"):
            cur += "/" + part
            if cur not in self.nodes:
                self.nodes[cur] = Node("dir", self._ino(), mode=0o040000 | (mode & 0o777))

    def write_file(self, path: str, data: bytes, mode: int = 0o100644):
        p = self.norm(path)
        parent = posixpath.dirname(p)
        self.mkdir_p(parent)
        self.nodes[p] = Node("file", self._ino(), data=data, mode=0o100000 | (mode & 0o777))

    def remove_tree(self, prefix: str):
        p = self.norm(prefix)
        for k in [k for k in self.nodes if k == p or k.startswith(p.rstrip("/") + "/")]:
            del self.nodes[k]

    def dir_children(self, dpath: str) -> list:
        dpath = dpath.rstrip("/") or "/"
        prefix = "/" if dpath == "/" else dpath + "/"
        out = []
        for k, n in self.nodes.items():
            if k != dpath and k.startswith(prefix):
                rest = k[len(prefix) :]
                if "/" not in rest:
                    out.append((rest, n.ino, 4 if n.kind == "dir" else (10 if n.kind == "symlink" else 8)))
        if dpath == "/proc":
            seen = {x[0] for x in out}
            for pid in sorted(set(self.im_apps) | {kpid for kpid, pr in self.procs.items() if not pr.exited}):
                s = str(pid)
                if s not in seen:
                    out.append((s, 50000 + pid, 4))
        return out

    def load_cpram(self, models: dict, steps: tuple):
        self.cpram = bytearray(CP_SIZE)
        o = 0x108000 - CP_LO
        self.cpram[o : o + len(self.cp_img)] = self.cp_img
        for s in steps:
            for phex, hexdata in models[s]["before"].items():
                pa = int(phex, 16)
                po = pa - CP_LO
                self.cpram[po : po + 0x1000] = bytes.fromhex(hexdata)
        self.cp_writes.clear()
        self.pcidma_reads.clear()

    def set_avcam(self, b: bytes):
        self.avcam_mem = bytearray(b)

    def spawn_im_app(self, lm_bytes: bytes, pid: int = None) -> int:
        if pid is None:
            pid = self.next_im_pid
            self.next_im_pid += 1
        self.im_apps[pid] = {"lm": bytearray(lm_bytes)}
        return pid

    def power_on(self, n: int):
        self.boot_count = n
        self.suspend_success = n
        self.write_file("/sys/kernel/debug/suspend_stats", f"success: {n}\n".encode())
        # Cold boot (n == 0) wipes RAM disk (/tmp_wbshd, /tmp, /tmp_bt); suspend-resume preserves RAM disk on ZV-E1
        if n == 0:
            self.remove_tree("/tmp_wbshd")
            self.mkdir_p("/tmp_wbshd", 0o1777)
            self.remove_tree("/tmp_bt")
            self.mkdir_p("/tmp_bt", 0o1777)
        else:
            for k in [k for k in list(self.nodes) if k.startswith("/tmp_wbshd/fx3boot.g") or k.startswith("/tmp_wbshd/fx3boot.lock.")]:
                del self.nodes[k]
        self.now_ns += 1_000_000_000

    def tree_hashes(self, base: str) -> dict:
        b = base.rstrip("/")
        out = {}
        for k, n in sorted(self.nodes.items()):
            if k == b or k.startswith(b + "/"):
                if k == b:
                    continue
                rel = k.lstrip("/")
                if n.kind == "dir":
                    out[rel + "/"] = "dir"
                elif n.kind == "symlink":
                    out[rel] = "lnk:" + n.target
                else:
                    out[rel] = sha(bytes(n.data))
        return out

    def proc_read_dynamic(self, proc, path: str):
        if path == "/proc/uptime":
            return f"{self.now_ns / 1e9:.2f} 0.00\n".encode()
        if path.startswith("/proc/self/"):
            path = f"/proc/{proc.pid}/" + path[len("/proc/self/") :]
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "proc" and parts[1].isdigit():
            pid = int(parts[1])
            leaf = parts[2]
            if pid in self.im_apps:
                app = self.im_apps[pid]
                if leaf == "comm":
                    return b"im.elf\n"
                if leaf == "maps":
                    lm_hi = IM_APP_LIBMPR_VA + align_up(len(app["lm"]))
                    return (
                        f"{IM_APP_LIBMPR_VA:x}-{lm_hi:x} r-xp 00000000 b3:0f 200 /usr/lib/libmpr.so\n"
                        f"7f6c000000-{0x7f6c000000 + align_up(len(self.host_cache['libsencore.so'])):x} r-xp 00000000 b3:0f 202 /usr/lib/libsencore.so\n"
                        f"7f6e000000-{0x7f6e000000 + align_up(len(self.host_cache['libJiritsu.so'])):x} r-xp 00000000 b3:0f 203 /usr/lib/libJiritsu.so\n"
                    ).encode()
                if leaf == "mem":
                    return ("app_mem", pid)
            if pid in self.procs:
                pr = self.procs[pid]
                if leaf == "comm":
                    return (posixpath.basename(pr.exe)[:15] + "\n").encode()
                if leaf == "status":
                    return f"Name:\t{posixpath.basename(pr.exe)[:15]}\nPid:\t{pid}\n".encode()
                if leaf == "maps":
                    return pr.maps_text().encode()
                if leaf == "exe":
                    return pr.exe
                if leaf == "cmdline":
                    return b"\x00".join(a.encode("utf8") for a in pr.argv) + (b"\x00" if pr.argv else b"")
                if leaf == "stat":
                    nm = posixpath.basename(pr.exe)[:15]
                    return f"{pid} ({nm}) S {pr.ppid} 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0\n".encode()
        return None


class FD:
    def __init__(self, kind: str, **kw):
        self.kind = kind  # "file", "dir", "pipe_r", "pipe_w", "devmem", "pcidma", "app_mem", "null", "urandom"
        self.off = 0
        self.flags = kw.get("flags", 0)
        self.path = kw.get("path", "")
        self.pipe = kw.get("pipe")
        self.pid = kw.get("pid")
        self.dents = kw.get("dents", [])
        self.cloexec = kw.get("cloexec", False)


class Proc:
    def __init__(self, kernel: Kernel, pid: int, ppid: int, role: str, exe: str):
        self.k = kernel
        self.pid = pid
        self.ppid = ppid
        self.role = role
        self.exe = exe
        self.argv = []
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.reg_write(R.UC_ARM64_REG_CPACR_EL1, self.uc.reg_read(R.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        self.uc.hook_add(UC_HOOK_INTR, self.on_svc)
        self.fds = {0: FD("null", path="/dev/null"), 1: FD("tty_out"), 2: FD("tty_err")}
        self.next_fd = 3
        self.cwd = "/"
        self.brk_cur = 0x2000000
        self.mmap_next = 0x4100000000
        self.tid_addr = 0
        self.devmem_maps = []  # [(va, phys, size)]
        self.vfork_parent = None
        self.sleep_until_ns = None
        self.wait_target = None  # None or (wpid, status_ptr)
        self.pipe_wait = None    # None or (fd, buf_ptr, count)
        self.exited = False
        self.exit_status = 0
        self.stdout_buf = bytearray()
        self.stderr_buf = bytearray()
        self.mapped_libs = []  # [(lo, hi, path)]
        self.preloaded = False
        self.killed = False

    def alloc_fd(self, fd_obj: FD, min_fd: int = 0) -> int:
        fd = min_fd
        while fd in self.fds:
            fd += 1
        self.fds[fd] = fd_obj
        return fd

    def maps_text(self) -> str:
        out = []
        for lo, hi, path in self.mapped_libs:
            out.append(f"{lo:x}-{hi:x} r-xp 00000000 b3:0f 100 {path}\n")
        return "".join(out)

    def _cstr(self, va: int, cap: int = 4096) -> str:
        out = bytearray()
        while len(out) < cap:
            b = self.uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def _trace(self, op: str, detail: str):
        if self.k.trace_active:
            self.k.trace.append((self.pid, self.role, self.exe, op, detail))

    def _finish_exit(self, code: int):
        self._sync_devmem_to_phys()
        self.exit_status = (code & 0xFF) << 8
        self.exited = True
        for f in list(self.fds.values()):
            if f.pipe:
                if f.kind == "pipe_r":
                    f.pipe.readers -= 1
                elif f.kind == "pipe_w":
                    f.pipe.writers -= 1
        self.fds.clear()
        if self.vfork_parent is not None and self.vfork_parent in self.k.procs:
            self.k.procs[self.vfork_parent].sleep_until_ns = None
            self.vfork_parent = None

    def _exec_image(self, path: str, argv: list, envp: list) -> int:
        res = self.k.resolve(path, self.cwd)
        if not res or res not in self.k.nodes or self.k.nodes[res].kind != "file":
            return -ENOENT
        data = bytes(self.k.nodes[res].data)
        if data.startswith(b"#!"):
            nl = data.find(b"\n")
            line = (data[2:nl] if nl >= 0 else data[2:]).decode("utf8", "replace").strip().split()
            interp = line[0]
            args = line[1:] + [res] + argv[1:]
            return self._exec_image(interp, [interp] + args, envp)
        if data[:4] != b"\x7fELF":
            return -ENOENT

        # Unblock vfork parent on execve
        if self.vfork_parent is not None and self.vfork_parent in self.k.procs:
            self.k.procs[self.vfork_parent].sleep_until_ns = None
            self.vfork_parent = None

        # Close FD_CLOEXEC
        for k in [k for k, v in self.fds.items() if v.cloexec]:
            del self.fds[k]

        self.exe = res
        if "fx3boot_helper" in res:
            self.role = "helper"
        elif "startBTCore" in " ".join(argv) or "btproperty" in res:
            self.role = "cam_bt"
        self.argv = list(argv)
        self.mapped_libs = []
        self.devmem_maps = []
        self.preloaded = False

        # Fresh Unicorn address space
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.reg_write(R.UC_ARM64_REG_CPACR_EL1, self.uc.reg_read(R.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        self.uc.hook_add(UC_HOOK_INTR, self.on_svc)
        self.mmap_next = 0x4100000000

        def map_elf(elf_bytes: bytes, base: int):
            e_type, = struct.unpack_from("<H", elf_bytes, 16)
            e_entry, e_phoff = struct.unpack_from("<QQ", elf_bytes, 24)
            e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
            phdr_va = 0
            max_va = 0
            has_interp = False
            if base == 0 and e_type == 3:
                base = 0x5500000000
            for i in range(e_phnum):
                pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize)
                if pt == 3:
                    has_interp = True
                elif pt == 6:
                    phdr_va = base + pva
                elif pt == 1:
                    lo = align_down(base + pva)
                    hi = align_up(base + pva + pmsz)
                    self.uc.mem_map(lo, hi - lo)
                    self.uc.mem_write(base + pva, elf_bytes[poff : poff + pfsz])
                    if not phdr_va and poff <= e_phoff < poff + pfsz:
                        phdr_va = base + pva + (e_phoff - poff)
                    max_va = max(max_va, hi)
            return base + e_entry, phdr_va, e_phentsize, e_phnum, max_va, has_interp

        entry, phdr, phent, phnum, max_va, has_interp = map_elf(data, 0)
        self.brk_cur = max(max_va, 0x2000000)
        self.mapped_libs.append((align_down(phdr), max_va, res))

        ld_base = 0
        start_pc = entry
        if has_interp:
            ld_res = self.k.resolve("/lib/ld-2.25.so")
            ld_bytes = bytes(self.k.nodes[ld_res].data)
            ld_base = 0x4000000000
            ld_entry, _, _, _, ld_max, _ = map_elf(ld_bytes, ld_base)
            self.mapped_libs.append((ld_base, ld_max, ld_res))
            start_pc = ld_entry

        stack_lo, stack_sz = 0x7FFFF00000, 0x200000
        self.uc.mem_map(stack_lo, stack_sz)
        sp = stack_lo + stack_sz - 0x4000

        def push_bytes(b: bytes) -> int:
            nonlocal sp
            sp -= len(b)
            self.uc.mem_write(sp, b)
            return sp

        argv_ptrs = [push_bytes(s.encode("utf8") + b"\0") for s in argv]
        envp_ptrs = [push_bytes(s.encode("utf8") + b"\0") for s in envp]
        rand_ptr = push_bytes(b"\x11\x22\x33\x44\x55\x66\x77\x88" * 2)
        execfn_ptr = argv_ptrs[0]
        sp = align_down(sp, 16)
        auxv = [
            (3, phdr), (4, phent), (5, phnum), (6, 4096), (7, ld_base),
            (9, entry), (11, 0), (12, 0), (13, 0), (14, 0),
            (25, rand_ptr), (31, execfn_ptr), (0, 0),
        ]
        words = [len(argv_ptrs)] + argv_ptrs + [0] + envp_ptrs + [0]
        for k, v in auxv:
            words += [k, v]
        if len(words) % 2:
            words.append(0)
        frame = b"".join(struct.pack("<Q", w) for w in words)
        sp -= len(frame)
        self.uc.mem_write(sp, frame)

        self.uc.reg_write(R.UC_ARM64_REG_SP, sp)
        self.uc.reg_write(R.UC_ARM64_REG_PC, start_pc)
        self.uc.reg_write(R.UC_ARM64_REG_X0, 0)
        return 0

    def _fill_stat(self, node_path: str, follow: bool = True):
        res = self.k.resolve(node_path, self.cwd, follow_last=follow)
        if not res:
            return None
        if res == "/" or res in self.k.nodes:
            node = self.k.nodes.get(res)
            if node is None:
                return self._pack_stat(1, 0o040755, 0)
            return self._pack_stat(node.ino, node.mode, len(node.target) if node.kind == "symlink" else len(node.data))
        dyn = self.k.proc_read_dynamic(self, res)
        if dyn is not None:
            sz = 0 if isinstance(dyn, tuple) else len(dyn)
            return self._pack_stat(60000 + abs(hash(res)) % 10000, 0o100444, sz)
        parts = res.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "proc" and parts[1].isdigit():
            pid = int(parts[1])
            if pid in self.k.im_apps or pid in self.k.procs:
                return self._pack_stat(50000 + pid, 0o040555, 0)
        return None

    def _pack_stat(self, ino: int, mode: int, size: int) -> bytes:
        st = bytearray(128)
        struct.pack_into("<QQ", st, 0, 1, ino)
        struct.pack_into("<I", st, 16, mode)
        struct.pack_into("<Q", st, 48, size)
        return bytes(st)

    def _sync_devmem_to_phys(self):
        for va, phys, sz, prot in self.devmem_maps:
            if not (prot & 2):
                continue
            if phys == BUF_PHYS:
                self.k.buf_phys[:sz] = bytes(self.uc.mem_read(va, sz))
            elif AVCAM_PHYS <= phys < AVCAM_PHYS + len(self.k.avcam_mem):
                o = phys - AVCAM_PHYS
                n = min(sz, len(self.k.avcam_mem) - o)
                self.k.avcam_mem[o : o + n] = bytes(self.uc.mem_read(va, n))

    def _sync_phys_to_devmem(self):
        for va, phys, sz, _prot in self.devmem_maps:
            if phys == BUF_PHYS:
                self.uc.mem_write(va, bytes(self.k.buf_phys[:sz]))
            elif AVCAM_PHYS <= phys < AVCAM_PHYS + len(self.k.avcam_mem):
                o = phys - AVCAM_PHYS
                n = min(sz, len(self.k.avcam_mem) - o)
                self.uc.mem_write(va, bytes(self.k.avcam_mem[o : o + n]))

    def _clone_child(self, flags: int, child_stack: int, ptid: int = 0, tls: int = 0, ctid: int = 0) -> int:
        cpid = self.k.next_pid
        self.k.next_pid += 1
        child = Proc(self.k, cpid, self.pid, self.role, self.exe)
        child.argv = list(self.argv)
        child.cwd = self.cwd
        child.brk_cur = self.brk_cur
        child.mmap_next = self.mmap_next
        child.tid_addr = ctid if (flags & 0x02000000) else self.tid_addr  # CLONE_CHILD_CLEARTID
        child.devmem_maps = list(self.devmem_maps)
        child.mapped_libs = list(self.mapped_libs)
        child.preloaded = self.preloaded
        child.stdout_buf = self.stdout_buf
        child.stderr_buf = self.stderr_buf
        for fd_num, f in self.fds.items():
            nf = FD(f.kind, flags=f.flags, path=f.path, pipe=f.pipe, pid=f.pid, cloexec=f.cloexec)
            nf.off = f.off
            if nf.pipe:
                if nf.kind == "pipe_r":
                    nf.pipe.readers += 1
                elif nf.kind == "pipe_w":
                    nf.pipe.writers += 1
            child.fds[fd_num] = nf

        for start, end, _perms in self.uc.mem_regions():
            size = end - start + 1
            child.uc.mem_map(start, size)
            child.uc.mem_write(start, bytes(self.uc.mem_read(start, size)))

        for i in range(31):
            child.uc.reg_write(X_REG[i], self.uc.reg_read(X_REG[i]))
        for reg in (R.UC_ARM64_REG_SP, R.UC_ARM64_REG_PC, R.UC_ARM64_REG_TPIDR_EL0, R.UC_ARM64_REG_NZCV):
            child.uc.reg_write(reg, self.uc.reg_read(reg))
        if child_stack:
            child.uc.reg_write(R.UC_ARM64_REG_SP, child_stack)
        if (flags & 0x00080000) and tls:  # CLONE_SETTLS
            child.uc.reg_write(R.UC_ARM64_REG_TPIDR_EL0, tls)
        if (flags & 0x01000000) and ctid:  # CLONE_CHILD_SETTID
            child.uc.mem_write(ctid, struct.pack("<i", cpid))
        if (flags & 0x00100000) and ptid:  # CLONE_PARENT_SETTID
            self.uc.mem_write(ptid, struct.pack("<i", cpid))
        child.uc.reg_write(R.UC_ARM64_REG_X0, 0)
        if flags & 0x4000:  # CLONE_VFORK
            child.vfork_parent = self.pid
            self.sleep_until_ns = 1 << 62
        self.k.procs[cpid] = child
        return cpid

    def on_svc(self, uc, intno, _u):
        pc = uc.reg_read(R.UC_ARM64_REG_PC)
        if intno != 2:  # Not SVC (e.g. BRK / EXCP_BKPT)
            self.killed = True
            self.stderr_buf.extend(f"killed by trap intno={intno} pc={hex(pc)}\n".encode())
            self._finish_exit(134)
            uc.emu_stop()
            return
        nr = uc.reg_read(R.UC_ARM64_REG_X8)
        a = [uc.reg_read(X_REG[i]) for i in range(6)]
        ret = 0

        if nr == 17:  # getcwd
            b = (self.cwd + "\0").encode()
            uc.mem_write(a[0], b[: a[1]])
            ret = a[0]
        elif nr == 23:  # dup
            if a[0] not in self.fds:
                ret = -EBADF
            else:
                f = self.fds[a[0]]
                nf = FD(f.kind, flags=f.flags, path=f.path, pipe=f.pipe, pid=f.pid, cloexec=False)
                nf.off = f.off
                if nf.pipe:
                    if nf.kind == "pipe_r":
                        nf.pipe.readers += 1
                    else:
                        nf.pipe.writers += 1
                ret = self.alloc_fd(nf)
        elif nr == 24:  # dup3(oldfd, newfd, flags)
            old, new, fl = a[0], a[1], a[2]
            if old not in self.fds:
                ret = -EBADF
            elif old != new:
                if new in self.fds:
                    of = self.fds.pop(new)
                    if of.pipe:
                        if of.kind == "pipe_r":
                            of.pipe.readers -= 1
                        else:
                            of.pipe.writers -= 1
                f = self.fds[old]
                nf = FD(f.kind, flags=f.flags, path=f.path, pipe=f.pipe, pid=f.pid, cloexec=bool(fl & 0o2000000))
                nf.off = f.off
                if nf.pipe:
                    if nf.kind == "pipe_r":
                        nf.pipe.readers += 1
                    else:
                        nf.pipe.writers += 1
                self.fds[new] = nf
                ret = new
            else:
                ret = new
        elif nr == 25:  # fcntl
            fd, cmd, arg = a[0], a[1], a[2]
            if fd not in self.fds:
                ret = -EBADF
            elif cmd == 0 or cmd == 1030:  # F_DUPFD / F_DUPFD_CLOEXEC
                f = self.fds[fd]
                nf = FD(f.kind, flags=f.flags, path=f.path, pipe=f.pipe, pid=f.pid, cloexec=(cmd == 1030))
                nf.off = f.off
                if nf.pipe:
                    if nf.kind == "pipe_r":
                        nf.pipe.readers += 1
                    else:
                        nf.pipe.writers += 1
                ret = self.alloc_fd(nf, arg)
            elif cmd == 1:
                ret = 1 if self.fds[fd].cloexec else 0
            elif cmd == 2:
                self.fds[fd].cloexec = bool(arg & 1)
                ret = 0
            elif cmd == 3:
                ret = self.fds[fd].flags
            else:
                ret = 0
        elif nr == 29:  # ioctl
            fd, req, arg = a[0], a[1], a[2]
            if fd in self.fds and self.fds[fd].kind == "pcidma" and req == PCIDMA_TRANSFER:
                self._trace("ioctl", "/dev/pcidma")
                self._sync_devmem_to_phys()
                raw = bytes(uc.mem_read(arg, 24))
                _, _, direction, _, sz, src, dst = struct.unpack("<BBBB I Q Q", raw)
                if direction == 0:
                    assert CP_LO <= src and src + sz <= CP_HI and BUF_PHYS <= dst and dst + sz <= BUF_PHYS + 0x2000
                    chunk = bytes(self.k.cpram[src - CP_LO : src - CP_LO + sz])
                    self.k.buf_phys[dst - BUF_PHYS : dst - BUF_PHYS + sz] = chunk
                    self.k.pcidma_reads.append((src, sz))
                    self._sync_phys_to_devmem()
                else:
                    assert BUF_PHYS <= src and src + sz <= BUF_PHYS + 0x2000 and CP_LO <= dst and dst + sz <= CP_HI
                    chunk = bytes(self.k.buf_phys[src - BUF_PHYS : src - BUF_PHYS + sz])
                    for k_off in range(sz):
                        pa = dst + k_off
                        ob = self.k.cpram[pa - CP_LO]
                        nb = chunk[k_off]
                        if ob != nb:
                            self.k.cp_writes[pa] = (self.k.cp_writes.get(pa, (ob, nb))[0], nb)
                    self.k.cpram[dst - CP_LO : dst - CP_LO + sz] = chunk
                ret = 0
            else:
                ret = -ENOTTY
        elif nr == 34:  # mkdirat
            p = self.k.resolve(self._cstr(a[1]), self.cwd, follow_last=False)
            self._trace("mkdir", p or "?")
            if not p:
                ret = -ENOENT
            elif p in self.k.nodes:
                ret = -EEXIST
            else:
                self.k.mkdir_p(p, a[2])
                ret = 0
        elif nr == 35:  # unlinkat
            p = self.k.resolve(self._cstr(a[1]), self.cwd, follow_last=False)
            self._trace("unlink", p or "?")
            if not p or p not in self.k.nodes:
                ret = -ENOENT
            else:
                node = self.k.nodes[p]
                parent = posixpath.dirname(p)
                pnode = self.k.nodes.get("/" if parent == "/" else parent)
                if pnode is not None and (pnode.mode & 0o222) == 0:
                    ret = -EACCES
                elif a[2] & AT_REMOVEDIR:
                    if node.kind != "dir":
                        ret = -ENOTDIR
                    elif self.k.dir_children(p):
                        ret = -ENOTEMPTY
                    else:
                        del self.k.nodes[p]
                        ret = 0
                else:
                    if node.kind == "dir":
                        ret = -EISDIR
                    else:
                        del self.k.nodes[p]
                        ret = 0
        elif nr == 38:  # renameat
            oldp = self.k.resolve(self._cstr(a[1]), self.cwd, follow_last=False)
            newp = self.k.resolve(self._cstr(a[3]), self.cwd, follow_last=False)
            self._trace("rename", f"{oldp}->{newp}")
            if not oldp or oldp not in self.k.nodes or not newp:
                ret = -ENOENT
            else:
                self.k.nodes[newp] = self.k.nodes.pop(oldp)
                ret = 0
        elif nr in (39, 40):  # umount2, mount
            self._trace("mount", f"nr={nr}")
            ret = -EACCES
        elif nr == 48:  # faccessat
            p = self._cstr(a[1])
            st = self._fill_stat(p, follow=True)
            ret = 0 if st is not None else -ENOENT
        elif nr == 49:  # chdir
            p = self.k.resolve(self._cstr(a[0]), self.cwd)
            if p and (p == "/" or (p in self.k.nodes and self.k.nodes[p].kind == "dir")):
                self.cwd = p
                ret = 0
            else:
                ret = -ENOENT
        elif nr == 56:  # openat(dirfd, path, flags, mode)
            raw_p = self._cstr(a[1])
            flags = a[2]
            mode = a[3]
            nofollow = bool(flags & O_NOFOLLOW)
            p = self.k.resolve(raw_p, self.cwd, follow_last=not nofollow)
            wmode = (flags & 3) != 0 or bool(flags & (O_CREAT | O_TRUNC | O_APPEND))
            if wmode and p != "/dev/null":
                self._trace("open_w", f"{p} fl={oct(flags)}")
            elif p == "/etc/fx3boot/fx3boot_hook.so":
                self._trace("preload_hook", p)
            if not p:
                ret = -ENOENT
            elif nofollow and p in self.k.nodes and self.k.nodes[p].kind == "symlink":
                ret = -ELOOP
            elif p == "/dev/null":
                ret = self.alloc_fd(FD("null", flags=flags, path=p))
            elif p in ("/dev/urandom", "/dev/random"):
                ret = self.alloc_fd(FD("urandom", flags=flags, path=p))
            elif p == "/dev/mem":
                ret = self.alloc_fd(FD("devmem", flags=flags, path=p))
            elif p == "/dev/pcidma":
                ret = self.alloc_fd(FD("pcidma", flags=flags, path=p))
            else:
                dyn = self.k.proc_read_dynamic(self, p)
                if isinstance(dyn, tuple) and dyn[0] == "app_mem":
                    ret = self.alloc_fd(FD("app_mem", flags=flags, path=p, pid=dyn[1]))
                elif dyn is not None and not wmode:
                    ret = self.alloc_fd(FD("dynfile", flags=flags, path=p, pipe=dyn))
                elif (p == "/" or p in self.k.nodes and self.k.nodes[p].kind == "dir") or p == "/proc":
                    if flags & O_DIRECTORY or (p == "/" or (p in self.k.nodes and self.k.nodes[p].kind == "dir") or p == "/proc"):
                        dents = self.k.dir_children(p)
                        ret = self.alloc_fd(FD("dir", flags=flags, path=p, dents=dents))
                    else:
                        ret = -EISDIR
                elif p in self.k.nodes:
                    node = self.k.nodes[p]
                    if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL):
                        ret = -EEXIST
                    elif node.kind != "file":
                        ret = -EINVAL
                    elif flags & O_DIRECTORY:
                        ret = -ENOTDIR
                    elif wmode and (node.mode & 0o222) == 0:
                        ret = -EACCES
                    elif not wmode and (node.mode & 0o444) == 0:
                        ret = -EACCES
                    else:
                        if flags & O_TRUNC:
                            node.data = bytearray()
                        fobj = FD("file", flags=flags, path=p)
                        if flags & O_APPEND:
                            fobj.off = len(node.data)
                        ret = self.alloc_fd(fobj)
                elif flags & O_CREAT:
                    parent = posixpath.dirname(p)
                    if parent != "/" and (parent not in self.k.nodes or self.k.nodes[parent].kind != "dir"):
                        ret = -ENOENT
                    elif (self.k.nodes["/" if parent == "/" else parent].mode & 0o222) == 0:
                        ret = -EACCES
                    else:
                        self.k.write_file(p, b"", mode or 0o644)
                        ret = self.alloc_fd(FD("file", flags=flags, path=p))
                else:
                    ret = -ENOENT
        elif nr == 57:  # close
            f = self.fds.pop(a[0], None)
            if f and f.pipe and not isinstance(f.pipe, bytes):
                if f.kind == "pipe_r":
                    f.pipe.readers -= 1
                elif f.kind == "pipe_w":
                    f.pipe.writers -= 1
            ret = 0
        elif nr == 59:  # pipe2
            p = Pipe()
            clo = bool(a[1] & 0o2000000)
            rfd = self.alloc_fd(FD("pipe_r", pipe=p, cloexec=clo))
            wfd = self.alloc_fd(FD("pipe_w", pipe=p, cloexec=clo))
            uc.mem_write(a[0], struct.pack("<ii", rfd, wfd))
            ret = 0
        elif nr == 61:  # getdents64(fd, dirp, count)
            f = self.fds.get(a[0])
            if not f or f.kind != "dir":
                ret = -ENOTDIR
            else:
                out = bytearray()
                while f.off < len(f.dents):
                    name, ino, dtype = f.dents[f.off]
                    nb = name.encode("utf8") + b"\0"
                    reclen = (19 + len(nb) + 7) & ~7
                    if len(out) + reclen > a[2]:
                        break
                    rec = bytearray(reclen)
                    struct.pack_into("<QqHB", rec, 0, ino, f.off + 1, reclen, dtype)
                    rec[19 : 19 + len(nb)] = nb
                    out.extend(rec)
                    f.off += 1
                if out:
                    uc.mem_write(a[1], bytes(out))
                ret = len(out)
        elif nr == 62:  # lseek
            f = self.fds.get(a[0])
            if not f or f.kind != "file":
                ret = -ESPIPE if f else -EBADF
            else:
                off = struct.unpack("<q", struct.pack("<Q", a[1]))[0]
                if a[2] == 0:
                    f.off = max(0, off)
                elif a[2] == 1:
                    f.off = max(0, f.off + off)
                elif a[2] == 2:
                    f.off = max(0, len(self.k.nodes[f.path].data) + off)
                ret = f.off
        elif nr == 63:  # read(fd, buf, count)
            f = self.fds.get(a[0])
            if not f:
                ret = -EBADF
            elif f.kind == "null":
                ret = 0
            elif f.kind == "urandom":
                ch = (b"\x11\x22\x33\x44" * ((a[2] // 4) + 1))[: a[2]]
                uc.mem_write(a[1], ch)
                ret = len(ch)
            elif f.kind == "dynfile":
                ch = f.pipe[f.off : f.off + a[2]]
                uc.mem_write(a[1], ch)
                f.off += len(ch)
                ret = len(ch)
            elif f.kind == "pipe_r":
                if f.pipe.buf:
                    ch = bytes(f.pipe.buf[: a[2]])
                    del f.pipe.buf[: len(ch)]
                    uc.mem_write(a[1], ch)
                    ret = len(ch)
                elif f.pipe.writers == 0:
                    ret = 0
                else:
                    self.pipe_wait = (a[0], a[1], a[2])
                    uc.emu_stop()
                    return
            elif f.kind == "file" and f.path in self.k.nodes:
                d = self.k.nodes[f.path].data
                ch = bytes(d[f.off : f.off + a[2]])
                uc.mem_write(a[1], ch)
                f.off += len(ch)
                ret = len(ch)
            else:
                ret = 0
        elif nr == 64:  # write(fd, buf, count)
            f = self.fds.get(a[0])
            data = bytes(uc.mem_read(a[1], a[2]))
            if not f:
                ret = -EBADF
            elif f.kind == "tty_out":
                self.stdout_buf.extend(data)
                ret = len(data)
            elif f.kind == "tty_err":
                self.stderr_buf.extend(data)
                ret = len(data)
            elif f.kind == "null":
                ret = len(data)
            elif f.kind == "pipe_w":
                f.pipe.buf.extend(data)
                ret = len(data)
            elif f.kind == "file" and f.path in self.k.nodes:
                buf = self.k.nodes[f.path].data
                if f.flags & O_APPEND:
                    f.off = len(buf)
                end = f.off + len(data)
                if end > len(buf):
                    buf.extend(b"\0" * (end - len(buf)))
                buf[f.off : end] = data
                f.off = end
                ret = len(data)
            else:
                ret = len(data)
        elif nr == 66:  # writev
            f = self.fds.get(a[0])
            if not f:
                ret = -EBADF
            else:
                tot = 0
                for i in range(a[2]):
                    base, ln = struct.unpack("<QQ", uc.mem_read(a[1] + i * 16, 16))
                    if ln:
                        chunk = bytes(uc.mem_read(base, ln))
                        if f.kind == "pipe_w":
                            f.pipe.buf.extend(chunk)
                        elif f.kind == "tty_out":
                            self.stdout_buf.extend(chunk)
                        elif f.kind == "tty_err":
                            self.stderr_buf.extend(chunk)
                        elif f.kind == "file" and f.path in self.k.nodes:
                            buf = self.k.nodes[f.path].data
                            if f.flags & O_APPEND:
                                f.off = len(buf)
                            end = f.off + len(chunk)
                            if end > len(buf):
                                buf.extend(b"\0" * (end - len(buf)))
                            buf[f.off : end] = chunk
                            f.off = end
                        tot += ln
                ret = tot
        elif nr == 67:  # pread64(fd, buf, count, offset)
            f = self.fds.get(a[0])
            off = a[3]
            if not f:
                ret = -EBADF
            elif f.kind == "file" and f.path in self.k.nodes:
                d = self.k.nodes[f.path].data
                ch = bytes(d[off : off + a[2]])
                uc.mem_write(a[1], ch)
                ret = len(ch)
            elif f.kind == "devmem":
                self._sync_devmem_to_phys()
                if AVCAM_PHYS <= off and off + a[2] <= AVCAM_PHYS + len(self.k.avcam_mem):
                    o = off - AVCAM_PHYS
                    uc.mem_write(a[1], bytes(self.k.avcam_mem[o : o + a[2]]))
                    ret = a[2]
                elif BUF_PHYS <= off and off + a[2] <= BUF_PHYS + 0x2000:
                    o = off - BUF_PHYS
                    uc.mem_write(a[1], bytes(self.k.buf_phys[o : o + a[2]]))
                    ret = a[2]
                else:
                    ret = -EACCES
            elif f.kind == "app_mem" and f.pid in self.k.im_apps:
                app = self.k.im_apps[f.pid]
                for base, blob in ((IM_APP_LIBMPR_VA, app["lm"]),):
                    if base <= off and off + a[2] <= base + len(blob):
                        uc.mem_write(a[1], bytes(blob[off - base : off - base + a[2]]))
                        ret = a[2]
                        break
                else:
                    ret = -EACCES
            else:
                ret = -EBADF
        elif nr == 68:  # pwrite64(fd, buf, count, offset)
            f = self.fds.get(a[0])
            off = a[3]
            data = bytes(uc.mem_read(a[1], a[2]))
            if f:
                self._trace("pwrite", f"{f.path}@{hex(off)}:{a[2]}")
            if not f:
                ret = -EBADF
            elif f.kind == "devmem":
                if AVCAM_PHYS <= off and off + len(data) <= AVCAM_PHYS + len(self.k.avcam_mem):
                    o = off - AVCAM_PHYS
                    self.k.avcam_mem[o : o + len(data)] = data
                    for va, moff, mln, _prot in self.devmem_maps:
                        lo = max(off, moff)
                        hi = min(off + len(data), moff + mln)
                        if lo < hi:
                            uc.mem_write(va + (lo - moff), bytes(self.k.avcam_mem[lo - AVCAM_PHYS : hi - AVCAM_PHYS]))
                    ret = len(data)
                else:
                    ret = -EACCES
            elif f.kind == "app_mem" and f.pid in self.k.im_apps:
                app = self.k.im_apps[f.pid]
                for base, blob in ((IM_APP_LIBMPR_VA, app["lm"]),):
                    if base <= off and off + len(data) <= base + len(blob):
                        blob[off - base : off - base + len(data)] = data
                        ret = len(data)
                        break
                else:
                    ret = -EACCES
            elif f.kind == "file" and f.path in self.k.nodes:
                buf = self.k.nodes[f.path].data
                end = off + len(data)
                if end > len(buf):
                    buf.extend(b"\0" * (end - len(buf)))
                buf[off : end] = data
                ret = len(data)
            else:
                ret = -EBADF
        elif nr == 78:  # readlinkat
            p = self.k.resolve(self._cstr(a[1]), self.cwd, follow_last=False)
            if p and p in self.k.nodes and self.k.nodes[p].kind == "symlink":
                t = self.k.nodes[p].target.encode("utf8")[: a[3]]
                uc.mem_write(a[2], t)
                ret = len(t)
            else:
                ret = -EINVAL
        elif nr == 79:  # newfstatat(dirfd, path, statbuf, flags)
            st = self._fill_stat(self._cstr(a[1]), follow=not bool(a[3] & AT_SYMLINK_NOFOLLOW))
            if st is None:
                ret = -ENOENT
            else:
                uc.mem_write(a[2], st)
                ret = 0
        elif nr == 80:  # fstat
            f = self.fds.get(a[0])
            if not f:
                ret = -EBADF
            elif f.kind == "dynfile":
                uc.mem_write(a[1], self._pack_stat(60000 + a[0], 0o100444, len(f.pipe)))
                ret = 0
            elif f.path == "/" or f.path == "/proc":
                uc.mem_write(a[1], self._pack_stat(1, 0o040755, 0))
                ret = 0
            elif f.path in self.k.nodes:
                n = self.k.nodes[f.path]
                uc.mem_write(a[1], self._pack_stat(n.ino, n.mode, len(n.data)))
                ret = 0
            else:
                uc.mem_write(a[1], self._pack_stat(500 + a[0], 0o020666, 0))
                ret = 0
        elif nr in (82, 83):  # fsync, fdatasync
            ret = 0
        elif nr in (93, 94):  # exit, exit_group
            self._finish_exit(a[0])
            uc.emu_stop()
            return
        elif nr == 96:  # set_tid_address
            self.tid_addr = a[0]
            ret = self.pid
        elif nr in (98, 99):  # futex, set_robust_list
            ret = 0
        elif nr == 101:  # nanosleep
            sec, nsec = struct.unpack("<qq", uc.mem_read(a[0], 16))
            self.sleep_until_ns = self.k.now_ns + max(1, sec * 1_000_000_000 + nsec)
            uc.reg_write(R.UC_ARM64_REG_X0, 0)
            uc.emu_stop()
            return
        elif nr == 113:  # clock_gettime
            sec = self.k.now_ns // 1_000_000_000
            nsec = self.k.now_ns % 1_000_000_000
            uc.mem_write(a[1], struct.pack("<qq", sec, nsec))
            ret = 0
        elif nr in (134, 135, 132, 157, 174, 175, 176, 177):  # rt_sig*, setsid, uid/gid
            ret = self.pid if nr == 157 else 0
        elif nr in (172, 178):  # getpid, gettid
            ret = self.pid
        elif nr == 173:  # getppid
            ret = self.ppid
        elif nr == 160:  # uname
            u = bytearray(390)
            for idx, s in enumerate([b"Linux", b"fx3", b"4.9.337", b"#1", b"aarch64"]):
                u[idx * 65 : idx * 65 + len(s)] = s
            uc.mem_write(a[0], bytes(u))
            ret = 0
        elif nr == 169:  # gettimeofday
            sec = self.k.now_ns // 1_000_000_000
            usec = (self.k.now_ns % 1_000_000_000) // 1000
            uc.mem_write(a[0], struct.pack("<qq", sec, usec))
            ret = 0
        elif nr == 214:  # brk
            if a[0] > self.brk_cur:
                old = align_up(self.brk_cur)
                new = align_up(a[0])
                if new > old:
                    self.uc.mem_map(old, new - old)
                self.brk_cur = a[0]
            ret = self.brk_cur
        elif nr == 215:  # munmap
            self._sync_devmem_to_phys()
            self.devmem_maps = [m for m in self.devmem_maps if m[0] != a[0]]
            ret = 0
        elif nr == 220:  # clone(flags, child_stack, ptid, tls, ctid)
            ret = self._clone_child(a[0], a[1], a[2], a[3], a[4])
            if a[0] & 0x4000:  # vfork parent sleeps immediately until child execs/exits
                uc.reg_write(R.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
                uc.emu_stop()
                return
        elif nr == 221:  # execve(filename, argv, envp)
            fn = self._cstr(a[0])
            argv, envp = [], []
            for p_arr, dst in ((a[1], argv), (a[2], envp)):
                while p_arr:
                    vp = struct.unpack("<Q", uc.mem_read(p_arr, 8))[0]
                    if not vp:
                        break
                    dst.append(self._cstr(vp))
                    p_arr += 8
            self._trace("execve", f"{fn} {argv}")
            err = self._exec_image(fn, argv, envp)
            if err < 0:
                ret = err
            else:
                uc.emu_stop()
                return
        elif nr == 222:  # mmap(addr, len, prot, flags, fd, off)
            addr, ln, _prot, flags, fd, off = a
            ln = align_up(max(ln, 1))
            if addr == 0 or not (flags & 0x10):
                addr = self.mmap_next
                self.mmap_next += ln + 0x1000
                uc.mem_map(addr, ln)
            else:
                addr = align_down(addr)
            if not (flags & 0x20) and fd < 0x10000 and fd in self.fds:
                f = self.fds[fd]
                if f.kind == "devmem" and BUF_PHYS <= off < BUF_PHYS + 0x2000:
                    uc.mem_write(addr, bytes(self.k.buf_phys[off - BUF_PHYS : off - BUF_PHYS + min(ln, 0x2000)]).ljust(ln, b"\0"))
                    self.devmem_maps.append((addr, off, min(ln, 0x2000), _prot))
                elif f.kind == "devmem" and AVCAM_PHYS <= off < AVCAM_PHYS + len(self.k.avcam_mem):
                    self._trace("mmap_avcam", f"{hex(off)} fl={oct(f.flags)}")
                    o = off - AVCAM_PHYS
                    uc.mem_write(addr, bytes(self.k.avcam_mem[o : o + ln]).ljust(ln, b"\0"))
                    self.devmem_maps.append((addr, off, ln, _prot))
                elif f.kind == "file" and f.path in self.k.nodes:
                    d = self.k.nodes[f.path].data
                    uc.mem_write(addr, bytes(d[off : off + ln]).ljust(ln, b"\0"))
                    self.mapped_libs.append((addr, addr + ln, f.path))
                else:
                    uc.mem_write(addr, b"\0" * ln)
            else:
                uc.mem_write(addr, b"\0" * ln)
            ret = addr
        elif nr == 226:  # mprotect
            ret = 0
        elif nr == 260:  # wait4(pid, wstatus, options, rusage)
            wpid, wstatus, opt = struct.unpack("<i", struct.pack("<I", a[0] & 0xFFFFFFFF))[0], a[1], a[2]
            children = [p for p in self.k.procs.values() if p.ppid == self.pid and (wpid == -1 or p.pid == wpid)]
            dead = [p for p in children if p.exited]
            if dead:
                ch = dead[0]
                if wstatus:
                    uc.mem_write(wstatus, struct.pack("<i", ch.exit_status))
                del self.k.procs[ch.pid]
                ret = ch.pid
            elif not children:
                ret = -ECHILD
            elif opt & 1:  # WNOHANG
                ret = 0
            else:
                self.wait_target = (wpid, wstatus)
                uc.emu_stop()
                return
        elif nr == 261:  # prlimit64
            if a[3]:
                uc.mem_write(a[3], struct.pack("<QQ", 1024 * 1024, 1024 * 1024))
            ret = 0
        elif nr == 278:  # getrandom
            uc.mem_write(a[0], (b"\x42\x13\x37\x99" * ((a[1] // 4) + 1))[: a[1]])
            ret = a[1]
        elif nr == 53:  # fchmodat / fchmod
            ret = 0
        elif nr == 36:  # symlinkat
            tgt = self._cstr(a[0])
            linkp = self.k.resolve(self._cstr(a[2]), self.cwd, follow_last=False)
            self._trace("symlink", f"{linkp}->{tgt}")
            if linkp:
                self.k.nodes[linkp] = Node("symlink", self.k._ino(), mode=0o120777, target=tgt)
                ret = 0
            else:
                ret = -ENOENT
        else:
            ret = -ENOSYS

        uc.reg_write(R.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    def step(self, max_insns: int = 200_000):
        pc = self.uc.reg_read(R.UC_ARM64_REG_PC)
        try:
            self.uc.emu_start(pc, 0, count=max_insns)
        except Exception as e:
            self.killed = True
            self.stderr_buf.extend(f"killed by loader/sigsegv: {e}\n".encode())
            self._finish_exit(128 + 11)


def _wake_procs(kernel: Kernel):
    """Fire due virtual-clock events and wake wait4, pipe_r, and nanosleep processes."""
    due = [ev for ev in kernel.events if ev[0] <= kernel.now_ns]
    if due:
        kernel.events = [ev for ev in kernel.events if ev[0] > kernel.now_ns]
        for _, fn in due:
            fn(kernel)

    for pr in list(kernel.procs.values()):
        if not pr.exited and pr.wait_target is not None:
            wpid, wstatus = pr.wait_target
            children = [c for c in kernel.procs.values() if c.ppid == pr.pid and (wpid == -1 or c.pid == wpid)]
            dead = [c for c in children if c.exited]
            if dead:
                ch = dead[0]
                if wstatus:
                    pr.uc.mem_write(wstatus, struct.pack("<i", ch.exit_status))
                del kernel.procs[ch.pid]
                pr.wait_target = None
                pr.uc.reg_write(R.UC_ARM64_REG_X0, ch.pid)
            elif not children:
                pr.wait_target = None
                pr.uc.reg_write(R.UC_ARM64_REG_X0, (-ECHILD) & 0xFFFFFFFFFFFFFFFF)

    for pr in list(kernel.procs.values()):
        if not pr.exited and pr.pipe_wait is not None:
            fd_num, buf_ptr, count = pr.pipe_wait
            pf = pr.fds.get(fd_num)
            if pf is None or pf.kind != "pipe_r":
                pr.pipe_wait = None
                pr.uc.reg_write(R.UC_ARM64_REG_X0, (-EBADF) & 0xFFFFFFFFFFFFFFFF)
            elif pf.pipe.buf:
                ch = bytes(pf.pipe.buf[:count])
                del pf.pipe.buf[: len(ch)]
                pr.uc.mem_write(buf_ptr, ch)
                pr.pipe_wait = None
                pr.uc.reg_write(R.UC_ARM64_REG_X0, len(ch))
            elif pf.pipe.writers == 0:
                pr.pipe_wait = None
                pr.uc.reg_write(R.UC_ARM64_REG_X0, 0)

    for pr in list(kernel.procs.values()):
        if not pr.exited and pr.sleep_until_ns is not None and pr.sleep_until_ns <= kernel.now_ns and pr.sleep_until_ns < (1 << 60):
            pr.sleep_until_ns = None


def run_process(kernel: Kernel, cmd: list, env: list = None, wait_helpers: bool = False, max_virt_s: float = 120.0):
    if env is None:
        env = ["PATH=/bin:/usr/bin", "HOME=/"]
    pid = kernel.next_pid
    kernel.next_pid += 1
    p = Proc(kernel, pid, 1, "cam_init", cmd[0])
    rc = p._exec_image(cmd[0], cmd, env)
    assert rc == 0, f"failed to exec {cmd}"
    kernel.procs[pid] = p

    deadline_ns = kernel.now_ns + int(max_virt_s * 1_000_000_000)

    def helper_alive():
        return any(not pr.exited for pr in kernel.procs.values() if pr.pid != pid)

    while True:
        _wake_procs(kernel)

        done_root = p.exited
        if done_root and (not wait_helpers or not helper_alive()):
            break

        runnable = [
            pr for pr in list(kernel.procs.values())
            if not pr.exited and pr.wait_target is None and pr.pipe_wait is None and pr.sleep_until_ns is None
        ]
        if runnable:
            for pr in runnable:
                pr.step(250_000)
                if p.exited and (not wait_helpers or not helper_alive()):
                    break
        else:
            # Advance virtual clock to next sleeping process or scheduled event
            times = [pr.sleep_until_ns for pr in kernel.procs.values() if not pr.exited and pr.sleep_until_ns is not None and pr.sleep_until_ns < (1 << 60)]
            times += [ev[0] for ev in kernel.events]
            if not times:
                break
            nxt = min(times)
            if nxt > deadline_ns:
                break
            kernel.now_ns = max(kernel.now_ns, nxt)

    # Reap exited background procs so /proc/<pid> stays clean
    for kpid in [kpid for kpid, pr in list(kernel.procs.items()) if pr.exited and kpid != pid]:
        del kernel.procs[kpid]
    if pid in kernel.procs:
        del kernel.procs[pid]
    return p.exit_status >> 8, p.stdout_buf.decode("utf8", "replace"), p.stderr_buf.decode("utf8", "replace")


def drain_helpers(kernel: Kernel, max_virt_s: float = 130.0):
    deadline_ns = kernel.now_ns + int(max_virt_s * 1_000_000_000)
    while kernel.now_ns <= deadline_ns:
        _wake_procs(kernel)
        alive = [pr for pr in kernel.procs.values() if not pr.exited]
        if not alive:
            break
        runnable = [pr for pr in alive if pr.wait_target is None and pr.pipe_wait is None and pr.sleep_until_ns is None]
        if runnable:
            for pr in runnable:
                pr.step(250_000)
        else:
            times = [pr.sleep_until_ns for pr in alive if pr.sleep_until_ns is not None and pr.sleep_until_ns < (1 << 60)]
            times += [ev[0] for ev in kernel.events]
            if not times:
                break
            nxt = min(times)
            if nxt > deadline_ns:
                break
            kernel.now_ns = max(kernel.now_ns, nxt)
    kernel.procs.clear()
    kernel.events.clear()


# ------------------------------------------------------------------ Helpers for kit steps & expected targets

def load_host_cache() -> dict:
    return {
        "busybox": next(p for p in (DEV / "nflasha7_unpacked/bin/busybox", DEV / "nflasha7/bin/busybox") if p.is_file()).read_bytes(),
        "ld-2.25.so": (DEV / "nflasha7_unpacked/lib/ld-2.25.so").read_bytes(),
        "libc-2.25.so": (DEV / "nflasha7_unpacked/lib/libc-2.25.so").read_bytes(),
        "libm-2.25.so": (DEV / "nflasha7_unpacked/lib/libm-2.25.so").read_bytes(),
        "libdl-2.25.so": (DEV / "nflasha7_unpacked/lib/libdl-2.25.so").read_bytes(),
        "libpthread-2.25.so": (DEV / "nflasha7_unpacked/lib/libpthread-2.25.so").read_bytes(),
        "libcrypt-2.25.so": (DEV / "nflasha7_unpacked/lib/libcrypt-2.25.so").read_bytes(),
        "libgcc_s.so.1": (DEV / "nflasha15_unpacked/lib/libgcc_s.so.1").read_bytes(),
        "libmpr.so": (DEV / "nflasha15_unpacked/lib/libmpr.so").read_bytes(),
        "libsencore.so": (DEV / "nflasha15_unpacked/lib/libsencore.so").read_bytes(),
        "libJiritsu.so": (DEV / "nflasha15_unpacked/lib/libJiritsu.so").read_bytes(),
        "startBTCore.sh": (DEV / "nflasha15_unpacked/bin/startBTCore.sh").read_bytes(),
        "version.txt": next(p for p in (DEV / "nflasha7_unpacked/version.txt", DEV / "nflasha7/version.txt") if p.is_file()).read_bytes(),
        "av-cam.bin": (DEV / "nflasha3_unpacked/av-cam.bin").read_bytes(),
        "cpapp-b.bin": (DEV / "nflasha8_unpacked/cpapp-b.bin").read_bytes(),
        "libosal_uipc.so": (OUT / "libosal_uipc.so").read_bytes(),
        "btproperty.elf": (OUT / "btproperty.elf").read_bytes(),
    }


def load_models() -> dict:
    models = {}
    for p in OUT.glob("model_*.json"):
        m = json.loads(p.read_text(encoding="utf8"))
        m["allowed"] = {int(a, 16): tuple(pr) for a, pr in m["allowed"].items()}
        models[m["step"]] = m
    return models


def run_kit_step(k: Kernel, step: str, leave: bool = False) -> str:
    so = SD / f"libJit_fx3_{step}.so"
    k.write_file("/tmp/step.so", so.read_bytes(), 0o100755)
    k.nodes.pop("/tmp_wbshd/readcheck_result.txt", None)
    run_process(k, ["/bin/busybox", "true"], ["LD_PRELOAD=/tmp/step.so", "PATH=/bin:/usr/bin", "HOME=/"], wait_helpers=True)
    text = bytes(k.nodes["/tmp_wbshd/readcheck_result.txt"].data).decode("utf8", "replace") if "/tmp_wbshd/readcheck_result.txt" in k.nodes else ""
    k.nodes.pop("/tmp/step.so", None)
    if not leave:
        k.nodes.pop("/tmp_wbshd/readcheck_result.txt", None)
    return text


def stage_via_w(k: Kernel, pins: dict):
    for s in pins["stage_order"]:
        t = run_kit_step(k, s)
        if outcome(t) != "DONE":
            return False, s, t
    return True, None, None


def expected_mp_bytes(hc: dict, json_names: tuple):
    av = bytearray(hc["av-cam.bin"])
    lm = bytearray(hc["libmpr.so"])
    for jn in json_names:
        d = json.loads((ROOT / "windows/tools/modding/designs" / jn).read_text(encoding="utf8"))
        for p in d["patches"]:
            o, new = int(p["file_off"], 16), bytes.fromhex(p["new"])
            bn = p["binary"]
            if bn == "av-cam.bin":
                av[o : o + len(new)] = new
            elif bn == "libmpr.so":
                lm[o : o + len(new)] = new
    return bytes(av), bytes(lm)


def check_cp(k: Kernel, models: dict, steps: tuple, label: str):
    allowed = {}
    for s in steps:
        allowed.update(models[s]["allowed"])
    new_ok = all(k.cpram[a - CP_LO] == n for a, (_o, n) in allowed.items())
    differ = {a for a, (o, n) in allowed.items() if o != n}
    stray = [a for a, (o, n) in k.cp_writes.items() if a not in allowed or (o, n) != allowed[a]]
    bad_osal = False
    if "/emu/osal.log" in k.nodes:
        bad_osal = any("BAD " in ln for ln in bytes(k.nodes["/emu/osal.log"].data).decode("utf8", "replace").splitlines())
    return ok(
        new_ok and not stray and set(k.cp_writes) == differ and not bad_osal,
        f"{label}: all {len(allowed)} site bytes of {'+'.join(steps)} match target; transfer log shows exact {len(differ)} changed bytes, 0 stray, 0 osal errors",
    )


def install_all(k: Kernel, pins: dict, suspend_n: int = 1):
    k.power_on(suspend_n)
    st_ok, fail_s, _ = stage_via_w(k, pins)
    assert st_ok, f"stage failed at {fail_s}"
    t = run_kit_step(k, "W40")
    return outcome(t) == "DONE", t


# ------------------------------------------------------------------ Mandatory Gates §§ 5.1 - 5.5

def gate_5_1(hc: dict, pins: dict, models: dict):
    print("== GATE 5.1: Full repository emulation (exact SHA-256 files, W-steps, X-steps, L5/L16/S16/H5/N16/K16 steps, SD FAT16/FAT32/exFAT, W30 now)")

    # 1. Exact built files match fx3boot_pins.json
    pin_bad = [n for n, info in pins["files"].items() if sha((SD / n).read_bytes()) != info["sha256"]]
    step_bad = [s for s, info in pins["steps"].items() if sha((SD / info["file"]).read_bytes()) != info["sha256"]]
    ok(not pin_bad and not step_bad, f"5.1a pins exact SHA-256 match ({len(pins['files'])} payload files, {len(pins['steps'])} kit steps)")

    k = Kernel(hc)
    # 2. Baseline startBTCore.sh under stock camera
    rc, out, err = run_process(k, ["/bin/busybox", "sh", "/usr/bin/startBTCore.sh"], wait_helpers=True)
    base_bt = bytes(k.nodes["/tmp_bt/bsa_s_pid"].data)
    ok(rc == 0 and base_bt.strip().isdigit() and not err,
       "5.1b stock camera baseline: /bin/ld-2.25.so + libc-2.25.so + busybox + startBTCore.sh + btproperty.elf run cleanly")

    # 3. Staging W1..W26 + W40 refusals + W40 install + W42 status + W58/W59 + W41 uninstall
    k = Kernel(hc)
    st_ok, fail_s, fail_t = stage_via_w(k, pins)
    ok(st_ok, f"5.1c kit staging W1..W22 staged {len(pins['files'])} exact files to /tmp_wbshd/fx3boot" + ("" if st_ok else f" (failed at {fail_s}: {fail_t})"))
    staged_hashes = {n: sha(bytes(k.nodes["/tmp_wbshd/fx3boot/" + n].data)) for n in pins["files"]}
    ok(all(staged_hashes[n] == info["sha256"] for n, info in pins["files"].items()), "5.1d staged RAM copies match pins SHA-256 byte-for-byte")

    # W40 refusal: cold boot (suspend_stats = 0)
    k.power_on(0)
    k.write_file("/sys/kernel/debug/suspend_stats", b"success: 0\n")
    stage_via_w(k, pins)
    ok(outcome(run_kit_step(k, "W40")) == "REFUSED" and "/etc/ld.so.preload" not in k.nodes,
       "5.1e W40 refuses install on cold boot (suspend_stats=0), flash untouched")

    # W40 refusal: foreign /etc/ld.so.preload
    k.power_on(1)
    k.write_file("/etc/ld.so.preload", b"/other/lib.so\n")
    ok(outcome(run_kit_step(k, "W40")) == "REFUSED" and bytes(k.nodes["/etc/ld.so.preload"].data) == b"/other/lib.so\n",
       "5.1f W40 refuses install when /etc/ld.so.preload holds another line")
    del k.nodes["/etc/ld.so.preload"]

    # W40 real install
    t_inst = run_kit_step(k, "W40")
    ok(outcome(t_inst) == "DONE" and bytes(k.nodes["/etc/ld.so.preload"].data) == PRELOAD_LINE,
       "5.1g W40 installs loader to /etc/fx3boot and writes /etc/ld.so.preload")
    # W40 reinstall safety (p == 1): unlinks /etc/ld.so.preload BEFORE copying into /etc/fx3boot, writes it LAST
    k.trace.clear()
    t_reinst = run_kit_step(k, "W40")
    unlink_idx = next((i for i, tr in enumerate(k.trace) if tr[3] == "unlink" and tr[4] == "/etc/ld.so.preload"), None)
    copy_idxs = [i for i, tr in enumerate(k.trace) if tr[3] in ("open_w", "rename") and "/etc/fx3boot/" in tr[4]]
    preload_wr_idx = next((i for i, tr in enumerate(k.trace) if tr[3] == "rename" and tr[4].endswith("->/etc/ld.so.preload")), None)
    ok(outcome(t_reinst) == "DONE" and "REINSTALLED (/etc/ld.so.preload removed first, written last)" in t_reinst
       and unlink_idx is not None and copy_idxs and preload_wr_idx is not None
       and unlink_idx < min(copy_idxs) and max(copy_idxs) < preload_wr_idx
       and bytes(k.nodes["/etc/ld.so.preload"].data) == PRELOAD_LINE,
       "5.1g2 W40 reinstall unlinks /etc/ld.so.preload before copying files and restores it last")
    # W42 status
    t_st = run_kit_step(k, "W42")
    ok(outcome(t_st) == "DONE" and "every file is this build's" in t_st, "5.1h W42 status confirms complete installed copy")
    # W58 off / W59 on
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560"}))
    ok(outcome(run_kit_step(k, "W58")) == "DONE" and "/etc/fx3boot/off" in k.nodes, "5.1i W58 sets /etc/fx3boot/off")
    k.power_on(2)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    log_off = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    ok("switched off by /etc/fx3boot/off" in log_off and "START build" in log_off, "5.1j /etc/fx3boot/off skips SD card and steps cleanly")
    k.nodes.pop("/dev/mmcb1", None)
    ok(outcome(run_kit_step(k, "W59")) == "DONE" and "/etc/fx3boot/off" not in k.nodes, "5.1k W59 removes /etc/fx3boot/off")
    # W41 uninstall
    ok(outcome(run_kit_step(k, "W41")) == "DONE" and "/etc/ld.so.preload" not in k.nodes and not k.tree_hashes("/etc/fx3boot"),
       "5.1l W41 uninstall removes /etc/ld.so.preload and /etc/fx3boot cleanly")

    # 4. Hook integrity & truncated hazard under real /lib/ld-2.25.so
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    assert inst_ok
    good_helper = bytes(k.nodes["/etc/fx3boot/fx3boot_helper"].data)
    k.write_file("/etc/fx3boot/fx3boot_helper", good_helper[:-1] + bytes([good_helper[-1] ^ 1]), 0o100700)
    k.power_on(2)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    log_bad = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    ok("hook: not this build's file, nothing started: fx3boot_helper" in log_bad,
       "5.1m 1-byte tampered payload refused by hook SHA-256 check, names tampered file")
    k.write_file("/etc/fx3boot/fx3boot_helper", good_helper, 0o100700)

    good_hook = bytes(k.nodes["/etc/fx3boot/fx3boot_hook.so"].data)
    died = []
    for cut in (1000, 3000, 6000):
        k.write_file("/etc/fx3boot/fx3boot_hook.so", good_hook[:cut], 0o100755)
        rc, _, _ = run_process(k, ["/bin/busybox", "true"], wait_helpers=False)
        died.append(rc != 0)
    ok(all(died), f"5.1n HAZARD verified under real ld-2.25.so: truncated fx3boot_hook.so (1000/3000/6000 B of {len(good_hook)} B) kills program at load")
    k.write_file("/etc/fx3boot/fx3boot_hook.so", good_hook, 0o100755)

    # 5. Warm-boot plans: og2560 (FAT32), og2560si (exFAT + 2-step putback), og2560nometa (FAT16), og4224 (MBR), og4224nometa, og4224r300, realrows, realrowssi, check
    plan_specs = [
        ("og2560",       "fat32", ("L5", "L16", "S16"),        ("ogfile2560_hs_s_fx3_v3.json",)),
        ("og2560si",     "exfat", ("L5", "L16", "S16"),        ("ogfile2560_hs_s_fx3_v3.json", "ogfilesi2560_fx3_v2.json")),
        ("og2560nometa", "fat16", ("L5", "L16", "S16"),        ("ogfile2560_hs_s_fx3_v1.json",)),
        ("og4224",       "mbr",   ("N16", "H5", "K16", "S16"), ("ogfile4224_fx3_v1.json",)),
        ("og4224nometa", "fat32", ("N16", "H5", "K16", "S16"), ("ogfile4224nm_fx3_v1.json",)),
        ("og4224r300",   "fat32", ("N16", "H5", "K16", "S16"), ("ogfile4224r300_fx3_v1.json",)),
        ("realrows",     "fat32", ("H5", "L16", "S16"),        ("ogfile2560_hs_s_fx3_v3.json",)),
        ("realrowssi",   "fat32", ("H5", "L16", "S16"),        ("ogfile2560_hs_s_fx3_v3.json", "ogfilesi2560_fx3_v2.json")),
    ]
    for idx, (pname, fs_kind, cp_steps, design_jsons) in enumerate(plan_specs, 1):
        k = Kernel(hc)
        inst_ok, _ = install_all(k, pins)
        assert inst_ok
        if fs_kind == "fat16":
            k.write_file("/dev/mmcb1", make_fat16_img({"FX3BOOT TXT": (pname + "\r\n").encode()}))
        elif fs_kind == "exfat":
            k.write_file("/dev/mmcb1", make_exfat_img({"FX3BOOT.TXT": ("  " + pname + " \n").encode()}))
        elif fs_kind == "mbr":
            k.write_file("/dev/mmcb", wrap_mbr(make_fat32_img({"FX3BOOT TXT": pname.encode()})))
        else:
            k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": pname.encode()}))

        k.load_cpram(models, cp_steps)
        k.set_avcam(hc["av-cam.bin"])
        app_pid = k.spawn_im_app(hc["libmpr.so"])
        # Preserve preexisting kit result across run
        k.write_file("/tmp_wbshd/readcheck_result.txt", b"kit-session-result\n")

        k.power_on(idx)
        run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
        drain_helpers(k)

        log = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
        av2, lm2 = expected_mp_bytes(hc, design_jsons)
        ok(f"END: plan {pname}, every step done" in log and f"Rule B: im.elf stayed up 60 s" in log
           and bytes(k.nodes["/tmp_wbshd/readcheck_result.txt"].data) == b"kit-session-result\n"
           and "/tmp_wbshd/fx3boot.kitresult" not in k.nodes,
           f"5.1o.{idx} plan {pname} ({fs_kind}): all steps DONE, 60s Rule B cleared, kit result preserved")
        check_cp(k, models, cp_steps, f"5.1p.{idx} {pname} cp")
        ok(bytes(k.avcam_mem) == av2 and bytes(k.im_apps[app_pid]["lm"]) == lm2,
           f"5.1q.{idx} {pname} encoder: av-cam.bin + libmpr.so match designs byte-for-byte")

    # 6. LD_DEBUG=files proves fx3boot_cp.so shadows /usr/lib/libsencore.so
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    k.load_cpram(models, ("S16",))
    rc, out, err = run_process(
        k,
        ["/bin/busybox", "true"],
        ["LD_DEBUG=files", "LD_PRELOAD=/etc/fx3boot/fx3boot_cp.so /etc/fx3boot/libJit_fx3_S16.so", "PATH=/bin:/usr/bin"],
        wait_helpers=True,
    )
    ok("/usr/lib/libsencore.so" not in (out + err) and "/etc/fx3boot/fx3boot_cp.so" in (out + err),
       "5.1r ld-2.25.so resolves libsencore.so to fx3boot_cp.so (never opens /usr/lib/libsencore.so)")

    # 7. Re-run with encoder kept + coprocessor reset + fail_cache -> multi-step put-back (X71, X63)
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    av_si, lm_si = expected_mp_bytes(hc, ("ogfile2560_hs_s_fx3_v3.json", "ogfilesi2560_fx3_v2.json"))
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560si\n"}))
    k.load_cpram(models, ("L5", "L16", "S16"))
    k.set_avcam(av_si)
    app_pid = k.spawn_im_app(lm_si)
    k.write_file("/emu/fail_cache", b"")
    k.power_on(1)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    log_pb = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    ok("L5: not done" in log_pb and "encoder side put back (X71" in log_pb and "X63" in log_pb
       and "END: the plan was not finished; the encoder side is stock" in log_pb
       and not k.cp_writes and bytes(k.avcam_mem) == hc["av-cam.bin"]
       and bytes(k.im_apps[app_pid]["lm"]) == hc["libmpr.so"],
       "5.1s fail_cache with encoder applied (og2560si): 2-step put-back X71+X63 restores av-cam.bin + libmpr.so to exact stock")

    # 8. Firmware mismatch, two im.elf processes, check plan (stock + applied)
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"check"}))
    k.write_file("/version.txt", b"99999_01.2025010101\n")
    k.power_on(1)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("END: firmware mismatch" in bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace"),
       "5.1t wrong /version.txt stops before touching anything")
    k.write_file("/version.txt", hc["version.txt"])

    k.spawn_im_app(hc["libmpr.so"])
    k.spawn_im_app(hc["libmpr.so"])
    k.power_on(2)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("more than one process is named im.elf" in bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace"),
       "5.1u two im.elf processes refused cleanly")

    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"check"}))
    k.load_cpram(models, ("L5", "L16", "S16"))
    k.spawn_im_app(hc["libmpr.so"])
    k.power_on(1)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    x61 = bytes(k.nodes["/tmp_wbshd/fx3boot_X61.txt"].data).decode("utf8", "replace")
    ok("VERDICT READY" in x61 and "SAME as the 7.02 update" in x61 and not k.cp_writes,
       "5.1v check plan on stock: X61 VERDICT READY, 0 cp writes")

    # 9. W30 RAM-only "now" run (loader not installed on /etc)
    k = Kernel(hc)
    k.power_on(1)
    flash_before = k.tree_hashes("/etc")
    stage_via_w(k, pins)
    ok(outcome(run_kit_step(k, "W51")) == "DONE", "5.1w W51 selects plan og2560 on RAM disk")
    k.load_cpram(models, ("L5", "L16", "S16"))
    app_pid = k.spawn_im_app(hc["libmpr.so"])
    t_now = run_kit_step(k, "W30", leave=True)
    drain_helpers(k)
    log_now = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    av_og, lm_og = expected_mp_bytes(hc, ("ogfile2560_hs_s_fx3_v3.json",))
    ok(outcome(t_now) == "DONE" and "END: plan og2560, every step done" in log_now and k.tree_hashes("/etc") == flash_before
       and bytes(k.nodes["/tmp_wbshd/readcheck_result.txt"].data).decode("utf8", "replace") == t_now
       and bytes(k.avcam_mem) == av_og and bytes(k.im_apps[app_pid]["lm"]) == lm_og,
       "5.1x W30 RAM-only run executes plan og2560, preserves W30 result, leaves /etc untouched")
    check_cp(k, models, ("L5", "L16", "S16"), "5.1y W30 RAM-only cp")


def gate_5_2_storm(hc: dict, pins: dict, models: dict):
    print("== GATE 5.2: Storm test (startBTCore.sh under /etc/ld.so.preload -> strictly 1 helper)")
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    assert inst_ok
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"check"}))
    k.load_cpram(models, ("L5", "L16", "S16"))
    k.spawn_im_app(hc["libmpr.so"])

    # Reference baseline from stock
    k_ref = Kernel(hc)
    run_process(k_ref, ["/bin/busybox", "sh", "/usr/bin/startBTCore.sh"], wait_helpers=True)
    ref_log = bytes(k_ref.nodes["/tmp_bt/bsa_s_pid"].data)

    k.power_on(1)
    k.trace.clear()
    rc, _out, err = run_process(k, ["/bin/busybox", "sh", "/usr/bin/startBTCore.sh"], wait_helpers=True)
    bt_log = bytes(k.nodes["/tmp_bt/bsa_s_pid"].data)
    # Second storm & external dynamic programs + shell pipeline in same boot
    rc2, out2, _ = run_process(k, ["/bin/busybox", "sh", "-c", "echo storm | cat | grep -c storm"], wait_helpers=True)
    for ext_cmd in (["/bin/true"], ["/bin/echo", "ok"], ["/bin/busybox", "true"], ["/bin/busybox", "sh", "/usr/bin/startBTCore.sh"]):
        run_process(k, ext_cmd, wait_helpers=True)
    drain_helpers(k)

    zlog = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    helper_execs = [tr for tr in k.trace if tr[3] == "execve" and "fx3boot_helper" in tr[4]]
    hook_loads = {tr[0] for tr in k.trace if tr[3] == "preload_hook"}
    ok(rc == 0 and rc2 == 0 and out2.strip() == "1" and bool(bt_log.strip().isdigit() and ref_log.strip().isdigit()) and not err
       and "/tmp_wbshd/fx3boot.g1" in k.nodes and "/tmp_wbshd/fx3boot.lock.1" in k.nodes
       and len(helper_execs) == 1 and zlog.count("START build") == 1 and "END: plan check, every step done" in zlog
       and len(hook_loads) >= 6,
       f"5.2 storm test: {len(hook_loads)} processes loaded fx3boot_hook.so via /etc/ld.so.preload -> strictly 1 helper exec, baseline output preserved")


def gate_5_3_broken_claim(hc: dict, pins: dict):
    print("== GATE 5.3: Broken-claim test (BROKEN_CLAIM fx3boot_hook.so -> self-removal)")
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    assert inst_ok
    k.write_file("/etc/fx3boot/fx3boot_hook.so", (OUT / "fx3boot_hook_broken.so").read_bytes(), 0o100755)
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560"}))
    k.power_on(1)
    k.trace.clear()
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    zlog = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    unlink_preload_idx = next((i for i, tr in enumerate(k.trace) if tr[3] == "unlink" and tr[4] == "/etc/ld.so.preload"), -1)
    unlink_helper_idx = next((i for i, tr in enumerate(k.trace) if tr[3] == "unlink" and tr[4] == "/etc/fx3boot/fx3boot_helper"), -1)
    ok("/etc/ld.so.preload" not in k.nodes and not k.tree_hashes("/etc/fx3boot")
       and "Rule C/D: more than one helper in this boot" in zlog
       and unlink_preload_idx >= 0 and (unlink_helper_idx < 0 or unlink_preload_idx < unlink_helper_idx)
       and not k.cp_writes,
       "5.3 broken-claim test: Rule C/D detected second helper, unlinked /etc/ld.so.preload first, removed /etc/fx3boot/, 0 cp writes")


def gate_5_4_power_sequences(hc: dict, pins: dict, models: dict):
    print("== GATE 5.4: Power-on sequences (Rules A, B, C, card-with-no-file, unrecognized settings, crash x2, damaged counters)")

    # A1+A2: two cold boots in a row with no SD card -> self-remove
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    assert inst_ok
    k.power_on(0)  # cold boot 1, no SD
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("/etc/fx3boot/nosd" in k.nodes and len(k.nodes["/etc/fx3boot/nosd"].data) == 0
       and "/etc/ld.so.preload" in k.nodes and not k.cp_writes,
       "5.4a Rule A boot 1 (cold, no SD): empty 0-byte nosd created, loader stays, 0 steps")

    k.power_on(0)  # cold boot 2, no SD
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("/etc/ld.so.preload" not in k.nodes and not k.tree_hashes("/etc/fx3boot") and not k.cp_writes,
       "5.4b Rule A boot 2 (cold, no SD): self-removed (/etc/ld.so.preload & /etc/fx3boot gone)")

    # A3: cold boot 1 (no SD -> nosd=1) -> cold boot 2 WITH SD card (no FX3BOOT.TXT) -> clears nosd, stays
    k = Kernel(hc)
    install_all(k, pins)
    k.power_on(0)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    assert "/etc/fx3boot/nosd" in k.nodes
    k.write_file("/dev/mmcb1", make_fat32_img({}))
    k.power_on(0)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("/etc/fx3boot/nosd" not in k.nodes and "/etc/ld.so.preload" in k.nodes and not k.cp_writes,
       "5.4c Rule A reset: SD card without FX3BOOT.TXT clears nosd on cold boot and keeps loader installed")

    # A4: warm boot with oversized (>256 B) / unrecognized FX3BOOT.TXT -> behaves as absent, stays installed
    for tag, bad_txt in (("unrecognized", b"does_not_exist\n"), ("oversized", b"og2560 " + b"x" * 260)):
        k = Kernel(hc)
        install_all(k, pins)
        k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": bad_txt}))
        k.power_on(1)
        run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
        drain_helpers(k)
        ok("/etc/ld.so.preload" in k.nodes and "/etc/fx3boot/fx3boot_helper" in k.nodes and not k.cp_writes,
           f"5.4d SD file {tag}: applies nothing, keeps loader installed")

    # Warm card-out putback: og2560si applied, card removed before warm boot -> encoder put back to stock
    k = Kernel(hc)
    install_all(k, pins)
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560si"}))
    k.load_cpram(models, ("L5", "L16", "S16"))
    app_pid = k.spawn_im_app(hc["libmpr.so"])
    k.power_on(1)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    k.nodes.pop("/dev/mmcb1", None)
    k.power_on(2)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok(bytes(k.avcam_mem) == hc["av-cam.bin"]
       and bytes(k.im_apps[app_pid]["lm"]) == hc["libmpr.so"]
       and "/etc/ld.so.preload" in k.nodes,
       "5.4i warm boot without SD after og2560si: run_off_putback restores encoder side to exact stock and keeps loader installed")

    # B1+B2+B3: Rule B crash twice in a row + 3rd boot self-removal before any step/wait
    k = Kernel(hc)
    install_all(k, pins)
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560"}))
    # Boot 1: plan succeeds, then im.elf changes PID at +20 s -> try1 kept
    k.load_cpram(models, ("L5", "L16", "S16"))
    pid1 = k.spawn_im_app(hc["libmpr.so"])
    k.power_on(1)
    k.events.append((k.now_ns + 20_000_000_000, lambda kr: (kr.im_apps.pop(pid1, None), kr.spawn_im_app(hc["libmpr.so"]))))
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("/etc/fx3boot/try1" in k.nodes and len(k.nodes["/etc/fx3boot/try1"].data) == 0 and "/etc/fx3boot/try2" not in k.nodes
       and "Rule B: im.elf stopped or changed PID within 60 s" in bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace"),
       "5.4e Rule B PID-change within 60 s: keeps 0-byte try1 counter")

    # Boot 2: im.elf killed at +20 s -> both try1 & try2 kept
    k.load_cpram(models, ("L5", "L16", "S16"))
    k.im_apps.clear()
    pid2 = k.spawn_im_app(hc["libmpr.so"])
    k.power_on(2)
    k.events.append((k.now_ns + 20_000_000_000, lambda kr: kr.im_apps.pop(pid2, None)))
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    ok("/etc/fx3boot/try1" in k.nodes and "/etc/fx3boot/try2" in k.nodes and "/etc/ld.so.preload" in k.nodes,
       "5.4f Rule B 2nd failure: try1 + try2 both present")

    # Boot 3: Rule B trips BEFORE SD/im.elf wait or any step
    k.load_cpram(models, ("L5", "L16", "S16"))
    k.power_on(3)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    zlog3 = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
    ok("/etc/ld.so.preload" not in k.nodes and not k.tree_hashes("/etc/fx3boot")
       and "Rule B: two uncleared attempts in a row" in zlog3 and not k.cp_writes,
       "5.4g Rule B boot 3: two uncleared attempts -> self-removes immediately before any step")

    # Rule C: damaged/unreadable/unwritable counters (non-empty, symlink, try2 without try1, mode 0000, dir 0555) -> immediate removal, 0 steps
    for label, bad_fn, expect_dir_gone in (
        ("non-empty nosd", lambda kr: kr.write_file("/etc/fx3boot/nosd", b"1"), True),
        ("symlink try1", lambda kr: kr.nodes.__setitem__("/etc/fx3boot/try1", Node("symlink", kr._ino(), mode=0o120777, target="/etc/passwd")), True),
        ("try2 without try1", lambda kr: kr.write_file("/etc/fx3boot/try2", b""), True),
        ("unreadable try1 (0000)", lambda kr: kr.write_file("/etc/fx3boot/try1", b"", 0o000), True),
        ("readonly try1 (0444)", lambda kr: kr.write_file("/etc/fx3boot/try1", b"", 0o444), True),
        ("unexpected try3", lambda kr: kr.write_file("/etc/fx3boot/try3", b""), True),
        ("unwritable /etc/fx3boot (0555)", lambda kr: setattr(kr.nodes["/etc/fx3boot"], "mode", 0o040555), False),
    ):
        k = Kernel(hc)
        install_all(k, pins)
        k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560"}))
        k.load_cpram(models, ("L5", "L16", "S16"))
        k.spawn_im_app(hc["libmpr.so"])
        bad_fn(k)
        k.power_on(1)
        run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
        drain_helpers(k)
        zlog_c = bytes(k.nodes["/tmp_wbshd/fx3boot.log"].data).decode("utf8", "replace")
        ok("/etc/ld.so.preload" not in k.nodes
           and ((not k.tree_hashes("/etc/fx3boot")) if expect_dir_gone else ("Rule C:" in zlog_c))
           and not k.cp_writes,
           f"5.4h Rule C ({label}): immediate self-removal, 0 steps run")


def gate_5_5_trace(hc: dict, pins: dict, models: dict):
    print("== GATE 5.5: Syscall trace audit (AGENTS.md section 1 & 2 allowlist)")
    k = Kernel(hc)
    inst_ok, _ = install_all(k, pins)
    assert inst_ok
    k.write_file("/dev/mmcb1", make_fat32_img({"FX3BOOT TXT": b"og2560"}))
    k.load_cpram(models, ("L5", "L16", "S16"))
    app_pid = k.spawn_im_app(hc["libmpr.so"])
    k.power_on(1)
    k.trace.clear()
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    # Also trace a no-SD double cold boot removal
    k.nodes.pop("/dev/mmcb1", None)
    k.power_on(0)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)
    k.power_on(0)
    run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    drain_helpers(k)

    allowed_flash_counters = {"/etc/fx3boot/nosd", "/etc/fx3boot/try1", "/etc/fx3boot/try2"}
    allowed_removal_paths = {"/etc/ld.so.preload", "/etc/fx3boot", "/etc/fx3boot/off"} | {"/etc/fx3boot/" + fn for fn in pins["files"]} | allowed_flash_counters
    bad = []
    for pid, role, exe, op, detail in k.trace:
        if op == "mount":
            bad.append(("mount forbidden", pid, exe, detail))
        elif op == "symlink":
            bad.append(("symlink forbidden", pid, exe, detail))
        elif op == "open_w":
            path = detail.split(" fl=")[0]
            if path in ("/dev/mem", "/dev/pcidma", "/emu/osal.log"):
                continue
            if path.startswith("/proc/") and path.endswith("/mem") and int(path.split("/")[2]) == app_pid:
                continue
            if path.startswith("/tmp_wbshd/"):
                continue
            if path in allowed_flash_counters:
                continue
            bad.append(("disallowed open_w", pid, exe, detail))
        elif op == "unlink":
            if detail.startswith("/tmp_wbshd/"):
                continue
            if detail in allowed_removal_paths:
                continue
            bad.append(("disallowed unlink", pid, exe, detail))
        elif op == "rename":
            src_p, dst_p = detail.split("->", 1) if "->" in detail else ("", "")
            if src_p.startswith("/tmp_wbshd/") and dst_p.startswith("/tmp_wbshd/"):
                continue
            bad.append(("disallowed rename", pid, exe, detail))
        elif op == "mkdir":
            bad.append(("disallowed mkdir", pid, exe, detail))
        elif op == "mmap_avcam":
            fl_val = int(detail.split(" fl=")[1], 8)
            if fl_val & 0x101000:
                bad.append(("mmap_avcam_osync", pid, exe, detail))
        elif op == "pwrite":
            path = detail.split("@")[0]
            if path == "/dev/mem":
                off = int(detail.split("@")[1].split(":")[0], 16)
                if not (AVCAM_PHYS <= off < AVCAM_PHYS + len(hc["av-cam.bin"])):
                    bad.append(("disallowed /dev/mem pwrite offset", pid, exe, detail))
            elif path == f"/proc/{app_pid}/mem":
                continue
            else:
                bad.append(("disallowed pwrite", pid, exe, detail))
        elif op == "execve":
            if not ("fx3boot_helper" in detail or "'busybox', 'true'" in detail or "'/bin/busybox', 'true'" in detail):
                bad.append(("disallowed execve", pid, exe, detail))

    ok(not bad and len(k.trace) > 10,
       f"5.5 trace audit: {len(k.trace)} syscalls verified (0 mounts, 0 symlinks, 0 /dev/mmcb* writes, 0 unauthorized flash writes)"
       + ("" if not bad else f" VIOLATIONS: {bad[:5]}"))


def main():
    if not (OUT / "model_S16.json").is_file():
        raise SystemExit("STOP: run prepare_emu.py first")
    hc = load_host_cache()
    pins = json.loads((SD / "fx3boot_pins.json").read_text(encoding="utf8"))
    models = load_models()

    gate_5_1(hc, pins, models)
    gate_5_2_storm(hc, pins, models)
    gate_5_3_broken_claim(hc, pins)
    gate_5_4_power_sequences(hc, pins, models)
    gate_5_5_trace(hc, pins, models)

    bad = [m for g, m in RESULTS if not g]
    summary = f"ALL PASS ({len(RESULTS)} checks)" if not bad else f"FAILED: {len(bad)} of {len(RESULTS)}"
    print(summary)
    if "--save-result" in sys.argv:
        txt = (
            f"emu_fx3boot.py (OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE), build {pins['build']}\n"
            + "".join(("PASS  " if g else "FAIL  ") + m + "\n" for g, m in RESULTS)
            + summary + "\n"
        )
        (HERE / "RESULT_emu_fx3boot.txt").write_bytes(txt.encode("utf8"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

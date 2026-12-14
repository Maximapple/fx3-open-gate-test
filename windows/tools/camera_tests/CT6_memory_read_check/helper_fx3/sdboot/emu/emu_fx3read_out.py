"""Offline test of libJit_fx3_X61.so vs libJit_fx3_check.so in Unicorn."""
import os
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import arm64_const as R
from unicorn.arm64_const import *  # noqa: F403

HERE = Path(__file__).resolve().parent
SDB = HERE.parent
KIT = SDB.parent
CODE, STACK, HEAP = 0x400000, 0x70000000, 0x80000000
APP = {"/libmpr.so": 0x7F5CF00000, "/libsencore.so": 0x7F60000000, "/libJiritsu.so": 0x7F61000000}
LIBSIZE = 0x35B000
RESULT = "/tmp_wbshd/readcheck_result.txt"
IMPORT = 0x1000


def tables():
    src = HERE / "dump_tables.c"
    if not src.is_file():
        src.write_text(
            '#include <stdio.h>\n'
            'typedef unsigned char u8;\ntypedef unsigned int u32;\ntypedef unsigned long u64;\n'
            '#include "fx3_expected.h"\n'
            'static void hex(const u8 *b, u32 n) { for (u32 i = 0; i < n; i++) printf("%02x", b[i]); }\n'
            'int main(void) {\n'
            '    printf("id_files\\n");\n'
            '    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) { printf(" %s ", id_files[i].name); hex(id_files[i].sha256, 32); printf("\\n"); }\n'
            '    printf("lm_sites\\n");\n'
            '    for (u64 i = 0; i < sizeof lm_sites / sizeof lm_sites[0]; i++) { printf(" %x %x ", lm_sites[i].offset, lm_sites[i].length); hex(lm_sites[i].stock, lm_sites[i].length); printf(" "); hex(lm_sites[i].target, lm_sites[i].length); printf("\\n"); }\n'
            '    printf("cp_sites\\n");\n'
            '    for (u64 i = 0; i < sizeof cp_sites / sizeof cp_sites[0]; i++) printf(" %s\\n", cp_sites[i].name);\n'
            '    return 0;\n'
            '}\n',
            encoding="utf8",
        )
    exe = HERE / "out" / "dump_tables"
    exe.parent.mkdir(exist_ok=True)
    if not exe.is_file():
        subprocess.run([os.environ.get("CC", "clang"), "-w", "-I", str(KIT), "-o", str(exe), str(src)], check=True)
    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout
    t, cur = {"id_files": [], "cp_sites": [], "lm_sites": []}, None
    for line in out.splitlines():
        if not line.startswith(" "):
            cur = line if line in t else None
            continue
        p = line.split()
        if cur == "id_files":
            t[cur].append((p[0], bytes.fromhex(p[1])))
        elif cur == "lm_sites":
            t[cur].append({"offset": int(p[0], 16), "length": int(p[1], 16), "stock": bytes.fromhex(p[2]), "target": bytes.fromhex(p[3])})
        elif cur == "cp_sites":
            t[cur].append(p[0])
    return t


class Camera:
    def __init__(self, t, applied=False, apps=(543,)):
        self.apps = list(apps)
        self.libs = {n: b"\x5a" + bytes(4095) for n, _ in t["id_files"]}
        lm = bytearray(LIBSIZE)
        for e in t["lm_sites"]:
            lm[e["offset"]:e["offset"] + e["length"]] = e["target"] if applied else e["stock"]
        self.app_lm = bytes(lm)
        self.written = {}

    def maps(self, who):
        libs = APP if who == "app" else {}
        return b"".join(b"%x-%x r-xp 00000000 b3:0f 100 /usr/lib%s\n" % (b, b + LIBSIZE, n.encode()) for n, b in libs.items())

    def app_read(self, addr, n):
        for name, b in APP.items():
            if b <= addr < b + (LIBSIZE if name == "/libmpr.so" else 0x1000):
                data = self.app_lm if name == "/libmpr.so" else self.libs[name]
                off = addr - b
                return data[off:off + n]
        return None


class Run:
    STUB = 0x300000

    def __init__(self, lib, cam, self_has_lm=False, self_is_app=False):
        self.lib, self.cam, self.self_has_lm, self.self_is_app = lib, cam, self_has_lm, self_is_app
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(0, 0x400000)
        self.uc.mem_map(0x400000, 0x200000)
        self.uc.mem_map(STACK, 0x100000)
        self.uc.mem_map(HEAP, 0x4000000)
        self.uc.mem_map(APP["/libmpr.so"], (LIBSIZE + 0xFFF) & ~0xFFF)
        self.uc.mem_write(APP["/libmpr.so"], cam.app_lm[:(LIBSIZE + 0xFFF) & ~0xFFF])
        for nm in ("/libsencore.so", "/libJiritsu.so"):
            self.uc.mem_map(APP[nm], 0x1000)
            self.uc.mem_write(APP[nm], cam.libs[nm])
        self.load(lib)
        self.fds, self.next_fd, self.out, self.wrote, self.maps_made = {}, 3, bytearray(), [], []
        self.uc.hook_add(UC_HOOK_INTR, self.syscall)

        def on_import(uc, address, size, _):
            if address == self.alloc:
                a = HEAP + len(self.maps_made) * 0x1000
                self.maps_made.append(a)
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X1), struct.pack("<I", len(self.maps_made)))
                uc.reg_write(UC_ARM64_REG_X0, a)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            elif address in (self.free, self.xfer):
                uc.reg_write(UC_ARM64_REG_X0, 0)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        self.uc.hook_add(UC_HOOK_CODE, on_import, begin=0x100, end=0x130)

    def load(self, lib):
        e_phoff, = struct.unpack_from("<Q", lib, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", lib, 54)
        loads, dyn = [], None
        for i in range(e_phnum):
            t, fl, off, va, _, fsz, msz, _ = struct.unpack_from("<IIQQQQQQ", lib, e_phoff + i * e_phentsize)
            if t == 1:
                loads.append((va, off, fsz))
                self.uc.mem_write(CODE + va, lib[off:off + fsz])
            elif t == 2:
                dyn = (off, fsz)
        v2o = lambda va: next(va - v + o for v, o, n in loads if v <= va < v + n)
        d = {}
        for k in range(0, dyn[1], 16):
            tag, val = struct.unpack_from("<qQ", lib, dyn[0] + k)
            if tag == 0:
                break
            d.setdefault(tag, val)
        st = v2o(d[5])
        s = lambda o: lib[st + o:lib.find(b"\0", st + o)].decode()
        so = v2o(d[6])
        self.alloc, self.free, self.xfer = 0x100, 0x110, 0x120
        for a in (self.alloc, self.free, self.xfer):
            self.uc.mem_write(a, struct.pack("<I", 0xD65F03C0))
        imps = {"_Z9dmm_allocjPj": self.alloc, "_Z8dmm_freej": self.free, "sen_dma_transfer": self.xfer}
        for tag, sz in ((7, 8), (23, 2)):
            if tag in d:
                o = v2o(d[tag])
                for j in range(0, d[sz], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", lib, o + j)
                    tp, sym = ri & 0xFFFFFFFF, ri >> 32
                    if tp == 1027:
                        v = CODE + ra
                    elif tp in (1025, 1026):
                        name_off = struct.unpack_from("<I", lib, so + sym * 24)[0]
                        v = imps[s(name_off)]
                    else:
                        raise SystemExit("reloc %d" % tp)
                    self.uc.mem_write(CODE + ro, struct.pack("<Q", v))
        self.init_array = CODE + d[25]

    def rstr(self, va):
        b = bytes(self.uc.mem_read(va, 256))
        return b[:b.index(0)].decode("utf8", "replace")

    def syscall(self, uc, _intno, _):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        x = [uc.reg_read(getattr(R, "UC_ARM64_REG_X%d" % i)) for i in range(6)]
        if nr == 56:
            ret = self.do_open(self.rstr(x[1]), x[2])
        elif nr == 57:
            self.fds.pop(x[0], None)
            ret = 0
        elif nr == 63:
            f = self.fds[x[0]]
            chunk = f[1][f[2]:f[2] + x[2]]
            f[2] += len(chunk)
            uc.mem_write(x[1], chunk)
            ret = len(chunk)
        elif nr == 64:
            f = self.fds[x[0]]
            d = bytes(uc.mem_read(x[1], x[2]))
            if f[0] == RESULT:
                self.out.extend(d)
            self.wrote.append(f[0])
            ret = len(d)
        elif nr == 67:
            f = self.fds[x[0]]
            if f[0] == "mem":
                b = self.cam.app_read(x[3], x[2])
                if b is None or len(b) != x[2]:
                    ret = -14
                else:
                    uc.mem_write(x[1], b)
                    ret = len(b)
            else:
                ret = 0
        elif nr == 61:
            f = self.fds[x[0]]
            if f[2] >= len(f[1]):
                ret = 0
            else:
                buf = bytearray()
                while f[2] < len(f[1]):
                    nm = f[1][f[2]].encode() + b"\0"
                    rl = (19 + len(nm) + 7) & ~7
                    if len(buf) + rl > x[2]:
                        break
                    rec = struct.pack("<QqHB", f[2] + 1, f[2] + 1, rl, 4) + nm
                    buf.extend(rec.ljust(rl, b"\0"))
                    f[2] += 1
                uc.mem_write(x[1], bytes(buf))
                ret = len(buf)
        elif nr == 222:
            ret = HEAP + 0x100000
            uc.mem_write(ret, bytes(x[1]))
        elif nr == 215:
            ret = 0
        else:
            raise SystemExit("syscall %d" % nr)
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    def do_open(self, path, flags):
        fd = self.next_fd
        self.next_fd += 1
        if path == RESULT:
            self.fds[fd] = [RESULT, bytearray(), 0]
            return fd
        if path == "/proc":
            self.fds[fd] = ["dir", [str(p) for p in self.cam.apps] + ["1000", "1"], 0]
            return fd
        parts = path.split("/")
        pid = 999 if len(parts) >= 4 and parts[2] == "self" else (int(parts[2]) if len(parts) >= 3 and parts[1] == "proc" and parts[2].isdigit() else -1)
        if len(parts) >= 4 and parts[1] == "proc" and path.endswith("/comm"):
            nm = b"im.elf\n" if pid in self.cam.apps else (b"busybox\n" if pid == 1000 else b"init\n")
            self.fds[fd] = ["file", nm, 0]
            return fd
        if len(parts) >= 4 and parts[1] == "proc" and path.endswith("/maps"):
            who = "app" if (pid in self.cam.apps or (pid == 999 and self.self_is_app)) else "self"
            maps = self.cam.maps(who)
            if who == "self" and self.self_has_lm:
                maps += b"%x-%x r-xp 00000000 b3:0f 100 /usr/lib/libmpr.so\n" % (0x9000000000, 0x9000000000 + LIBSIZE)
            self.fds[fd] = ["file", maps, 0]
            return fd
        if len(parts) >= 4 and parts[1] == "proc" and path.endswith("/mem"):
            self.fds[fd] = ["mem", pid, 0]
            return fd
        if path == "/dev/mem":
            self.fds[fd] = ["file", bytes(1 << 20), 0]
            return fd
        if path in ("/proc/version", "/proc/cmdline", "/proc/iomem", "/proc/mounts", "/proc/modules", "/proc/meminfo", "/proc/self/status"):
            self.fds[fd] = ["file", b"\n", 0]
            return fd
        for n, b in self.cam.libs.items():
            if path.endswith(n):
                self.fds[fd] = ["file", b, 0]
                return fd
        return -2

    def go(self):
        ctor = struct.unpack_from("<Q", self.uc.mem_read(self.init_array, 8))[0]
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
        self.uc.reg_write(UC_ARM64_REG_LR, 0)
        return self.uc.emu_start(ctor, 0, count=40_000_000)


def run(lib, cam, self_has_lm=False, self_is_app=False):
    r = Run(lib, cam, self_has_lm, self_is_app)
    r.go()
    return bytes(r.out).decode("utf8", "replace"), r


def lm_lines(text):
    return [ln for ln in text.splitlines() if ln.startswith("lm ")]


def main():
    t = tables()
    check = (KIT / "libJit_fx3_check.so").read_bytes()
    x61 = (SDB / "libJit_fx3_X61.so").read_bytes()
    print("kit check %d bytes, X61 %d bytes; %d libmpr sites, %d coprocessor sites\n" % (len(check), len(x61), len(t["lm_sites"]), len(t["cp_sites"])))
    ok = True

    def assert_only_result(r):
        wrote = set(r.wrote) - {RESULT}
        return not wrote

    text, r = run(check, Camera(t), self_is_app=True)
    lm = lm_lines(text)
    c1 = len(lm) == len(t["lm_sites"]) and all(x.endswith("STOCK") for x in lm) and assert_only_result(r)
    print("%-16s %s (%d sites)" % ("kit-check-app", "PASS" if c1 else "FAIL", len(lm)))
    ok &= c1

    text, r = run(check, Camera(t), self_has_lm=False)
    lm = lm_lines(text)
    c2 = bool(lm) and all("NOT MAPPED" in x for x in lm) and assert_only_result(r)
    print("%-16s %s" % ("kit-check-self", "PASS" if c2 else "FAIL"))
    ok &= c2

    text, r = run(x61, Camera(t))
    lm = lm_lines(text)
    c3 = len(lm) == len(t["lm_sites"]) and all(x.endswith("STOCK") for x in lm) and "process 543" in text and assert_only_result(r)
    print("%-16s %s (%d sites)" % ("x61-app", "PASS" if c3 else "FAIL", len(lm)))
    ok &= c3

    text, r = run(x61, Camera(t, applied=True))
    lm = lm_lines(text)
    c4 = len(lm) == len(t["lm_sites"]) and all(x.endswith("TARGET") for x in lm) and assert_only_result(r)
    print("%-16s %s" % ("x61-applied", "PASS" if c4 else "FAIL"))
    ok &= c4

    text, r = run(x61, Camera(t, apps=()))
    lm = lm_lines(text)
    c5 = any("im.elf" in x for x in text.splitlines()) and not any(x.endswith("STOCK") for x in lm) and assert_only_result(r)
    print("%-16s %s" % ("x61-noapp", "PASS" if c5 else "FAIL"))
    ok &= c5

    text, r = run(x61, Camera(t, apps=(543, 544)))
    lm = lm_lines(text)
    c6 = any("more than one process" in x for x in text.splitlines()) and not any(x.endswith(("STOCK", "TARGET")) for x in lm) and assert_only_result(r)
    print("%-16s %s" % ("x61-two", "PASS" if c6 else "FAIL"))
    ok &= c6

    print("\n%s" % ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

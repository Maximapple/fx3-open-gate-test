"""fx3boot_cp.so against FX3 7.02 libsencore.so: identical calls, arguments, and message bytes (Unicorn)."""
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as R

HERE = Path(__file__).resolve().parent
SD = HERE.parent
REPO = SD.parents[4]
DEV = Path(os.environ["FX3_DEV"]) if os.environ.get("FX3_DEV") else REPO / "work/extracted/fx3_702/0700_part_image/dev"
SENCORE = next(p for p in (DEV / "nflasha15_unpacked/lib/libsencore.so", DEV / "nflasha15/lib/libsencore.so") if p.is_file())

BASE, STUBS, HEAP, STACK, RET = 0x10000000, 0x30000000, 0x40000000, 0x50000000, 0x60000000
PHYS, HANDLE = 0x47F000000, 0x1234


class Lib:
    def __init__(self, path, model):
        self.model = model
        d = self.d = Path(path).read_bytes()
        uc = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(BASE, 0x200000)
        uc.mem_map(STUBS, 0x10000)
        uc.mem_map(HEAP, 0x100000)
        uc.mem_map(STACK - 0x100000, 0x100000)
        uc.mem_map(RET, 0x1000)
        phoff, = struct.unpack_from("<Q", d, 0x20)
        phentsize, phnum = struct.unpack_from("<HH", d, 0x36)
        tags = {}
        for i in range(phnum):
            ptype, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize)
            if ptype == 1:
                uc.mem_write(BASE + vaddr, d[off:off + filesz])
            elif ptype == 2:
                for k in range(0, filesz, 16):
                    t, v = struct.unpack_from("<qQ", d, off + k)
                    if t == 0:
                        break
                    tags.setdefault(t, v)
        rd = lambda va, n: bytes(uc.mem_read(BASE + va, n))
        self.names, self.stubs = {}, {}

        def sym(index):
            name_off, info, other, shndx, value, size = struct.unpack("<IBBHQQ", rd(tags[6] + 24 * index, 24))
            name = rd(tags[5] + name_off, 96).split(b"\0")[0].decode()
            return name, shndx, value

        def target(index):
            name, shndx, value = sym(index)
            if shndx != 0 and "logrec" not in name:
                return BASE + value
            if name not in self.stubs:
                self.stubs[name] = STUBS + 16 * len(self.stubs)
                self.names[self.stubs[name]] = name
                uc.mem_write(self.stubs[name], struct.pack("<I", 0xD65F03C0))
            return self.stubs[name]

        for table, size in ((tags.get(7), tags.get(8, 0)), (tags.get(23), tags.get(2, 0))):
            for i in range(size // 24):
                r_off, r_info, r_add = struct.unpack("<QQq", rd(table + 24 * i, 24))
                kind = r_info & 0xFFFFFFFF
                if kind == 1027:
                    uc.mem_write(BASE + r_off, struct.pack("<Q", BASE + r_add))
                elif kind in (1025, 1026, 257):
                    uc.mem_write(BASE + r_off, struct.pack("<Q", (target(r_info >> 32) + (r_add if kind == 257 else 0)) & 0xFFFFFFFFFFFFFFFF))
                else:
                    raise SystemExit("unexpected relocation type %d in %s" % (kind, path))
        self.exports = {}
        for i in range(1, 4096):
            try:
                name, shndx, value = sym(i)
            except Exception:
                break
            if shndx != 0 and name:
                self.exports[name] = BASE + value
            if tags[6] + 24 * (i + 1) >= tags[5] > tags[6]:
                break
        uc.hook_add(UC_HOOK_CODE, self.on_stub, begin=STUBS, end=STUBS + 0xFFFF)

    def x(self, n):
        return self.uc.reg_read(getattr(R, "UC_ARM64_REG_X%d" % n))

    def on_stub(self, uc, address, size, _):
        name = self.names.get(address, "?")
        ret = self.model.call(self, name)
        uc.reg_write(R.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    def call(self, name, *args):
        uc = self.uc
        for i, a in enumerate(args):
            uc.reg_write(getattr(R, "UC_ARM64_REG_X%d" % i), a & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(R.UC_ARM64_REG_SP, STACK - 0x1000)
        uc.reg_write(R.UC_ARM64_REG_X30, RET)
        uc.emu_start(self.exports[name], RET, count=5_000_000)
        if uc.reg_read(R.UC_ARM64_REG_PC) != RET:
            raise SystemExit("%s did not return" % name)
        return uc.reg_read(R.UC_ARM64_REG_X0)


class Model:
    def __init__(self, fail=None):
        self.fail, self.heap, self.trace, self.src, self.reply, self.dyn = fail, 0, [], {}, None, 0

    def alloc(self, lib, n, fill):
        a = HEAP + self.heap
        self.heap += (n + 15) & ~15
        lib.uc.mem_write(a, bytes([fill]) * n)
        return a

    def msg(self, lib, va):
        b = bytearray(lib.uc.mem_read(va, 40))
        if self.dyn:
            b = b.replace(struct.pack("<I", self.dyn), b"<DYN>")
        return bytes(b).hex()

    def call(self, lib, name):
        uc, x, t = lib.uc, lib.x, self.trace
        if "logrec" in name:
            return 0
        if name == "__errno_location":
            if not hasattr(self, "errno_va"):
                self.errno_va = self.alloc(lib, 16, 0)
            return self.errno_va
        if name == "osal_dynamic_id":
            op, kind, arg = x(0) & 0xFFFFFFFF, x(1) & 0xFFFFFFFF, x(2)
            if op == 0x2A and kind == 0x3D:
                self.dyn = 0x7F3D0001
                uc.mem_write(arg, struct.pack("<I", self.dyn))
                t.append(("dynamic_id", op, kind, "pointer"))
            else:
                t.append(("dynamic_id", op, kind, arg & 0xFFFFFFFF))
            return 0
        if name == "osal_valloc_msg_wait":
            q, pmsg, size, wait = x(0) & 0xFFFFFFFF, x(1), x(2) & 0xFFFFFFFF, x(3) & 0xFFFFFFFF
            a = self.alloc(lib, size, 0xA5)
            uc.mem_write(pmsg, struct.pack("<Q", a))
            t.append(("valloc", q, size, wait))
            return 0
        if name == "osal_set_msg_src":
            self.src[x(0)] = x(1) & 0xFFFFFFFF
            t.append(("set_src", x(1) & 0xFFFFFFFF))
            return 0
        if name == "osal_snd_msg":
            q, m = x(0) & 0xFFFFFFFF, x(1)
            t.append(("snd", q, self.msg(lib, m), self.src.get(m)))
            op = struct.unpack("<H", bytes(uc.mem_read(m, 2)))[0]
            r = self.alloc(lib, 0x28, 0)
            if op == 0x20 and self.fail == "dmm":
                uc.mem_write(r + 2, struct.pack("<h", -5))
            elif op == 0x20 and self.fail == "small":
                uc.mem_write(r + 0xc, struct.pack("<I", HANDLE))
                uc.mem_write(r + 0x18, struct.pack("<Q", PHYS))
                uc.mem_write(r + 0x20, struct.pack("<I", 0x800))
            elif op == 0x20:
                uc.mem_write(r + 0xc, struct.pack("<I", HANDLE))
                uc.mem_write(r + 0x18, struct.pack("<Q", PHYS))
                uc.mem_write(r + 0x20, struct.pack("<I", 0x2000))
            self.reply = None if self.fail == "no_reply" else r
            return 0x77 if self.fail == "send" else 0
        if name == "osal_rcv_msg_tmo":
            t.append(("rcv", x(0) & 0xFFFFFFFF, x(2) & 0xFFFFFFFF))
            if self.reply is None:
                return 0xFFFFFC02
            uc.mem_write(x(1), struct.pack("<Q", self.reply))
            return 0
        if name == "osal_free_msg":
            t.append(("free", x(0) & 0xFFFFFFFF, "reply" if x(1) == self.reply else "request"))
            return 0
        if name == "osal_snd_sync_msg":
            q, m = x(0) & 0xFFFFFFFF, x(1)
            t.append(("snd_sync", q, self.msg(lib, m)))
            uc.mem_write(m + 1, bytes([0 if self.fail == "cache" else 1]))
            return 0x55 if self.fail == "sync" else 0
        if name == "open":
            path = bytes(uc.mem_read(x(0), 64)).split(b"\0")[0].decode()
            if path == "/tmp_wbshd/fx3boot.log":
                return 9
            t.append(("open", path, x(1) & 0xFFFFFFFF))
            return 0xFFFFFFFFFFFFFFFF if self.fail == "open" else 7
        if name == "ioctl":
            t.append(("ioctl", x(0) & 0xFFFFFFFF, x(1) & 0xFFFFFFFF, bytes(uc.mem_read(x(2), 24)).hex()))
            return 0xFFFFFFFFFFFFFFFF if self.fail == "ioctl" else 0
        if name == "close":
            if x(0) & 0xFFFFFFFF != 9:
                t.append(("close", x(0) & 0xFFFFFFFF))
            return 0
        if name == "write" and (x(0) & 0xFFFFFFFF) == 9:
            return x(2)
        raise SystemExit("call of %r, which the model does not have" % name)


def run(path, fail):
    m = Model(fail)
    lib = Lib(path, m)
    out = m.alloc(lib, 8, 0)
    res = []
    phys = lib.call("_Z9dmm_allocjPj", 0x1000, out)
    res.append(("dmm_alloc", phys, struct.unpack("<I", bytes(lib.uc.mem_read(out, 4)))[0]))
    res.append(("transfer read", lib.call("sen_dma_transfer", 0, 0x192FC00, PHYS, 0x40) & 0xFFFFFFFF))
    res.append(("transfer write", lib.call("sen_dma_transfer", 1, PHYS, 0x24DE600, 0x1000) & 0xFFFFFFFF))
    lib.call("_Z8dmm_freej", HANDLE)
    res.append(("dmm_free", "returned"))
    return m.trace, res


def main():
    fail_count = 0
    for fail in (None, "dmm", "small", "no_reply", "send", "cache", "sync", "open", "ioctl"):
        t0, r0 = run(SENCORE, fail)
        t1, r1 = run(SD / "fx3boot_cp.so", fail)
        nz = lambda v: v != 0
        same_ret = all(a[0] == b[0] and (a[1:] == b[1:] or (a[0].startswith("transfer") and nz(a[1]) and nz(b[1]))) for a, b in zip(r0, r1))
        good = t0 == t1 and same_ret and len(r0) == len(r1)
        fail_count += not good
        print("%s  %-9s %2d calls into other libraries, identical in order, args and message bytes; results %s"
              % ("PASS" if good else "FAIL", fail or "normal", len(t0), "equal" if same_ret else "DIFFER"))
        if not good:
            for i, (a, b) in enumerate(zip(t0, t1)):
                if a != b:
                    print("   diff at %d:\n     sencore: %s\n     fx3boot_cp: %s" % (i, a, b))
                    break
            print("   r0=%s\n   r1=%s" % (r0, r1))
    print("ALL PASS" if not fail_count else "FAILED: %d" % fail_count)
    return 1 if fail_count else 0


if __name__ == "__main__":
    sys.exit(main())

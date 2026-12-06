"""Run the three cardspeed400 helper libraries (c36 check, c37 apply, c38 put back; design cardspeed400_fx3_v1)
in Unicorn against a simulated FX3 7.02 process, and (when LIBMPR.so is supplied) execute RateCheck::GetMediaTransferRateInh
directly on the memory state produced by c37 (apply) and c38 (put back).

Offline emulation only; nothing is sent anywhere.
  python -B emu_cs400_fx3.py DESIGN_JSON LIB36 LIB37 LIB38 [LIBMPR_SO]
"""
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR, UcError
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
)

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(CT6) not in sys.path:
    sys.path.insert(0, str(CT6))

PAGE = 0x1000
LIB_BASE, STACK_TOP, STOP = 0x40000000, 0x7FF00000, 0x7FFF0000
LOAD_BASE = 0x7F90000000
RESULT = "/tmp_wbshd/readcheck_result.txt"
O_NEW, O_RDWR = 1 | 0x40 | 0x80, 2
NAMES = {56: "openat", 57: "close", 63: "read", 64: "write", 67: "pread64", 68: "pwrite64", 175: "geteuid"}
EIO, EEXIST, ENOENT, EBADF = -5, -17, -2, -9

DEFAULT_MAPS = "\n".join([
    "00400000-00410000 r-xp 00000000 00:01 1 /usr/bin/im.elf",
    f"{LOAD_BASE:x}-{LOAD_BASE + 0x2e2000:x} r-xp 00000000 b3:0f 42 /usr/lib/libmpr.so",
    f"{LOAD_BASE + 0x2f2000:x}-{LOAD_BASE + 0x370000:x} rw-p 002e2000 b3:0f 42 /usr/lib/libmpr.so",
]) + "\n"


def seg_info(z):
    phoff = struct.unpack_from("<Q", z, 0x20)[0]
    es, n = struct.unpack_from("<HH", z, 0x36)
    return [struct.unpack_from("<IIQQQQQQ", z, phoff + i * es) for i in range(n)]


def build_maps_text(libmpr_bytes, base=LOAD_BASE):
    lines = ["00400000-00410000 r-xp 00000000 00:01 1 /usr/bin/im.elf"]
    for s in seg_info(libmpr_bytes):
        if s[0] != 1:
            continue
        p_flags, p_off, p_va, p_memsz = s[1], s[2], s[3], s[6]
        lo = (base + p_va) & ~(PAGE - 1)
        hi = (base + p_va + p_memsz + PAGE - 1) & ~(PAGE - 1)
        fo = p_off & ~(PAGE - 1)
        perms = ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + ("x" if p_flags & 1 else "-") + "p"
        lines.append("%010x-%010x %s %08x b3:0f 42 /usr/lib/libmpr.so" % (lo, hi, perms, fo))
    return "\n".join(lines) + "\n"


def sparse_libmpr_from_design(design):
    """Build a minimal sparse libmpr.so byte image from design JSON when the firmware file is absent."""
    img = bytearray(0x370000)
    elf = bytes.fromhex(design["elf_header"]["stock"])
    img[0:len(elf)] = elf
    g_fo = int(design["guard"]["file_off"], 16)
    g_bytes = bytes.fromhex(design["guard"]["stock"])
    img[g_fo:g_fo + len(g_bytes)] = g_bytes
    for dg in design["data_guards"]:
        fo = int(dg["file_off"], 16)
        b = bytes.fromhex(dg["stock"])
        img[fo:fo + len(b)] = b
    return bytes(img)


class MprProcess:
    """Simulated FX3 7.02 process with multi-segment /usr/lib/libmpr.so mappings."""

    def __init__(self, libmpr, maps_text=DEFAULT_MAPS):
        self.z = libmpr
        self.maps_text = maps_text
        self.regions = []
        for line in maps_text.splitlines():
            if not line.strip():
                continue
            p = line.split(None, 5)
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            self.regions.append([lo, hi, p[1], int(p[2], 16), p[5].strip() if len(p) > 5 else ""])
        base = [r for r in self.regions if r[4].endswith("/libmpr.so") and r[3] == 0]
        assert len(base) == 1
        self.base = base[0][0]
        self.pages, self.written = {}, set()

    def clone(self):
        c = object.__new__(MprProcess)
        c.__dict__.update(self.__dict__)
        c.pages = {pa: bytearray(d) for pa, d in self.pages.items()}
        c.written = set()
        return c

    def region_of(self, addr):
        for r in self.regions:
            if r[0] <= addr < r[1] and r[2] != "---p":
                return r
        return None

    def page(self, pa):
        if pa not in self.pages:
            r = self.region_of(pa)
            data = bytearray(PAGE)
            if r and r[4].endswith("/libmpr.so"):
                fo = r[3] + (pa - r[0])
                chunk = self.z[fo:fo + PAGE]
                data[:len(chunk)] = chunk
            self.pages[pa] = data
        return self.pages[pa]

    def read(self, addr, n):
        if n <= 0 or self.region_of(addr) is None or self.region_of(addr + n - 1) is None:
            return None
        out = bytearray()
        a = addr
        while a < addr + n:
            pa = a & ~(PAGE - 1)
            if self.region_of(pa) is None:
                return None
            out += self.page(pa)[a - pa:min(addr + n, pa + PAGE) - pa]
            a = pa + PAGE
        return bytes(out)

    def write(self, addr, data):
        n = len(data)
        for probe in (addr, addr + n - 1):
            if self.region_of(probe) is None:
                return False
        a, i = addr, 0
        while i < n:
            pa = a & ~(PAGE - 1)
            self.page(pa)
            k = min(n - i, pa + PAGE - a)
            self.pages[pa][a - pa:a - pa + k] = data[i:i + k]
            self.written.add(pa)
            a, i = pa + PAGE, i + k
        return True


class Run:
    def __init__(self, lib, proc, maps_override=None, result_exists=False, fail_write=None, unseen_write=None, fail_mem_open=False, short_write=None):
        self.log, self.fds, self.next_fd = [], {}, 3
        self.result, self.bad, self.writes, self.nwrite = bytearray(), [], [], 0
        self.proc = proc
        self.maps = (maps_override if maps_override is not None else proc.maps_text).encode()
        self.fail_write, self.unseen_write, self.result_exists = fail_write, unseen_write, result_exists
        self.fail_mem_open, self.short_write = fail_mem_open, short_write
        self.opened_mem_flags = None

        data = Path(lib).read_bytes()
        segs = [s for s in seg_info(data) if s[0] == 1]
        hi = max(s[3] + s[6] for s in segs)
        total_sz = (hi + 0x10000) & ~(PAGE - 1)
        self.mu = mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        mu.mem_map(LIB_BASE, total_sz)
        for s in segs:
            mu.mem_write(LIB_BASE + s[3], data[s[2]:s[2] + s[5]])

        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", data, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * es) for i in range(n)]
        nm = lambda s: data[secs[si][4] + s:data.index(b"\0", secs[si][4] + s)].decode()
        by = {nm(s[0]): s for s in secs}
        if ".rela.dyn" in by:
            for o in range(by[".rela.dyn"][4], by[".rela.dyn"][4] + by[".rela.dyn"][5], 24):
                off, info, add = struct.unpack_from("<QQq", data, o)
                assert info & 0xFFFFFFFF == 1027, "unexpected relocation type in helper library"
                mu.mem_write(LIB_BASE + off, struct.pack("<Q", LIB_BASE + add))
        ia = by[".init_array"]
        self.inits = [struct.unpack_from("<Q", bytes(mu.mem_read(LIB_BASE + ia[3], ia[5])), k)[0] for k in range(0, ia[5], 8)]

        # Enforce exact ELF PT_LOAD permissions (including UC_PROT_READ on .rodata)
        page_perms = {}
        for s in segs:
            p_flags, p_va, p_memsz = s[1], s[3], s[6]
            prot = 0
            if p_flags & 4:
                prot |= UC_PROT_READ
            if p_flags & 2:
                prot |= UC_PROT_WRITE
            if p_flags & 1:
                prot |= UC_PROT_EXEC
            lo = p_va & ~(PAGE - 1)
            hi_p = (p_va + p_memsz + PAGE - 1) & ~(PAGE - 1)
            for pa in range(lo, hi_p, PAGE):
                page_perms[pa] = page_perms.get(pa, 0) | prot
        for pa, prot in page_perms.items():
            mu.mem_protect(LIB_BASE + pa, PAGE, prot)

        mu.mem_map(STACK_TOP - 0x100000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(STOP, PAGE, UC_PROT_READ | UC_PROT_EXEC)
        mu.mem_write(STOP, b"\xc0\x03\x5f\xd6")
        mu.hook_add(UC_HOOK_INTR, self.on_svc)

    def cstr(self, addr):
        out = bytearray()
        while True:
            b = self.mu.mem_read(addr + len(out), 1)[0]
            if not b:
                return out.decode()
            out.append(b)

    def ret(self, v):
        self.mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)

    def on_svc(self, mu, intno, _):
        r = lambda k: mu.reg_read(k)
        nr = r(UC_ARM64_REG_X8)
        a0, a1, a2, a3 = (r(k) for k in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        s64 = lambda v: v - (1 << 64) if v >> 63 else v
        name = NAMES.get(nr, "syscall_%d" % nr)
        self.log.append((name, a0, a1, a2, a3))
        if name == "geteuid":
            return self.ret(0)
        if name not in ("openat", "close", "read", "write", "pread64", "pwrite64"):
            self.bad.append("forbidden syscall %s (%d)" % (name, nr))
            return self.ret(-38)
        if name == "openat":
            path, flags = self.cstr(a1), a2
            fd = self.next_fd
            if path == RESULT:
                if flags != O_NEW:
                    self.bad.append("result opened with flags %#x" % flags)
                if self.result_exists:
                    return self.ret(EEXIST)
                self.next_fd += 1
                self.fds[fd] = ("result",)
                return self.ret(fd)
            if path == "/proc/self/maps":
                if flags != 0:
                    self.bad.append("maps opened with flags %#x" % flags)
                self.next_fd += 1
                self.fds[fd] = ("maps", 0)
                return self.ret(fd)
            if path == "/proc/self/mem":
                self.opened_mem_flags = flags
                if self.fail_mem_open:
                    return self.ret(-13)
                self.next_fd += 1
                self.fds[fd] = ("procmem",)
                return self.ret(fd)
            self.bad.append("unexpected path: %s" % path)
            return self.ret(ENOENT)
        if name == "close":
            self.fds.pop(a0, None)
            return self.ret(0)
        if name == "read":
            f = self.fds.get(a0)
            if not f or f[0] != "maps":
                return self.ret(EBADF)
            pos = f[1]
            chunk = self.maps[pos:pos + a2]
            mu.mem_write(a1, chunk)
            self.fds[a0] = ("maps", pos + len(chunk))
            return self.ret(len(chunk))
        if name == "write":
            f = self.fds.get(a0)
            if not f or f[0] != "result":
                self.bad.append("write to non-result fd")
                return self.ret(EBADF)
            self.result += bytes(mu.mem_read(a1, a2))
            return self.ret(a2)
        if name == "pread64":
            f = self.fds.get(a0)
            if not f or f[0] != "procmem":
                self.bad.append("pread64 on non-procmem fd")
                return self.ret(EBADF)
            blob = self.proc.read(s64(a3), a2)
            if blob is None:
                return self.ret(EIO)
            mu.mem_write(a1, blob)
            return self.ret(a2)
        if name == "pwrite64":
            f = self.fds.get(a0)
            addr, n = s64(a3), a2
            if not f or f[0] != "procmem":
                self.bad.append("pwrite64 on non-procmem fd")
                return self.ret(EBADF)
            if self.opened_mem_flags != O_RDWR:
                self.bad.append("pwrite64 with /proc/self/mem read-only")
            self.nwrite += 1
            data = bytes(mu.mem_read(a1, n))
            self.writes.append((addr, n, data))
            if self.fail_write == self.nwrite:
                return self.ret(EIO)
            if self.unseen_write == self.nwrite:
                return self.ret(n)
            if self.short_write == self.nwrite:
                if n > 1:
                    self.proc.write(addr, data[:n // 2])
                return self.ret(n // 2)
            if not self.proc.write(addr, data):
                return self.ret(EIO)
            return self.ret(n)

    def go(self):
        self.fault = None
        for init in self.inits:
            self.mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
            self.mu.reg_write(UC_ARM64_REG_LR, STOP)
            try:
                self.mu.emu_start(init, STOP, count=400_000_000)
            except UcError as e:
                self.fault = str(e)
                self.bad.append("fault: %s" % e)
        return self

    @property
    def text(self):
        return self.result.decode(errors="replace")


def outcome(text):
    for key, tag in (
        ("UNDO INCOMPLETE", "undo incomplete"),
        ("NOT DONE: a step failed", "rolled back"),
        ("NOTHING TO DO", "nothing to do"),
        ("DONE: every site holds", "done"),
        ("verdict: READY", "ready"),
        ("verdict: APPLIED", "applied"),
        ("verdict: NOT READY", "not ready"),
    ):
        if key in text:
            return tag
    if "nothing is written" in text:
        return "nothing written"
    return "?"


def run_elf_suite(design, libs, mpr_bytes, maps_text=None):
    if maps_text is None:
        has_loads = len(mpr_bytes) > 0x100000 and mpr_bytes[:4] == b"\x7fELF" and any(s[0] == 1 for s in seg_info(mpr_bytes))
        maps_text = build_maps_text(mpr_bytes) if has_loads else DEFAULT_MAPS
    fails, n = [], [0]

    def check(cond, text):
        n[0] += 1
        print(("PASS  " if cond else "FAIL  ") + text)
        if not cond:
            fails.append(text)

    import fx3_run

    def runner_outcome(step_key, res_bytes):
        prev = fx3_run.WHICH
        try:
            fx3_run.WHICH = step_key
            return fx3_run.write_result(res_bytes)
        finally:
            fx3_run.WHICH = prev

    template = MprProcess(mpr_bytes, maps_text)
    BASE = template.base
    code_sites = [(int(s["va"], 16), bytes.fromhex(s["stock"]), bytes.fromhex(s["new"])) for s in design["sites"]]
    data_sites = [(int(s["va"], 16), bytes.fromhex(s["stock"]), bytes.fromhex(s["new"])) for s in design["data_sites"]]
    all_sites = code_sites + data_sites
    g_va, g_len = int(design["guard"]["va"], 16), design["guard"]["len"]
    dguards = [(int(dg["va"], 16), dg["len"]) for dg in design["data_guards"]]

    def fresh():
        return template.clone()

    def run(level, proc, **kw):
        return Run(libs[level], proc, **kw).go()

    def memory_is(proc, applied_vas):
        want = {}
        for pa in proc.written:
            want[pa] = bytearray(fresh().page(pa))
        for va, old, new in all_sites:
            if va in applied_vas:
                a = BASE + va
                pa = a & ~(PAGE - 1)
                want.setdefault(pa, bytearray(fresh().page(pa)))[a - pa:a - pa + len(new)] = new
        for pa in set(proc.written) | set(want):
            ref = want.get(pa, bytearray(fresh().page(pa)))
            if bytes(proc.page(pa)) != bytes(ref):
                return False
        return True

    ALL_VA = {va for va, _, _ in all_sites}

    # 1. check (36) on stock
    p = fresh()
    r = run(36, p)
    f36 = runner_outcome("c36", r.result)
    check(
        r.fault is None and not r.bad and outcome(r.text) == "ready" and not r.writes and not p.written
        and f36["header_ok"] and f36["complete"] and f36["s3"]["outcome"] == "CHECK READY",
        "check (c36) on stock: READY, no writes, only kit syscalls, fx3_run CHECK READY",
    )
    check(getattr(r, "opened_mem_flags", None) == 0, "check opens /proc/self/mem read-only")

    # 2. apply (37) on stock
    p = fresh()
    r = run(37, p)
    f37 = runner_outcome("c37", r.result)
    check(
        r.fault is None and not r.bad and outcome(r.text) == "done"
        and f37["header_ok"] and f37["complete"] and f37["s3"]["outcome"] == "DONE",
        "apply (c37) on stock: DONE, fx3_run DONE",
    )
    check(r.opened_mem_flags == O_RDWR, "apply opens /proc/self/mem read-write")
    check(
        len(r.writes) == len(all_sites)
        and all(w[0] - BASE == s[0] and w[2] == s[2] and w[1] == len(s[2]) for w, s in zip(r.writes, all_sites)),
        "apply writes all 10 sites (2 code 4B, then 8 data 1B) in order",
    )
    check(memory_is(p, ALL_VA), "after apply every written page equals stock plus only the 10 sites")

    # 3. check (36) on applied + idempotent re-apply
    r = run(36, p)
    f36a = runner_outcome("c36", r.result)
    check(outcome(r.text) == "applied" and not r.writes and f36a["s3"]["outcome"] == "CHECK APPLIED",
          "check (c36) on applied: APPLIED, no writes, fx3_run CHECK APPLIED")
    r = run(37, p)
    f37a = runner_outcome("c37", r.result)
    check(outcome(r.text) == "nothing to do" and not r.writes and f37a["s3"]["outcome"] == "NOTHING TO DO",
          "apply (c37) again: NOTHING TO DO")

    # 4. put back (38) + idempotent re-putback
    r = run(38, p)
    f38 = runner_outcome("c38", r.result)
    check(
        r.fault is None and not r.bad and outcome(r.text) == "done"
        and f38["header_ok"] and f38["complete"] and f38["s3"]["outcome"] == "DONE"
        and len(r.writes) == len(all_sites)
        and [w[0] - BASE for w in r.writes] == [s[0] for s in reversed(all_sites)],
        "put back (c38): DONE, all 10 sites written in reverse order (data first, then code)",
    )
    check(memory_is(p, set()), "after put back every written page equals stock")
    r = run(38, p)
    check(outcome(r.text) == "nothing to do" and not r.writes, "put back (c38) again: NOTHING TO DO")

    # 5. every single non-site byte in ELF header, code guard, and both data guards refused (both c37 and c38)
    site_bytes = {va + k for va, _, new in all_sites for k in range(len(new))}
    bad_list = []
    guard_runs = 0
    guard_ranges = [("ELF header", 0, 64), ("code guard", g_va, g_len)] + [
        (f"data guard {idx}", dva, dlen) for idx, (dva, dlen) in enumerate(dguards)
    ]
    for what, base_off, ln in guard_ranges:
        for k in range(ln):
            off = base_off + k
            if off in site_bytes:
                continue
            p_mut = fresh()
            a = BASE + off
            cur = p_mut.read(a, 1)
            p_mut.write(a, bytes([cur[0] ^ 0x10]))
            before = {pa: bytes(p_mut.page(pa)) for pa in p_mut.written}
            for lvl in (37, 38):
                r_mut = run(lvl, p_mut)
                guard_runs += 1
                if not (
                    r_mut.fault is None
                    and not r_mut.bad
                    and not r_mut.writes
                    and "nothing is written" in r_mut.text
                    and before == {pa: bytes(p_mut.page(pa)) for pa in p_mut.written}
                ):
                    bad_list.append((what, hex(off), lvl))
    check(
        not bad_list,
        f"apply and put back refuse when ANY 1 byte of ELF header, code guard, or data guards differs ({guard_runs} runs): {bad_list[:3]}",
    )

    # 6. FX3A 2.02 ELF header mismatch refusal
    p_fx3a = fresh()
    p_fx3a.write(BASE + 0x28, struct.pack("<Q", 0x35B000))
    r36_fx3a = run(36, p_fx3a)
    r37_fx3a = run(37, p_fx3a)
    check(
        outcome(r36_fx3a.text) == "not ready" and not r37_fx3a.writes and "nothing is written" in r37_fx3a.text,
        "FX3A 2.02 different libmpr.so ELF header -> c36 NOT READY and c37 refuses with 0 writes",
    )

    # 7. full-bypass cardspeed conflict check (0x103dc8 or 0x103e68 already NOPed)
    for cs_va in (0x103DC8, 0x103E68):
        p_cs = fresh()
        p_cs.write(BASE + cs_va, bytes.fromhex("1f2003d5"))
        r36 = run(36, p_cs)
        r37 = run(37, p_cs)
        check(
            outcome(r36.text) == "not ready" and not r37.writes and "nothing is written" in r37.text,
            f"full-bypass cardspeed site {cs_va:#x} NOPed -> c36 NOT READY and c37 refuses with 0 writes",
        )

    # 8. corrupted site refusal for all 10 sites
    for k, (va, old, new) in enumerate(all_sites):
        p_bad = fresh()
        p_bad.write(BASE + va, b"\xff" * len(new))
        r37 = run(37, p_bad)
        r38 = run(38, p_bad)
        check(not r37.writes and not r38.writes and "holds neither" in r37.text,
              f"site {k} ({va:#x}) holding unexpected bytes: apply & put back write nothing")

    # 9. write failures (fail_write, unseen_write, short_write) for every single write x apply & put back
    rb_ok = True
    for mode in ("fail_write", "unseen_write", "short_write"):
        for k in range(1, len(all_sites) + 1):
            p_rb = fresh()
            r_rb = run(37, p_rb, **{mode: k})
            frb = runner_outcome("c37", r_rb.result)
            if not (r_rb.fault is None and not r_rb.bad and outcome(r_rb.text) == "rolled back"
                    and frb["s3"]["outcome"] == "NOT DONE (everything put back)" and memory_is(p_rb, set())):
                rb_ok = False
                print(f"   apply {mode} at write {k} -> {outcome(r_rb.text)}")
            p_rb = fresh()
            run(37, p_rb)
            r_rb = run(38, p_rb, **{mode: k})
            frb = runner_outcome("c38", r_rb.result)
            if not (r_rb.fault is None and not r_rb.bad and outcome(r_rb.text) == "rolled back"
                    and frb["s3"]["outcome"] == "NOT DONE (everything put back)" and memory_is(p_rb, ALL_VA)):
                rb_ok = False
                print(f"   put back {mode} at write {k} -> {outcome(r_rb.text)}")
    check(rb_ok, "write failures (fail/unseen/short x 10 writes x apply & put back = 60 runs) all roll back cleanly")

    # 10. partial states for all 10 sites
    part_ok = True
    for va, old, new in all_sites:
        p_pt = fresh()
        p_pt.write(BASE + va, new)
        if outcome(run(36, p_pt).text) != "not ready":
            part_ok = False
        if outcome(run(37, p_pt).text) != "done" or not memory_is(p_pt, ALL_VA):
            part_ok = False
        p_pt = fresh()
        p_pt.write(BASE + va, new)
        if outcome(run(38, p_pt).text) != "done" or not memory_is(p_pt, set()):
            part_ok = False
    check(part_ok, "partial states across all 10 sites: c36 -> NOT READY, c37 completes, c38 restores stock")

    # 11. environment refusals
    p_env = fresh()
    r_env = run(37, p_env, fail_mem_open=True)
    fenv = runner_outcome("c37", r_env.result)
    check(not r_env.writes and not r_env.bad and fenv["s3"]["outcome"] == "NOTHING WRITTEN",
          "/proc/self/mem cannot be opened: nothing written")
    no_lib = "\n".join(l for l in maps_text.splitlines() if "libmpr.so" not in l) + "\n"
    r_env = run(37, fresh(), maps_override=no_lib)
    check(not r_env.writes and "not mapped" in r_env.text, "libmpr.so missing from maps: nothing written")
    moved_rx = "\n".join(l.replace(" 00000000 ", " 00001000 ", 1) if "libmpr.so" in l and " r-xp " in l else l for l in maps_text.splitlines()) + "\n"
    r_env = run(37, fresh(), maps_override=moved_rx)
    check(not r_env.writes, "libmpr.so text mapped at wrong file offset: nothing written")
    moved_rw = "\n".join(l.replace(" 002e2000 ", " 002e3000 ", 1) if "libmpr.so" in l and " rw-p " in l else l for l in maps_text.splitlines()) + "\n"
    r_env = run(37, fresh(), maps_override=moved_rw)
    check(not r_env.writes, "libmpr.so data mapped at wrong file offset: nothing written")
    no_rw = "\n".join(l for l in maps_text.splitlines() if not ("libmpr.so" in l and " rw-p " in l)) + "\n"
    r_env = run(37, fresh(), maps_override=no_rw)
    check(not r_env.writes, "libmpr.so data mapping missing: nothing written")
    r_env = run(37, fresh(), result_exists=True)
    check(not r_env.writes and not r_env.text, "result file already exists: library does nothing at all")

    return n[0], fails, p


def verify_applied_process_in_unicorn(mpr_path, libs):
    """Apply c37 in MprProcess, extract the exact modified libmpr.so bytes from MprProcess pages,
    execute RateCheck::GetMediaTransferRateInh in Unicorn, then put back with c38 and verify stock restored."""
    from elftools.elf.elffile import ELFFile
    import build_cardspeed400_fx3 as B

    raw = bytearray(mpr_path.read_bytes())
    elf = ELFFile(mpr_path.open("rb"))
    maps_text = build_maps_text(bytes(raw))

    proc = MprProcess(bytes(raw), maps_text)
    r37 = Run(libs[37], proc).go()
    assert outcome(r37.text) == "done"

    patched_raw = bytearray(raw)
    for region_lo, region_hi, perms, foff, path in proc.regions:
        if not path.endswith("/libmpr.so"):
            continue
        for pa in range(region_lo, region_hi, PAGE):
            if pa in proc.pages:
                fo = foff + (pa - region_lo)
                chunk = bytes(proc.pages[pa])
                take = min(len(chunk), len(patched_raw) - fo)
                if take > 0:
                    patched_raw[fo:fo + take] = chunk[:take]

    mu_p, img_p, fsys_p, mc_p = B.load_libmpr_into_unicorn(bytes(patched_raw), elf, patched=False)
    checks = [
        # (card_rate, card_type, cap, codec, vq, fps, dual, snq_fps, expected_inh)
        (240, 3, 0, 0, 46, 9, 0, 6, 0),       # V30 + XAVC S 4K 120p 280M -> ALLOWED
        (240, 3, 0, 5, 46, 9, 0, 6, 0),       # V30 + XAVC HS 4K 120p 280M -> ALLOWED
        (240, 3, 0, 10, 51, 7, 0, 6, 0),      # V30 + XAVC S-I HD 60p 222M -> ALLOWED
        (240, 3, 0, 9, 15, 1, 0, 6, 0),       # V30 + XAVC S-I 4K 24p 240M -> ALLOWED
        (240, 3, 0, 9, 20, 2, 0, 6, 0),       # V30 + XAVC S-I 4K 25p 250M -> ALLOWED
        (240, 3, 0, 9, 16, 3, 0, 6, 0),       # V30 + XAVC S-I 4K 30p 300M -> ALLOWED
        (480, 4, 0, 9, 16, 3, 0, 6, 0),       # V60 + XAVC S-I 4K 30p 300M -> ALLOWED
        (80, 3, 0, 9, 15, 1, 0, 6, 0x2000),   # Class 10 + XAVC S-I 4K 24p 240M -> BLOCKED
        (240, 3, 0, 9, 19, 5, 0, 6, 0x4000),  # V30 + XAVC S-I 4K 50p 500M -> BLOCKED
        (480, 4, 0, 9, 19, 5, 0, 6, 0x4000),  # V60 + XAVC S-I 4K 50p 500M -> BLOCKED
        (480, 4, 0, 9, 17, 7, 0, 6, 0x4000),  # V60 + XAVC S-I 4K 60p 600M -> BLOCKED
        (480, 4, 1, 9, 15, 1, 0, 120, 0x8000),  # V60 + S&Q 4K 120p S-I (1200M) -> BLOCKED
        (720, 4, 0, 9, 17, 7, 0, 6, 0),       # V90 + XAVC S-I 4K 60p 600M -> ALLOWED
    ]
    for crate, ctype, cap, codec, vq, fps, dual, snq_fps, want in checks:
        got, _ = B.eval_rate_check(mu_p, img_p, fsys_p, mc_p, crate, ctype, cap, codec, vq, fps, dual, snq_fps)
        assert got == want, f"c37-applied libmpr.so (rate={crate}, codec={codec}, vq={vq}): got {got:#x}, want {want:#x}"

    r38 = Run(libs[38], proc).go()
    assert outcome(r38.text) == "done"
    restored_raw = bytearray(raw)
    for region_lo, region_hi, perms, foff, path in proc.regions:
        if not path.endswith("/libmpr.so"):
            continue
        for pa in range(region_lo, region_hi, PAGE):
            if pa in proc.pages:
                fo = foff + (pa - region_lo)
                chunk = bytes(proc.pages[pa])
                take = min(len(chunk), len(restored_raw) - fo)
                if take > 0:
                    restored_raw[fo:fo + take] = chunk[:take]
    assert bytes(restored_raw) == bytes(raw), "c38 did not restore exact stock libmpr.so bytes"
    mu_r, img_r, fsys_r, mc_r = B.load_libmpr_into_unicorn(bytes(restored_raw), elf, patched=False)
    for vq, fps in ((15, 1), (16, 3), (20, 2)):
        got, _ = B.eval_rate_check(mu_r, img_r, fsys_r, mc_r, 480, 4, 0, 9, vq, fps, 0, 6)
        assert got == 0x4000, f"restored stock vq={vq} on V60: got {got:#x}, want 0x4000"
    print(f"PASS  c37-applied and c38-restored libmpr.so verified end-to-end in Unicorn ({len(checks)} functional cases + exact byte restore)")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) < 4:
        raise SystemExit("usage: emu_cs400_fx3.py DESIGN_JSON LIB36 LIB37 LIB38 [LIBMPR_SO]")
    design = json.loads(Path(args[0]).read_text(encoding="utf8"))
    libs = {36: args[1], 37: args[2], 38: args[3]}
    mpr_path = Path(args[4]) if len(args) >= 5 else None
    mpr_bytes = mpr_path.read_bytes() if mpr_path else sparse_libmpr_from_design(design)
    n_checks, fails, _ = run_elf_suite(design, libs, mpr_bytes)
    print(f"{design['design']}: {n_checks} ELF checks, {len(fails)} failed")
    if fails:
        raise SystemExit(1)
    if mpr_path:
        verify_applied_process_in_unicorn(mpr_path, libs)
    print(f"{design['design']}: all checks passed (OFFLINE-EMULATED ONLY)")


if __name__ == "__main__":
    main()

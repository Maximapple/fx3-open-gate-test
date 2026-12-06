/*
 * fx3cardspeed400: tiered V30/V60 safe card-speed cap step for FX3 firmware 7.02
 * (design cardspeed400_fx3_v1). OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
 *
 * Targets FX3 7.02 libmpr.so (FX3A 2.02 has a different libmpr.so ELF header and is cleanly
 * refused by the ELF-header guard with zero memory writes).
 *
 * Allows <= 400 Mbps profiles (XAVC HS/S 4K up to 280M/300M, XAVC S-I HD 89M-222M,
 * XAVC S-I 4K 24p/25p/30p 240M-300M) on V30 and V60 cards while leaving >= 500 Mbps
 * profiles (XAVC S-I 4K 50p 500M / 60p 600M, S&Q 4K 120p 1000M-1200M, dual-slot)
 * blocked by the camera's own speed check.
 *
 *   level 36  READ-ONLY check (code guard + ELF header + data guards + 2 code sites + 8 data sites)
 *   level 37  APPLY (code sites first, then data table sites; each write read back; rollback on error)
 *   level 38  PUT BACK (data table sites first, then code sites; each write read back; rollback on error)
 *
 * Volatile RAM only via /proc/self/mem (pread64 / pwrite64); cold boot restores stock.
 * Build: build.sh or helper_fx3/build_fx3_write.sh (AArch64, freestanding, no libc). -DLEVEL=36|37|38.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
#include "expected_cardspeed400_fx3_v1.h"

#ifndef LEVEL
#define LEVEL 36
#endif
#if LEVEL != 36 && LEVEL != 37 && LEVEL != 38
#error "LEVEL must be 36, 37 or 38"
#endif

#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP (64 * 1024)
#define MAPS_CAP (384 * 1024)
#define N_CODE (sizeof cs_sites / sizeof cs_sites[0])
#define N_DGUARD (sizeof cs_dguards / sizeof cs_dguards[0])
#define N_DATA (sizeof cs_dsites / sizeof cs_dsites[0])
#define N_TOTAL (N_CODE + N_DATA)
#define STR_(x) #x
#define STR(x) STR_(x)

/* ------------------------------------------------------------------ AArch64 Linux syscalls */
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_geteuid 175

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

#define AT_FDCWD (-100)
#define F_RDONLY 0
#define F_RDWR 2
#define F_NEW (1 | 0x40 | 0x80) /* O_WRONLY | O_CREAT | O_EXCL */
static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

/* ------------------------------------------------------------------ output helpers */
static int out_fd = -1;
static u64 out_total;

static u64 slen(const char *s)
{
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void put(const void *b, u64 n)
{
    if (out_fd < 0 || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) break;
        p += w;
        n -= (u64)w;
        out_total += (u64)w;
    }
}

static void puts_(const char *s) { put(s, slen(s)); }

static void puthex(const u8 *b, u64 n)
{
    static const char hx[] = "0123456789abcdef";
    char buf[64];
    u64 i = 0;
    while (i < n) {
        u64 take = n - i;
        if (take > 32) take = 32;
        for (u64 k = 0; k < take; k++) {
            buf[2 * k] = hx[b[i + k] >> 4];
            buf[2 * k + 1] = hx[b[i + k] & 15];
        }
        put(buf, 2 * take);
        i += take;
    }
}

static void putaddr(u64 v)
{
    u8 be[8];
    int k = 0;
    for (int i = 0; i < 8; i++) be[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !be[k]) k++;
    puts_("0x");
    puthex(be + k, (u64)(8 - k));
}

static void putnum(i64 v)
{
    char buf[24];
    int i = 0;
    u64 u = v < 0 ? (u64)(-v) : (u64)v;
    if (v < 0) puts_("-");
    do {
        buf[i++] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    while (i) put(&buf[--i], 1);
}

static int same(const u8 *a, const u8 *b, u64 n)
{
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

/* ------------------------------------------------------------------ /proc/self/mem */
static int pm = -1;

__attribute__((noinline)) static int mem_get(u64 addr, u8 *out, u64 n)
{
    return pm >= 0 && sc(NR_pread64, pm, (i64)out, (i64)n, (i64)addr, 0, 0) == (i64)n;
}

#if LEVEL != 36
__attribute__((noinline)) static int mem_put(u64 addr, const u8 *bytes, u64 n)
{
    return pm >= 0 && sc(NR_pwrite64, pm, (i64)bytes, (i64)n, (i64)addr, 0, 0) == (i64)n;
}
#endif

/* ------------------------------------------------------------------ /proc/self/maps */
static char maps[MAPS_CAP];
static u64 maps_len;

static u64 read_maps(void)
{
    i64 fd = sys_open("/proc/self/maps", F_RDONLY, 0);
    u64 got = 0;
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, maps + got, sizeof maps - 1 - got);
        if (r <= 0) break;
        got += (u64)r;
        if (got >= sizeof maps - 1) break;
    }
    sys_close((int)fd);
    maps[got] = 0;
    return got;
}

static u64 hexval(const char **p)
{
    u64 v = 0;
    for (;; (*p)++) {
        char c = **p;
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else break;
        v = (v << 4) | (u64)d;
    }
    return v;
}

static int ends_with(const char *s, u64 n, const char *suffix)
{
    u64 m = slen(suffix);
    return n >= m && same((const u8 *)s + n - m, (const u8 *)suffix, m);
}

/* mode 0: load base of `name` (file offset 0).
 * mode 1: 1 if [addr, addr + len) lies in an r-x mapping of `name` at file offset `foff`.
 * mode 2: 1 if [addr, addr + len) lies in a readable mapping of `name` at file offset `foff`. */
static u64 maps_scan(const char *name, int mode, u64 addr, u64 len, u64 foff)
{
    const char *p = maps, *end = maps + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        if (!ends_with(line, n, name)) continue;
        u64 lo = hexval(&q);
        if (*q != '-') continue;
        q++;
        u64 hi = hexval(&q);
        if (*q != ' ' || hi <= lo) continue;
        q++;
        char r = q[0], x = q[2];
        q += 4;
        if (*q != ' ') continue;
        q++;
        u64 fo = hexval(&q);
        if (mode == 0) {
            if (fo == 0) return lo;
            continue;
        }
        if (r != 'r') continue;
        if (mode == 1 && x != 'x') continue;
        if (addr >= lo && addr < hi && len <= hi - addr && fo + (addr - lo) == foff) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ guards & judgement */
static u64 mpr_base;
static u8 guard_now[CS_GUARD_LEN];
static u8 dguard_now[N_DGUARD][128];

static int in_code_site(u64 va)
{
    for (u64 s = 0; s < N_CODE; s++) {
        if (va >= cs_sites[s].va && va < cs_sites[s].va + 4) return 1;
    }
    return 0;
}

static int in_data_site(u64 va)
{
    for (u64 s = 0; s < N_DATA; s++) {
        if (va == cs_dsites[s].va) return 1;
    }
    return 0;
}

static int guards_ok(void)
{
    u8 elf[64];
    if (!mpr_base) {
        puts_("!! libmpr.so is not mapped in this process\n");
        return 0;
    }
    if (!maps_scan("/libmpr.so", 1, mpr_base + CS_GUARD_VA, CS_GUARD_LEN, CS_GUARD_VA)) {
        puts_("!! the check is not in an executable mapping of libmpr.so at its file offset\n");
        return 0;
    }
    if (!mem_get(mpr_base, elf, 64) || !same(elf, cs_elf, 64)) {
        puts_("!! libmpr.so's ELF header is not the 7.02 file's\n");
        return 0;
    }
    if (!mem_get(mpr_base + CS_GUARD_VA, guard_now, CS_GUARD_LEN)) {
        puts_("!! the code check range cannot be read\n");
        return 0;
    }
    for (u32 k = 0; k < CS_GUARD_LEN; k++) {
        if (in_code_site(CS_GUARD_VA + k)) continue;
        if (guard_now[k] != cs_guard[k]) {
            puts_("!! libmpr.so differs from the 7.02 file at ");
            putaddr(CS_GUARD_VA + k);
            puts_(": the check is not stock/compatible\n");
            return 0;
        }
    }
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (dg->len > sizeof dguard_now[0]) {
            puts_("!! internal data guard size overflow\n");
            return 0;
        }
        if (!maps_scan("/libmpr.so", 2, mpr_base + dg->va, dg->len, dg->foff)) {
            puts_("!! data table ");
            putaddr(dg->va);
            puts_(" is not in a readable mapping of libmpr.so at its file offset\n");
            return 0;
        }
        if (!mem_get(mpr_base + dg->va, dguard_now[g], dg->len)) {
            puts_("!! data table ");
            putaddr(dg->va);
            puts_(" cannot be read\n");
            return 0;
        }
        for (u32 k = 0; k < dg->len; k++) {
            if (in_data_site(dg->va + k)) continue;
            if (dguard_now[g][k] != dg->stock[k]) {
                puts_("!! libmpr.so data table differs from 7.02 at ");
                putaddr(dg->va + k);
                puts_("\n");
                return 0;
            }
        }
    }
    return 1;
}

static int judge_code(u64 s)
{
    const u8 *got = guard_now + (cs_sites[s].va - CS_GUARD_VA);
    if (same(got, cs_sites[s].stock, 4)) return 0;
    if (same(got, cs_sites[s].changed, 4)) return 1;
    return 2;
}

static int judge_data(u64 s)
{
    u64 va = cs_dsites[s].va;
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (va >= dg->va && va < dg->va + dg->len) {
            u8 b = dguard_now[g][va - dg->va];
            if (b == cs_dsites[s].stock) return 0;
            if (b == cs_dsites[s].changed) return 1;
            return 2;
        }
    }
    return 2;
}

static void report_code(u64 s, int j)
{
    const u8 *got = guard_now + (cs_sites[s].va - CS_GUARD_VA);
    puts_("  code site ");
    putaddr(cs_sites[s].va);
    puts_("  ");
    puthex(got, 4);
    puts_(j == 0 ? "  STOCK\n" : j == 1 ? "  TARGET\n" : "  OTHER\n");
}

static void report_data(u64 s, int j)
{
    u8 b = 0;
    u64 va = cs_dsites[s].va;
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (va >= dg->va && va < dg->va + dg->len) b = dguard_now[g][va - dg->va];
    }
    puts_("  data site ");
    putaddr(va);
    puts_("  ");
    puthex(&b, 1);
    puts_(j == 0 ? "  STOCK\n" : j == 1 ? "  TARGET\n" : "  OTHER\n");
}

/* ------------------------------------------------------------------ level 36: read-only check */
#if LEVEL == 36
static void level36(void)
{
    int n_stock = 0, n_target = 0, n_other = 0;
    int ok;
    puts_("== level 36: read-only check of " CS_DESIGN "\n");
    puts_("libmpr.so load base ");
    putaddr(mpr_base);
    puts_("\n");
    ok = guards_ok();
    if (ok) {
        for (u64 s = 0; s < N_CODE; s++) {
            int j = judge_code(s);
            report_code(s, j);
            if (j == 0) n_stock++;
            else if (j == 1) n_target++;
            else n_other++;
        }
        for (u64 s = 0; s < N_DATA; s++) {
            int j = judge_data(s);
            report_data(s, j);
            if (j == 0) n_stock++;
            else if (j == 1) n_target++;
            else n_other++;
        }
    }
    puts_("summary: stock ");
    putnum(n_stock);
    puts_(", target ");
    putnum(n_target);
    puts_(", other ");
    putnum(n_other);
    puts_("\n");
    if (ok && !n_other && !n_target) {
        puts_("== level 36 verdict: READY: all guards match 7.02 and all sites hold stock bytes\n");
    } else if (ok && !n_other && !n_stock) {
        puts_("== level 36 verdict: APPLIED: all guards match 7.02 and all sites hold target bytes (<= 400M cap)\n");
    } else {
        puts_("== level 36 verdict: NOT READY: see the lines above\n");
    }
}
#endif

/* ------------------------------------------------------------------ levels 37 and 38: apply, put back */
#if LEVEL == 37 || LEVEL == 38
#define FROM (LEVEL == 37 ? 0 : 1)
#define TO (LEVEL == 37 ? 1 : 0)
#define VERB (LEVEL == 37 ? "apply" : "put back")

/* Logical write order: indices 0..N_CODE-1 are code sites, N_CODE..N_TOTAL-1 are data sites.
 * Apply writes 0..N_TOTAL-1 (code first, then data); put back writes N_TOTAL-1..0 (data first, then code). */
static u8 todo[N_TOTAL]; /* 0 leave, 1 to write, 2 touched by this run */

static int write_entry(u64 idx, int which)
{
    if (idx < N_CODE) {
        const u8 *w = which ? cs_sites[idx].changed : cs_sites[idx].stock;
        u8 got[4];
        u64 at = mpr_base + cs_sites[idx].va;
        return mem_put(at, w, 4) && mem_get(at, got, 4) && same(got, w, 4);
    } else {
        u64 d = idx - N_CODE;
        u8 w = which ? cs_dsites[d].changed : cs_dsites[d].stock;
        u8 got = 0;
        u64 at = mpr_base + cs_dsites[d].va;
        return mem_put(at, &w, 1) && mem_get(at, &got, 1) && got == w;
    }
}

static u64 entry_va(u64 idx)
{
    return idx < N_CODE ? cs_sites[idx].va : cs_dsites[idx - N_CODE].va;
}

static void level_write(void)
{
    u32 n_todo = 0;
    int failed = 0, undo_bad = 0;
    puts_("== level " STR(LEVEL) ": ");
    puts_(VERB);
    puts_(" the sites of " CS_DESIGN "\n");
    puts_("libmpr.so load base ");
    putaddr(mpr_base);
    puts_("\n");
    if (!guards_ok()) {
        puts_("!! nothing is written\n");
        return;
    }
    for (u64 s = 0; s < N_CODE; s++) {
        int j = judge_code(s);
        todo[s] = 0;
        report_code(s, j);
        if (j == 2) {
            puts_("!! code site ");
            putaddr(cs_sites[s].va);
            puts_(" holds neither instruction; nothing is written\n");
            return;
        }
        if (j == FROM) {
            todo[s] = 1;
            n_todo++;
        }
    }
    for (u64 s = 0; s < N_DATA; s++) {
        u64 idx = N_CODE + s;
        int j = judge_data(s);
        todo[idx] = 0;
        report_data(s, j);
        if (j == 2) {
            puts_("!! data site ");
            putaddr(cs_dsites[s].va);
            puts_(" holds neither byte; nothing is written\n");
            return;
        }
        if (j == FROM) {
            todo[idx] = 1;
            n_todo++;
        }
    }
    puts_("checks passed: all guards match 7.02 and every site holds one of the two values\n");
    if (!n_todo) {
        puts_("NOTHING TO DO: every site already holds the target bytes (");
        puts_(VERB);
        puts_(")\n");
        return;
    }
    for (u64 k = 0; k < N_TOTAL && !failed; k++) {
        u64 idx = LEVEL == 37 ? k : N_TOTAL - 1 - k;
        if (todo[idx] != 1) continue;
        todo[idx] = 2;
        if (write_entry(idx, TO)) {
            puts_("site ");
            putaddr(entry_va(idx));
            puts_(": written and read back\n");
        } else {
            puts_("!! site ");
            putaddr(entry_va(idx));
            puts_(": the write through /proc/self/mem failed or is not seen\n");
            failed = 1;
        }
    }
    if (!failed) {
        puts_("DONE: every site holds the target bytes (");
        puts_(VERB);
        puts_(")\n");
        return;
    }
    for (u64 k = 0; k < N_TOTAL; k++) {
        u64 idx = LEVEL == 37 ? N_TOTAL - 1 - k : k;
        if (todo[idx] != 2) continue;
        if (write_entry(idx, FROM)) {
            puts_("undo site ");
            putaddr(entry_va(idx));
            puts_(": put back\n");
        } else {
            puts_("!! undo site ");
            putaddr(entry_va(idx));
            puts_(": NOT put back\n");
            undo_bad = 1;
        }
    }
    puts_(undo_bad ? "UNDO INCOMPLETE: the camera's memory may be partly changed; cold boot the camera before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
}
#endif

/* ------------------------------------------------------------------ entrypoint */
static void run(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level ");
    putnum(LEVEL);
    puts_("\neuid ");
    putnum(sys_geteuid());
    puts_("\n");
    puts_("fx3cardspeed400 " CS_DESIGN " for FX3 7.02, level " STR(LEVEL));
    puts_(LEVEL == 36 ? ": read-only check\n" : LEVEL == 37 ? ": apply\n" : ": put back\n");
    maps_len = read_maps();
    if (!maps_len) puts_("!! /proc/self/maps cannot be read\n");
    mpr_base = maps_scan("/libmpr.so", 0, 0, 0, 0);
    i64 m = sys_open("/proc/self/mem", LEVEL == 36 ? F_RDONLY : F_RDWR, 0);
    if (m < 0) {
        puts_("!! /proc/self/mem open failed ");
        putnum(m);
        puts_("; nothing is written\n");
    } else {
        pm = (int)m;
#if LEVEL == 36
        level36();
#else
        level_write();
#endif
        sys_close(pm);
        pm = -1;
    }
    puts_("== done\n");
    sys_close((int)fd);
    out_fd = -1;
}

__attribute__((constructor)) static void fx3cardspeed400_ctor(void) { run(); }

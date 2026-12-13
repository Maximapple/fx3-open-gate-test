/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 PB_H (levels 36/37/38) helper for RAM-only appFw.so patches.
 * Follows the exact output protocol parsed by ct6_level1_run.py (levels 36/37/38)
 * with zero external shared-library dependencies (NEEDED=[]).
 *
 * Level 36: read-only check (all guards and sites in appFw.so; /proc/self/mem O_RDONLY)
 * Level 37: ordered apply (seg0 -> data; full rollback in reverse on failure)
 * Level 38: ordered put back (data -> seg0 in reverse; full rollback on failure)
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 */
#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#ifndef LEVEL
#error "Define LEVEL=36, 37, or 38"
#endif
#ifndef PB_H
#error "Define PB_H header path"
#endif
#ifndef PB_BUILD_ID
#define PB_BUILD_ID "00000000000000000000000000000000"
#endif

struct pb_site  { u32 off; u8 len, kind; u8 stock[16], changed[16]; };
struct pb_ptr   { u32 va, foff, old_target, new_off; };
struct pb_treev { u32 va; int key, old, new; };

#include PB_H

#ifndef PB_MAX
#define PB_MAX 128
#endif

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_pread64  67
#define NR_pwrite64 68
#define NR_geteuid  175
#define NR_munmap   215
#define NR_mmap     222

#define F_RDONLY 0
#define F_RDWR   2
#define F_NEW    (1 | 0x40 | 0x80)

#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP   (256 * 1024)

#define RC_STR_(x) #x
#define RC_STR(x) RC_STR_(x)

enum { PB_STOCK = 0, PB_TARGET = 1, PB_OTHER = 2, PB_UNREAD = 3 };

#if LEVEL == 36
#define PB_VERB "check (read-only)"
#elif LEVEL == 37
#define PB_VERB "apply"
#elif LEVEL == 38
#define PB_VERB "put back"
#else
#error "LEVEL must be 36, 37, or 38"
#endif

static i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5)
{
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, -100, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n)            { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n)     { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd)                           { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void)                           { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

static int out_fd = -1;
static u64 out_total;

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

static void put_raw(const void *b, u64 n)
{
    if (out_fd < 0 || !n || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = (const u8 *)b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) { out_fd = -1; return; }
        p += w;
        n -= (u64)w;
        out_total += (u64)w;
    }
}

static void puts_(const char *s) { put_raw(s, slen(s)); }

static void putnum(i64 v)
{
    char t[24];
    int i = 23, neg = v < 0;
    u64 u = neg ? (u64)(-(v + 1)) + 1ULL : (u64)v;
    t[i] = 0;
    do { t[--i] = (char)('0' + (u % 10)); u /= 10; } while (u);
    if (neg) t[--i] = '-';
    puts_(t + i);
}

static void puthex(const u8 *b, u64 n)
{
    static const char hx[] = "0123456789abcdef";
    char t[64];
    u64 k = 0;
    for (u64 i = 0; i < n; i++) {
        t[k++] = hx[b[i] >> 4];
        t[k++] = hx[b[i] & 15];
        if (k + 2 >= sizeof t) { put_raw(t, k); k = 0; }
    }
    if (k) put_raw(t, k);
}

static u64 pb_lo, pb_hi;
static i64 pb_pm = -1;
static u8 pb_got_s0[PB_MAX][16];

__attribute__((noinline)) static int pb_rd(u64 at, void *out, u64 n)
{
    return sc(NR_pread64, pb_pm, (i64)out, (i64)n, (i64)at, 0, 0) == (i64)n;
}

#if LEVEL != 36
__attribute__((noinline)) static int pb_wr(u64 at, const void *in, u64 n)
{
    return sc(NR_pwrite64, pb_pm, (i64)in, (i64)n, (i64)at, 0, 0) == (i64)n;
}
#endif

static void pb_x(u64 v)
{
    u8 be[8];
    int k = 0;
    for (int i = 0; i < 8; i++) be[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !be[k]) k++;
    puts_("0x");
    puthex(be + k, (u64)(8 - k));
}

static int pb_eq(const u8 *a, const u8 *b, u64 n)
{
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int pb_hex(const char **pp, u64 *out)
{
    const char *p = *pp;
    u64 v = 0;
    int n = 0;
    for (;; p++, n++) {
        char c = *p;
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else break;
        v = (v << 4) | d;
    }
    *pp = p;
    *out = v;
    return n;
}

static int pb_line(const char *s, u64 n, int want_base, u64 at, u64 len, u64 *lo, u64 *hi, u64 *foff, char *perms)
{
    static const volatile char want[] = "/" PB_LIB;
    u64 w = sizeof want - 1, a, b, off;
    const char *p = s;
    if (n < w) return 0;
    for (u64 k = 0; k < w; k++) if (s[n - w + k] != want[k]) return 0;
    if (!pb_hex(&p, &a) || *p++ != '-' || !pb_hex(&p, &b) || *p++ != ' ') return 0;
    for (int k = 0; k < 4; k++) { if (!*p) return 0; perms[k] = *p++; }
    perms[4] = 0;
    if (*p++ != ' ' || !pb_hex(&p, &off) || b <= a) return 0;
    if (want_base) {
        if (off != 0) return 0;
        *lo = a;
        *hi = b;
        return 1;
    }
    if (at < a || at >= b || len > b - at) return 0;
    *foff = off + (at - a);
    return 1;
}

__attribute__((noinline)) static int pb_maps(int want_base, u64 at, u64 len, u64 *lo, u64 *hi, u64 *foff, char *perms)
{
    static u8 buf[4096];
    static char line[512];
    u64 n = 0;
    int found = 0, over = 0;
    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, buf, sizeof buf);
        if (r <= 0) break;
        for (i64 i = 0; i < r; i++) {
            char c = (char)buf[i];
            if (c != '\n') { if (n + 1 < sizeof line) line[n++] = c; else over = 1; continue; }
            line[n] = 0;
            if (!over && !found && pb_line(line, n, want_base, at, len, lo, hi, foff, perms)) found = 1;
            n = 0;
            over = 0;
        }
    }
    sys_close((int)fd);
    return found;
}

static int pb_mapped(u64 va, u64 len, u64 foff_want)
{
    u64 lo, hi, foff = 0;
    char perms[8];
    return pb_maps(0, pb_lo + va, len, &lo, &hi, &foff, perms) && perms[0] == 'r' && foff == foff_want;
}

static int pb_site(const char *tag, const struct pb_site *e, int mapped, u8 *got)
{
    puts_("  "); puts_(tag); puts_(e->kind ? " site " : " guard ");
    pb_x(e->off); puts_(" "); putnum(e->len);
    if (!mapped) { puts_(" !! not in a readable mapping of " PB_LIB " at its file offset\n"); return PB_UNREAD; }
    if (e->len > 16 || !pb_rd(pb_lo + e->off, got, e->len)) { puts_(" !! not readable\n"); return PB_UNREAD; }
    int st = pb_eq(got, e->stock, e->len) ? PB_STOCK
           : e->kind && pb_eq(got, e->changed, e->len) ? PB_TARGET
           : PB_OTHER;
    puts_(st == PB_STOCK ? (e->kind ? " STOCK " : " SAME ")
          : st == PB_TARGET ? " TARGET "
          : e->kind ? " OTHER " : " DIFFERS ");
    puthex(got, e->len);
    puts_("\n");
    return st;
}

#if LEVEL != 36
__attribute__((noinline)) static int pb_put(const char *what, u64 shown, u64 at, const void *bytes, u64 n, int undo)
{
    static u8 back[16];
    int ok = n <= sizeof back && ((undo && pb_rd(at, back, n) && pb_eq(back, (const u8 *)bytes, n))
                                  || (pb_wr(at, bytes, n) && pb_rd(at, back, n) && pb_eq(back, (const u8 *)bytes, n)));
    if (!ok) puts_("!! ");
    if (undo) puts_("undo ");
    puts_(what); pb_x(shown);
    puts_(ok ? (undo ? ": put back\n" : ": written and read back\n")
             : (undo ? ": NOT put back\n" : ": the write through /proc/self/mem did not hold\n"));
    return ok;
}
#endif

static void pb_run(void)
{
    static u8 st_s0[PB_MAX], st_ds[PB_MAX], tmp[16];
    u64 n_s0 = PB_N_S0, n_ds = PB_N_DS;
    int bad = 0, n_stock = 0, n_target = 0;

    if (n_s0 > PB_MAX || n_ds > PB_MAX) {
        puts_("!! PB_MAX exceeded; nothing is written\n");
        return;
    }

    for (u64 i = 0; i < n_s0; i++) {
        const struct pb_site *e = &pb_s0[i];
        st_s0[i] = (u8)pb_site("seg0", e, e->off < pb_hi - pb_lo && e->len <= pb_hi - pb_lo - e->off, pb_got_s0[i]);
    }
    for (u64 i = 0; i < n_ds; i++)
        st_ds[i] = (u8)pb_site("data", &pb_ds[i], pb_mapped(pb_ds[i].off, pb_ds[i].len, pb_ds_foff[i]), tmp);

    for (u64 i = 0; i < n_s0; i++) {
        if (st_s0[i] >= PB_OTHER) bad = 1;
        else if (pb_s0[i].kind) { if (st_s0[i]) n_target++; else n_stock++; }
    }
    for (u64 i = 0; i < n_ds; i++) {
        if (st_ds[i] >= PB_OTHER) bad = 1;
        else if (pb_ds[i].kind) { if (st_ds[i]) n_target++; else n_stock++; }
    }

    puts_("sites: "); putnum(n_stock); puts_(" stock, "); putnum(n_target); puts_(" target");
    puts_(bad ? "; something is neither (see the lines above)\n" : "\n");

#if LEVEL == 36
    if (bad) puts_("== level 36 verdict: NOT READY: see the lines above\n");
    else if (!n_target) puts_("== level 36 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    else if (!n_stock) puts_("== level 36 verdict: APPLIED: every site holds the design's bytes\n");
    else puts_("== level 36 verdict: PARTLY APPLIED: some sites hold the stock bytes, some the design's\n");
#else
    if (bad) { puts_("!! refused: a guard or a site is not as it must be; nothing is written\n"); return; }
#if LEVEL == 37
    if (!n_stock) { puts_("NOTHING TO DO: every site already holds the target bytes (apply)\n"); return; }
#else
    if (!n_target) { puts_("NOTHING TO DO: every site already holds the target bytes (put back)\n"); return; }
#endif
    puts_("checks passed: every guard is as in the file, every site holds one of the two sets of bytes\n");
    static u8 done_s0[PB_MAX], done_ds[PB_MAX];
    int failed = 0;
#if LEVEL == 37
    for (u64 i = 0; i < n_s0 && !failed; i++)
        if (pb_s0[i].kind && st_s0[i] == PB_STOCK) {
            done_s0[i] = 1;
            failed = !pb_put("seg0 site ", pb_s0[i].off, pb_lo + pb_s0[i].off, pb_s0[i].changed, pb_s0[i].len, 0);
        }
    for (u64 i = 0; i < n_ds && !failed; i++)
        if (pb_ds[i].kind && st_ds[i] == PB_STOCK) {
            done_ds[i] = 1;
            failed = !pb_put("data site ", pb_ds[i].off, pb_lo + pb_ds[i].off, pb_ds[i].changed, pb_ds[i].len, 0);
        }
    if (!failed) { puts_("DONE: every site holds the target bytes (apply)\n"); return; }
#else
    for (u64 k = 0; k < n_ds && !failed; k++) {
        u64 i = n_ds - 1 - k;
        if (pb_ds[i].kind && st_ds[i] == PB_TARGET) {
            done_ds[i] = 1;
            failed = !pb_put("data site ", pb_ds[i].off, pb_lo + pb_ds[i].off, pb_ds[i].stock, pb_ds[i].len, 0);
        }
    }
    for (u64 k = 0; k < n_s0 && !failed; k++) {
        u64 i = n_s0 - 1 - k;
        if (pb_s0[i].kind && st_s0[i] == PB_TARGET) {
            done_s0[i] = 1;
            failed = !pb_put("seg0 site ", pb_s0[i].off, pb_lo + pb_s0[i].off, pb_s0[i].stock, pb_s0[i].len, 0);
        }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (put back)\n"); return; }
#endif
    int undo_bad = 0;
#if LEVEL == 37
    for (u64 k = 0; k < n_ds; k++) {
        u64 i = n_ds - 1 - k;
        if (done_ds[i]) undo_bad |= !pb_put("data site ", pb_ds[i].off, pb_lo + pb_ds[i].off, pb_ds[i].stock, pb_ds[i].len, 1);
    }
    for (u64 k = 0; k < n_s0; k++) {
        u64 i = n_s0 - 1 - k;
        if (done_s0[i]) undo_bad |= !pb_put("seg0 site ", pb_s0[i].off, pb_lo + pb_s0[i].off, pb_s0[i].stock, pb_s0[i].len, 1);
    }
#else
    for (u64 i = 0; i < n_s0; i++)
        if (done_s0[i]) undo_bad |= !pb_put("seg0 site ", pb_s0[i].off, pb_lo + pb_s0[i].off, pb_s0[i].changed, pb_s0[i].len, 1);
    for (u64 i = 0; i < n_ds; i++)
        if (done_ds[i]) undo_bad |= !pb_put("data site ", pb_ds[i].off, pb_lo + pb_ds[i].off, pb_ds[i].changed, pb_ds[i].len, 1);
#endif
    puts_(undo_bad ? "UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
#endif
}

__attribute__((constructor)) static void suppress_popups_pb_ctor(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    out_total = 0;
    puts_("readcheck 1 level " RC_STR(LEVEL) "\neuid ");
    putnum(sys_geteuid());
    puts_("\n== level " RC_STR(LEVEL) ": " PB_VERB " the sites of " PB_DESIGN " in " PB_LIB "\nbuild " PB_BUILD_ID "\n");
    u64 f = 0;
    char perms[8];
    if (!pb_maps(1, 0, 0, &pb_lo, &pb_hi, &f, perms)) {
        puts_("!! " PB_LIB " is not in this process's list of mappings; nothing is written\n");
    } else {
        puts_(PB_LIB " mapped at "); pb_x(pb_lo); puts_("-"); pb_x(pb_hi); puts_(" "); puts_(perms); puts_("\n");
        pb_pm = sys_open(TEST_ROOT "/proc/self/mem", LEVEL == 36 ? F_RDONLY : F_RDWR, 0);
        if (pb_pm < 0) {
            puts_("!! /proc/self/mem open failed "); putnum(pb_pm); puts_("; nothing is written\n");
        } else {
            pb_run();
            sys_close((int)pb_pm);
            pb_pm = -1;
        }
    }
    puts_("== done, bytes written before this line: ");
    putnum((i64)out_total);
    puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}

/* Clean-room freestanding AArch64 volatile RAM helper for PAL 25p HEVC 4:2:2 (p36/p37/p38).
 *
 * OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
 *
 * LEVEL == 36: read-only check of appFw.so PT_LOAD[0] guards and both VPC sites (zero writes, no mprotect).
 * LEVEL == 37: apply (mov w0, #2 -> mov w0, #7; VPC 2 -> 7) via COW mprotect + I/D-cache sync.
 * LEVEL == 38: put back (mov w0, #7 -> mov w0, #2; VPC 7 -> 2) via COW mprotect + I/D-cache sync.
 * Strictly volatile RAM only (persistent_writes: false); cold reboot restores stock.
 */
#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#ifndef LEVEL
#define LEVEL 36
#endif

#ifndef MP_H
#error "MP_H must be defined"
#endif

struct mp_site {
    u32 off;
    u8  len;
    u8  kind;
    u8  stock[16];
    u8  changed[16];
};

#include MP_H

#ifndef MP_MAX
#define MP_MAX 32
#endif

#ifndef MP_DESIGN
#define MP_DESIGN "pal25_hevc_422"
#endif

#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif

#define OUT_PATH  TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define MAPS_PATH TEST_ROOT "/proc/self/maps"

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT  0100
#define O_EXCL   0200
#define F_NEW    (O_WRONLY | O_CREAT | O_EXCL)

#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4

#define SYS_openat   56
#define SYS_close    57
#define SYS_read     63
#define SYS_write    64
#define SYS_geteuid  175
#define SYS_mprotect 226

#define TOTAL_CAP 49152U
#define MAX_SEGS  32U

#if LEVEL == 36
#define MP_VERB "check (read-only)"
#elif LEVEL == 37
#define MP_VERB    "apply"
#define MP_FROM(e) ((e)->stock)
#define MP_TO(e)   ((e)->changed)
#elif LEVEL == 38
#define MP_VERB    "put back"
#define MP_FROM(e) ((e)->changed)
#define MP_TO(e)   ((e)->stock)
#else
#error "LEVEL must be 36, 37 or 38"
#endif

struct fw_seg {
    u64 start;
    u64 end;
    u64 foff;
    u8  r;
    u8  x;
};

static int out_fd = -1;
static u32 out_total = 0;

static i64 sc3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return (i64)x0;
}

static i64 sc4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return (i64)x0;
}

static int sys_openat(int dfd, const char *path, int flags, u32 mode) {
    i64 r = sc4(SYS_openat, (u64)(i64)dfd, (u64)path, (u64)(i64)flags, (u64)mode);
    return r < 0 ? -1 : (int)r;
}

static int sys_close(int fd) {
    return (int)sc3(SYS_close, (u64)(i64)fd, 0, 0);
}

static i64 sys_read(int fd, void *buf, u64 len) {
    return sc3(SYS_read, (u64)(i64)fd, (u64)buf, len);
}

static i64 sys_write(int fd, const void *buf, u64 len) {
    return sc3(SYS_write, (u64)(i64)fd, (u64)buf, len);
}

static i64 sys_geteuid(void) {
    return sc3(SYS_geteuid, 0, 0, 0);
}

#if LEVEL != 36
static int sys_mprotect(u64 addr, u64 len, int prot) {
    i64 r = sc3(SYS_mprotect, addr, len, (u64)(i64)prot);
    return r < 0 ? -1 : 0;
}
#endif

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void putn(const char *s, u64 n) {
    if (out_fd < 0 || !n) return;
    if (out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    u64 done = 0;
    while (done < n) {
        i64 w = sys_write(out_fd, s + done, n - done);
        if (w <= 0) { out_fd = -1; return; }
        done += (u64)w;
        out_total += (u32)w;
    }
}

static void puts_(const char *s) {
    putn(s, slen(s));
}

static void puthex(u64 v) {
    char buf[19];
    int i = 18;
    buf[i] = 0;
    if (!v) { puts_("0x0"); return; }
    while (v && i > 2) {
        u64 d = v & 0xfU;
        buf[--i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
        v >>= 4;
    }
    buf[--i] = 'x';
    buf[--i] = '0';
    puts_(buf + i);
}

static void putnum(i64 v) {
    char buf[24];
    int i = 23;
    u64 u;
    buf[i] = 0;
    if (v < 0) { puts_("-"); u = (u64)(-(v + 1)) + 1U; }
    else u = (u64)v;
    if (!u) { puts_("0"); return; }
    while (u && i > 0) {
        buf[--i] = (char)('0' + (u % 10U));
        u /= 10U;
    }
    puts_(buf + i);
}

static int parse_hex(const char **pp, u64 *out) {
    const char *p = *pp;
    u64 v = 0;
    int any = 0;
    while (*p) {
        u8 c = (u8)*p;
        u64 d;
        if (c >= '0' && c <= '9') d = (u64)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u64)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u64)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        any = 1;
        p++;
    }
    *pp = p;
    *out = v;
    return any;
}

static int ends_with_appfw(const char *s, u64 n) {
    static const char suffix[] = "/appFw.so";
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        n--;
    }
    if (n < 9) return 0;
    for (u64 i = 0; i < 9; i++) {
        if (s[n - 9 + i] != suffix[i]) return 0;
    }
    return 1;
}

static u32 load_appfw_segs(struct fw_seg *segs, u32 cap) {
    int fd = sys_openat(AT_FDCWD, MAPS_PATH, O_RDONLY, 0);
    if (fd < 0) return 0;
    char buf[8192];
    u64 carry = 0;
    u32 count = 0;
    for (;;) {
        i64 rd = sys_read(fd, buf + carry, sizeof(buf) - 1U - carry);
        if (rd <= 0 && carry == 0) break;
        u64 total = carry + (rd > 0 ? (u64)rd : 0U);
        buf[total] = 0;
        u64 pos = 0;
        for (;;) {
            u64 nl = pos;
            while (nl < total && buf[nl] != '\n') nl++;
            if (nl == total && rd > 0) break;
            if (nl > pos) {
                const char *p = buf + pos;
                const char *endp = buf + nl;
                u64 s0 = 0, s1 = 0, foff = 0, unused = 0;
                if (parse_hex(&p, &s0) && *p == '-') {
                    p++;
                    if (parse_hex(&p, &s1) && *p == ' ') {
                        while (p < endp && *p == ' ') p++;
                        if (p + 4 <= endp) {
                            u8 r = (u8)(p[0] == 'r');
                            u8 x = (u8)(p[2] == 'x');
                            p += 4;
                            while (p < endp && *p == ' ') p++;
                            if (parse_hex(&p, &foff) && *p == ' ') {
                                while (p < endp && *p == ' ') p++;
                                /* skip dev (xx:xx) + inode */
                                while (p < endp && *p != ' ') p++;
                                while (p < endp && *p == ' ') p++;
                                if (parse_hex(&p, &unused)) {
                                    while (p < endp && *p == ' ') p++;
                                    if (p < endp && ends_with_appfw(p, (u64)(endp - p))) {
                                        if (count < cap && s1 > s0) {
                                            segs[count].start = s0;
                                            segs[count].end = s1;
                                            segs[count].foff = foff;
                                            segs[count].r = r;
                                            segs[count].x = x;
                                            count++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (nl >= total) { pos = total; break; }
            pos = nl + 1U;
        }
        if (rd <= 0) break;
        carry = total - pos;
        if (carry >= sizeof(buf) - 256U) carry = 0;
        else if (carry > 0) {
            for (u64 i = 0; i < carry; i++) buf[i] = buf[pos + i];
        }
    }
    sys_close(fd);
    return count;
}

static u64 resolve_off(const struct fw_seg *segs, u32 nsegs, u64 off, u64 len, u32 need_x) {
    for (u32 i = 0; i < nsegs; i++) {
        if (!segs[i].r) continue;
        if (need_x && !segs[i].x) continue;
        u64 seg_len = segs[i].end - segs[i].start;
        if (off >= segs[i].foff && (off - segs[i].foff) + len <= seg_len) {
            return segs[i].start + (off - segs[i].foff);
        }
    }
    return 0;
}

static int eq_bytes(const volatile u8 *p, const u8 *exp, u64 n) {
    for (u64 i = 0; i < n; i++) {
        if (p[i] != exp[i]) return 0;
    }
    return 1;
}

#if LEVEL != 36
static void sync_icache(u64 start, u64 len) {
    u64 p = start & ~3ULL;
    u64 end = start + len;
    while (p < end) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        p += 4ULL;
    }
    __asm__ volatile("dsb ish" ::: "memory");
    p = start & ~3ULL;
    while (p < end) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
        p += 4ULL;
    }
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

static int write_cow_code(u64 addr, const u8 *bytes, u64 len) {
    u64 page = addr & ~0xFFFULL;
    u64 page_end = (addr + len + 0xFFFULL) & ~0xFFFULL;
    u64 psize = page_end - page;
    if (sys_mprotect(page, psize, PROT_READ | PROT_WRITE | PROT_EXEC) < 0) {
        return 0;
    }
    if ((addr & 3ULL) == 0 && len == 4U) {
        u32 word = (u32)bytes[0] | ((u32)bytes[1] << 8) | ((u32)bytes[2] << 16) | ((u32)bytes[3] << 24);
        *(volatile u32 *)addr = word;
    } else {
        volatile u8 *dst = (volatile u8 *)addr;
        for (u64 i = 0; i < len; i++) dst[i] = bytes[i];
    }
    sync_icache(addr, len);
    int rc = sys_mprotect(page, psize, PROT_READ | PROT_EXEC);
    return rc >= 0 && eq_bytes((const volatile u8 *)addr, bytes, len);
}
#endif

static void where_(u32 off) {
    puts_("appfw ");
    puthex((u64)off);
}

static void run_helper(void) {
    out_fd = sys_openat(AT_FDCWD, OUT_PATH, F_NEW, 0600);
    if (out_fd < 0) return;
    out_total = 0;

    puts_("readcheck 1 level ");
    putnum((i64)LEVEL);
    puts_("\neuid ");
    putnum(sys_geteuid());
    puts_("\n== level ");
    putnum((i64)LEVEL);
    puts_(": " MP_VERB " " MP_DESIGN " in appFw.so\n");

    struct fw_seg segs[MAX_SEGS];
    u32 nsegs = load_appfw_segs(segs, MAX_SEGS);
    u64 n_sites = sizeof(mp_fw) / sizeof(mp_fw[0]);
    if (n_sites > MP_MAX) {
        puts_("!! site table exceeds MP_MAX; nothing is written\n");
#if LEVEL == 36
        puts_("== level 36 verdict: NOT READY: see the lines above\n");
#endif
        goto done;
    }
    if (!nsegs) {
        puts_("!! /appFw.so is not mapped in /proc/self/maps; nothing is written\n");
#if LEVEL == 36
        puts_("== level 36 verdict: NOT READY: see the lines above\n");
#endif
        goto done;
    }

#if LEVEL == 36
    u32 n_stock = 0, n_target = 0, bad = 0;
    for (u64 i = 0; i < n_sites; i++) {
        const struct mp_site *e = &mp_fw[i];
        u64 va = resolve_off(segs, nsegs, (u64)e->off, (u64)e->len, (u32)(e->kind == 1 || e->off >= 0x100));
        if (!va) {
            puts_("!! "); where_(e->off); puts_(": not covered by a readable/executable appFw.so segment\n");
            bad++;
            continue;
        }
        const volatile u8 *p = (const volatile u8 *)va;
        if (e->kind == 0) {
            if (!eq_bytes(p, e->stock, (u64)e->len)) {
                puts_("!! "); where_(e->off); puts_(": guard bytes do not match stock firmware\n");
                bad++;
            }
            continue;
        }
        if (eq_bytes(p, e->stock, (u64)e->len)) {
            where_(e->off); puts_(": stock\n");
            n_stock++;
        } else if (eq_bytes(p, e->changed, (u64)e->len)) {
            where_(e->off); puts_(": target\n");
            n_target++;
        } else {
            puts_("!! "); where_(e->off); puts_(": holds neither set of bytes\n");
            bad++;
        }
    }
    puts_("sites: "); putnum((i64)n_stock); puts_(" stock, "); putnum((i64)n_target); puts_(" target\n");
    if (bad) {
        puts_("== level 36 verdict: NOT READY: see the lines above\n");
    } else if (!n_target) {
        puts_("== level 36 verdict: READY: every guard matches stock firmware and both sites hold the stock bytes\n");
    } else if (!n_stock) {
        puts_("== level 36 verdict: APPLIED: both sites hold the design's bytes\n");
    } else {
        puts_("== level 36 verdict: PARTLY APPLIED: some sites hold the stock bytes, some the design's\n");
    }
#else
    u64 vaddrs[MP_MAX];
    u8  todo[MP_MAX];
    u32 n_todo = 0;

    for (u64 i = 0; i < n_sites; i++) {
        const struct mp_site *e = &mp_fw[i];
        todo[i] = 0;
        vaddrs[i] = resolve_off(segs, nsegs, (u64)e->off, (u64)e->len, (u32)(e->kind == 1 || e->off >= 0x100));
        if (!vaddrs[i]) {
            puts_("!! "); where_(e->off); puts_(": not covered by a readable/executable appFw.so segment; nothing is written\n");
            goto done;
        }
        const volatile u8 *p = (const volatile u8 *)vaddrs[i];
        if (e->kind == 0) {
            if (!eq_bytes(p, e->stock, (u64)e->len)) {
                puts_("!! "); where_(e->off); puts_(": guard bytes do not match stock firmware; nothing is written\n");
                goto done;
            }
            continue;
        }
        if (eq_bytes(p, MP_FROM(e), (u64)e->len)) {
            todo[i] = 1;
            n_todo++;
            where_(e->off); puts_(": as expected\n");
        } else if (eq_bytes(p, MP_TO(e), (u64)e->len)) {
            where_(e->off); puts_(": already holds the target bytes\n");
        } else {
            puts_("!! "); where_(e->off); puts_(": holds neither set of bytes; nothing is written\n");
            goto done;
        }
    }

    puts_("checks passed: every guard matches stock firmware and every site holds one of the two sets of bytes\n");
    if (!n_todo) {
        puts_("NOTHING TO DO: every site already holds the target bytes (" MP_VERB ")\n");
        goto done;
    }

    int failed = 0;
    for (u64 i = 0; i < n_sites && !failed; i++) {
        const struct mp_site *e = &mp_fw[i];
        if (todo[i] != 1) continue;
        todo[i] = 2;
        if (!write_cow_code(vaddrs[i], MP_TO(e), (u64)e->len)) {
            puts_("!! "); where_(e->off); puts_(": COW mprotect write/readback failed\n");
            failed = 1;
        } else {
            where_(e->off); puts_(": written and read back\n");
        }
    }

    if (!failed) {
        puts_("DONE: every site holds the target bytes (" MP_VERB ")\n");
        goto done;
    }

    int undo_bad = 0;
    for (u64 k = n_sites; k > 0; k--) {
        u64 i = k - 1U;
        const struct mp_site *e = &mp_fw[i];
        if (todo[i] != 2) continue;
        if (write_cow_code(vaddrs[i], MP_FROM(e), (u64)e->len)) {
            puts_("undo "); where_(e->off); puts_(": put back\n");
        } else {
            puts_("!! undo "); where_(e->off); puts_(": NOT put back\n");
            undo_bad = 1;
        }
    }
    puts_(undo_bad
          ? "!! UNDO INCOMPLETE: process memory may be partly changed; restart process before anything else\n"
          : "NOT DONE: a step failed; every site this run touched was put back\n");
#endif

done:
    puts_("== done, bytes written before this line: ");
    putnum((i64)out_total);
    puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}

#ifdef HOST_TEST
int main(void) { run_helper(); return 0; }
#else
__attribute__((constructor)) static void pal25_hevc_422_ctor(void) { run_helper(); }
#endif

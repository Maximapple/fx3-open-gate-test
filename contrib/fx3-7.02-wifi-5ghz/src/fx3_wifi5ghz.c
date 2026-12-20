/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 RAM-only helper for ILME-FX3 7.02 Worldwide 5GHz Wi-Fi Unlock (QCA6174A).
 *
 * Strictly volatile RAM only (zero flash writes, zero /dev/mem).
 * Generalized from Mehanna98/Project-Wildcard-a6700 (ILCE-6700 2.00 BCM4339 research).
 * Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Build with -DLEVEL=1 (apply) or -DLEVEL=0 (putback).
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#ifndef LEVEL
#define LEVEL 1
#endif

enum {
    PAGE = 4096,
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY_CREAT_EXCL = 0xc1,
    PROT_READ = 1,
    PROT_WRITE = 2,
    PROT_EXEC = 4,
    SYS_OPENAT = 56,
    SYS_CLOSE = 57,
    SYS_READ = 63,
    SYS_WRITE = 64,
    SYS_MPROTECT = 226,
};

struct code_guard {
    u64 off;
    u8 len;
    u8 bytes[16];
};

struct code_patch {
    const char *suffix;
    u64 off;
    u8 old_bytes[8];
    u8 new_bytes[8];
    u8 guard_count;
    struct code_guard guards[3];
};

static const struct code_patch PATCHES[2] = {
    {
        "/libWlanResource.so",
        0xa580UL,
        {0x18,0xe7,0xff,0x97,0xa0,0xfe,0xff,0x37}, /* bl Backup_read; tbnz w0, #31, fail */
        {0x63,0x00,0x80,0x52,0xa3,0x0f,0x01,0x39}, /* mov w3, #3; strb w3, [x29, #0x43] */
        3,
        {
            {0x0UL, 16, {0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
            {0xa578UL, 8, {0x80,0x01,0x80,0x52,0xa0,0x14,0xa0,0x72}},
            {0xa588UL, 8, {0xa3,0x0f,0x41,0x39,0x7f,0x74,0x00,0x71}},
        },
    },
    {
        "/libNetService.so",
        0x7c00cUL,
        {0xfd,0x7b,0xbd,0xa9,0x60,0x01,0x80,0x52},
        {0x20,0x00,0x80,0x52,0xc0,0x03,0x5f,0xd6}, /* mov w0, #1; ret */
        2,
        {
            {0x0UL, 16, {0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
            {0x7c014UL, 8, {0xa0,0x14,0xa0,0x72,0xfd,0x03,0x00,0x91}},
        },
    },
};

static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 asm("x8") = n;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x4 asm("x4") = e;
    register long x5 asm("x5") = f;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory");
    return x0;
}

static void flush_icache(u64 start, u64 len)
{
    u64 end = start + len;
    u64 line = 64;
    for (u64 p = start & ~(line - 1); p < end; p += line) {
        asm volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    asm volatile("dsb ish" ::: "memory");
    for (u64 p = start & ~(line - 1); p < end; p += line) {
        asm volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    asm volatile("dsb ish\n\tisb" ::: "memory");
}

static void out_str(long fd, const char *s)
{
    u64 n = 0;
    while (s[n]) ++n;
    while (n) {
        long w = sc(SYS_WRITE, fd, (long)s, (long)n, 0, 0, 0);
        if (w == -4) continue;
        if (w <= 0) break;
        s += w;
        n -= (u64)w;
    }
}

static void out_hex(long fd, u64 v)
{
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 15; i >= 0; --i) {
        buf[2 + i] = "0123456789abcdef"[v & 0xf];
        v >>= 4;
    }
    buf[18] = 0;
    out_str(fd, buf);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int line_ends_with(const char *s, u64 len, const char *suffix)
{
    u64 slen = 0;
    while (suffix[slen]) ++slen;
    if (len < slen) return 0;
    for (u64 i = 0; i < slen; ++i) {
        if (s[len - slen + i] != suffix[i]) return 0;
    }
    return 1;
}

static int parse_maps_line_base(const char *line, u64 len, const char *suffix, u64 *out_base)
{
    if (!line_ends_with(line, len, suffix)) return 0;
    u64 i = 0, base = 0;
    while (i < len) {
        int d = hex_val(line[i]);
        if (d < 0) break;
        base = (base << 4) | (u64)d;
        ++i;
    }
    if (i == 0 || i >= len || line[i] != '-') return 0;
    while (i < len && line[i] != ' ') ++i;
    if (i < len) ++i;
    while (i < len && line[i] != ' ') ++i;
    if (i < len) ++i;
    u64 off = 0, od = 0;
    while (i < len) {
        int d = hex_val(line[i]);
        if (d < 0) break;
        off = (off << 4) | (u64)d;
        ++od;
        ++i;
    }
    if (od == 0 || off != 0) return 0;
    *out_base = base;
    return 1;
}

static u64 find_lib_base(const char *suffix)
{
    long fd = sc(SYS_OPENAT, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return 0;
    char buf[4096];
    char line[512];
    u64 lpos = 0, found = 0;
    while (!found) {
        long r = sc(SYS_READ, fd, (long)buf, (long)sizeof(buf), 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) break;
        for (long i = 0; i < r; ++i) {
            if (buf[i] == '\n') {
                if (parse_maps_line_base(line, lpos, suffix, &found)) break;
                lpos = 0;
            } else if (lpos < sizeof(line) - 1) {
                line[lpos++] = buf[i];
            }
        }
    }
    sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    return found;
}

static int check_patch(const struct code_patch *p, u64 base, long fd)
{
    for (unsigned i = 0; i < p->guard_count; ++i) {
        const volatile u8 *g = (const volatile u8 *)(base + p->guards[i].off);
        for (unsigned j = 0; j < p->guards[i].len; ++j) {
            if (g[j] != p->guards[i].bytes[j]) {
                out_str(fd, "NOT DONE: guard mismatch in ");
                out_str(fd, p->suffix);
                out_str(fd, " at ");
                out_hex(fd, p->guards[i].off);
                out_str(fd, "\n");
                return 0;
            }
        }
    }
    const u8 *expect = LEVEL ? p->old_bytes : p->new_bytes;
    volatile u8 *dst = (volatile u8 *)(base + p->off);
    for (unsigned j = 0; j < 8; ++j) {
        if (dst[j] != expect[j]) {
            out_str(fd, "NOT DONE: unexpected bytes in ");
            out_str(fd, p->suffix);
            out_str(fd, " at ");
            out_hex(fd, p->off);
            out_str(fd, "\n");
            return 0;
        }
    }
    return 1;
}

static int apply_patch(const struct code_patch *p, u64 base, long fd)
{
    const u8 *want = LEVEL ? p->new_bytes : p->old_bytes;
    volatile u8 *dst = (volatile u8 *)(base + p->off);
    u64 page = (base + p->off) & ~(u64)(PAGE - 1);
    if (sc(SYS_MPROTECT, (long)page, PAGE, PROT_READ | PROT_WRITE, 0, 0, 0) < 0) {
        out_str(fd, "NOT DONE: mprotect RW failed in ");
        out_str(fd, p->suffix);
        out_str(fd, "\n");
        return 0;
    }
    for (unsigned j = 0; j < 8; ++j) dst[j] = want[j];
    flush_icache(base + p->off, 8);
    sc(SYS_MPROTECT, (long)page, PAGE, PROT_READ | PROT_EXEC, 0, 0, 0);
    return 1;
}

__attribute__((constructor)) static void go(void)
{
    long fd = sc(SYS_OPENAT, AT_FDCWD,
                 (long)"/tmp_wbshd/wildcard_wifi5ghz_result.txt",
                 O_WRONLY_CREAT_EXCL, 0644, 0, 0);
    if (fd < 0) return;
    out_str(fd, LEVEL ? "== fx3 7.02 wifi-5ghz-unlock APPLY (OFFLINE-EMULATED ONLY)\n"
                      : "== fx3 7.02 wifi-5ghz-unlock PUTBACK (OFFLINE-EMULATED ONLY)\n");
    u64 bases[2] = {0, 0};
    for (unsigned i = 0; i < 2; ++i) {
        bases[i] = find_lib_base(PATCHES[i].suffix);
        if (!bases[i]) {
            out_str(fd, "NOT DONE: library not loaded: ");
            out_str(fd, PATCHES[i].suffix);
            out_str(fd, "\n");
            sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            return;
        }
    }
    if (check_patch(&PATCHES[0], bases[0], fd) && check_patch(&PATCHES[1], bases[1], fd)
        && apply_patch(&PATCHES[0], bases[0], fd) && apply_patch(&PATCHES[1], bases[1], fd)) {
        out_str(fd, LEVEL ? "DONE: wifi-5ghz-unlock applied (RAM only; toggle Wi-Fi Connect OFF->ON once)\n"
                          : "DONE: wifi-5ghz-unlock reverted (RAM only)\n");
    }
    sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
}

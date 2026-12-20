/*
 * ntsc30_hevc.c — Standalone RAM-only step library (OFFLINE-EMULATED ONLY).
 *
 * Switches XAVC S 4K VideoParamComb (VPC) selectors in appFw.so PT_LOAD[0]:
 *   - 4:2:0 path: VPC 0 (AVC 4:2:0 8-bit)  -> VPC 5 (HEVC 4:2:0 10-bit)
 *   - 4:2:2 path: VPC 2 (AVC 4:2:2 10-bit) -> VPC 7 (HEVC 4:2:2 10-bit)
 * in BOTH mpr_SetMovieRecParam (record path) and convert2MovieMainParams
 * (status / remaining-time path) so both paths agree.
 *
 * Strictly RAM-only:
 *   - Reads /proc/self/maps (read-only) to confirm appFw.so code mappings.
 *   - Verifies full SHA-256 of both functions (with the 5 patched words
 *     normalized to stock so the guard holds for both apply and putback).
 *   - Checks exact old-value guard on all 5 words before any write.
 *   - Writes via COW mprotect(RWX) + dc cvau / ic ivau + mprotect(RX),
 *     reads back every word, and rolls back on any write error.
 *   - Writes one status file on RAM disk (/tmp_wbshd/readcheck_result.txt).
 *   - Zero flash writes, zero /setting edits, zero mounts.
 *   - Cold boot (battery out 10 s) restores stock firmware.
 */
#include <stdint.h>

#ifndef HS_MODE
#error "build with -DHS_MODE=1 (apply) or -DHS_MODE=0 (putback)"
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#include "ntsc30_hevc_sites.h"

#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define AT_FDCWD    (-100)
#define O_RDONLY    0
#define O_WRONLY    1
#define O_CREAT     0100
#define O_EXCL      0200
#define F_NEW       (O_WRONLY | O_CREAT | O_EXCL)

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_mprotect 226

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static i64 sys_open(const char *p, int fl, int md) { return sc(NR_openat, AT_FDCWD, (i64)p, fl, md, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }

static int out_fd = -1;
static void put_buf(const char *s, u64 n) {
    if (out_fd >= 0 && n > 0) (void)sys_write(out_fd, s, n);
}
static void puts_(const char *s) {
    u64 n = 0; while (s[n]) n++;
    put_buf(s, n);
}
static void put_hex32(u32 v) {
    static const char hx[] = "0123456789abcdef";
    char b[10]; b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 8; i++) b[2 + i] = hx[(v >> (28 - 4 * i)) & 0xf];
    put_buf(b, 10);
}
static void put_hex64(u64 v) {
    static const char hx[] = "0123456789abcdef";
    char b[18]; b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 16; i++) b[2 + i] = hx[(v >> (60 - 4 * i)) & 0xf];
    put_buf(b, 18);
}

/* Inline SHA-256 (FIPS 180-4) */
static const u32 sha_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

struct sha_ctx { u32 h[8]; u8 buf[64]; u64 len; u32 bpos; };
static void sha_init(struct sha_ctx *c) {
    c->h[0]=0x6a09e667u; c->h[1]=0xbb67ae85u; c->h[2]=0x3c6ef372u; c->h[3]=0xa54ff53au;
    c->h[4]=0x510e527fu; c->h[5]=0x9b05688cu; c->h[6]=0x1f83d9abu; c->h[7]=0x5be0cd19u;
    c->len = 0; c->bpos = 0;
}
static void sha_block(struct sha_ctx *c, const u8 *p) {
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((u32)p[4*i]<<24)|((u32)p[4*i+1]<<16)|((u32)p[4*i+2]<<8)|((u32)p[4*i+3]);
    for (int i = 16; i < 64; i++) {
        u32 s0 = ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        u32 s1 = ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = ror32(e,6)^ror32(e,11)^ror32(e,25);
        u32 ch = (e&f)^((~e)&g);
        u32 t1 = h + S1 + ch + sha_k[i] + w[i];
        u32 S0 = ror32(a,2)^ror32(a,13)^ror32(a,22);
        u32 maj = (a&b)^(a&cc)^(b&cc);
        u32 t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha_add(struct sha_ctx *c, const u8 *d, u64 n) {
    c->len += n;
    for (u64 i = 0; i < n; i++) {
        c->buf[c->bpos++] = d[i];
        if (c->bpos == 64) { sha_block(c, c->buf); c->bpos = 0; }
    }
}
static void sha_end(struct sha_ctx *c, u8 out[32]) {
    u64 bits = c->len * 8;
    u8 pad = 0x80; sha_add(c, &pad, 1); pad = 0;
    while (c->bpos != 56) sha_add(c, &pad, 1);
    u8 lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56 - 8 * i));
    sha_add(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (u8)(c->h[i]>>24); out[4*i+1] = (u8)(c->h[i]>>16);
        out[4*i+2] = (u8)(c->h[i]>>8);  out[4*i+3] = (u8)(c->h[i]);
    }
}

static char maps_buf[262144];
static u64 maps_len = 0;
static u8 gbuf[MAX_FUNC_LEN];

static u64 parse_hex(const char **pp) {
    u64 v = 0;
    const char *p = *pp;
    for (;;) {
        char ch = *p;
        if (ch >= '0' && ch <= '9') v = (v << 4) | (u64)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v = (v << 4) | (u64)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') v = (v << 4) | (u64)(ch - 'A' + 10);
        else break;
        p++;
    }
    *pp = p;
    return v;
}

static int ends_with(const char *s, u64 n, const char *suf) {
    u64 m = 0; while (suf[m]) m++;
    if (n < m) return 0;
    for (u64 i = 0; i < m; i++) if (s[n - m + i] != suf[i]) return 0;
    return 1;
}

static u64 find_appfw_base(void) {
    const char *p = maps_buf, *end = maps_buf + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        u64 lo = parse_hex(&q);
        if (*q != '-') continue; q++;
        (void)parse_hex(&q);
        if (*q != ' ') continue; q++;
        if (q[0] == 'r' && q[2] == 'x' && ends_with(line, n, "/appFw.so")) {
            /* offset field after perms */
            while (*q && *q != ' ' && *q != '\n') q++;
            while (*q == ' ') q++;
            u64 off = parse_hex(&q);
            if (off == 0) return lo;
        }
    }
    return 0;
}

static int range_is_appfw_code(u64 va, u64 len) {
    u64 cur = va, stop = va + len;
    while (cur < stop) {
        const char *p = maps_buf, *end = maps_buf + maps_len;
        int hit = 0;
        while (p < end) {
            const char *line = p, *q = p;
            while (p < end && *p != '\n') p++;
            u64 n = (u64)(p - line);
            if (p < end) p++;
            u64 lo = parse_hex(&q); if (*q != '-') continue; q++;
            u64 hi = parse_hex(&q); if (*q != ' ') continue; q++;
            if (cur < lo || cur >= hi) continue;
            if (!(ends_with(line, n, "/appFw.so") && q[0] == 'r' && (q[1] == '-' || q[1] == 'w') && q[2] == 'x'))
                return 0;
            cur = hi; hit = 1;
            break;
        }
        if (!hit) return 0;
    }
    return 1;
}

static u32 rd32(u64 a) { return *(const volatile u32 *)a; }
static void wr32(u64 a, u32 v) { *(volatile u32 *)a = v; }

static void sync_insn(u64 a) {
    __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" :: "r"(a) : "memory");
}

static int set_code(u64 a, u32 v) {
    u64 pg = a & ~0xfffUL;
    if (sc(NR_mprotect, (i64)pg, 4096, 7, 0, 0, 0) != 0) return 0;
    wr32(a, v);
    sync_insn(a);
    i64 r = sc(NR_mprotect, (i64)pg, 4096, 5, 0, 0, 0);
    return r == 0 && rd32(a) == v;
}

struct site { u64 off; u32 old_w; u32 new_w; const char *name; };
static const struct site SITES[5] = {
    { RD_420_BR_OFF,  RD_420_BR_OLD,  RD_420_BR_NEW,  "rd_420_br"  },
    { RD_422_BR_OFF,  RD_422_BR_OLD,  RD_422_BR_NEW,  "rd_422_br"  },
    { S_420_MOV_OFF,  S_420_MOV_OLD,  S_420_MOV_NEW,  "s_420_mov"  },
    { S_420_B_OFF,    S_420_B_OLD,    S_420_B_NEW,    "s_420_b"    },
    { S_422_MOV_OFF,  S_422_MOV_OLD,  S_422_MOV_NEW,  "s_422_mov"  },
};

static int check_func_sha(u64 base, u64 foff, u64 flen, const u8 want[32]) {
    if (flen > MAX_FUNC_LEN) return 0;
    const u8 *src = (const u8 *)(base + foff);
    for (u64 i = 0; i < flen; i++) gbuf[i] = src[i];
    for (int s = 0; s < 5; s++) {
        if (SITES[s].off >= foff && SITES[s].off + 4 <= foff + flen) {
            u64 rel = SITES[s].off - foff;
            u32 w = SITES[s].old_w;
            for (int k = 0; k < 4; k++) gbuf[rel + (u64)k] = (u8)(w >> (8 * k));
        }
    }
    struct sha_ctx c; u8 dg[32];
    sha_init(&c); sha_add(&c, gbuf, flen); sha_end(&c, dg);
    for (int i = 0; i < 32; i++) if (dg[i] != want[i]) return 0;
    return 1;
}

static void run_step(void) {
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;

    puts_("ntsc30_hevc " DESIGN_NAME " " );
    puts_(HS_MODE ? "apply" : "putback");
    puts_(" for " MODEL_NAME " " FW_VERSION " (OFFLINE-EMULATED ONLY; RAM-only)\n");

    i64 mfd = sys_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd >= 0) {
        u64 total = 0;
        while (total < sizeof(maps_buf) - 1) {
            i64 r = sys_read((int)mfd, maps_buf + total, sizeof(maps_buf) - 1 - total);
            if (r <= 0) break;
            total += (u64)r;
        }
        maps_buf[total] = 0;
        maps_len = total;
        sys_close((int)mfd);
    }

    u64 base = find_appfw_base();
    int ok = (base != 0);
    puts_("appFw.so base "); put_hex64(base); puts_("\n");

    if (ok && !range_is_appfw_code(base + RD_FUNC_OFF, RD_FUNC_LEN)) {
        puts_("!! mpr_SetMovieRecParam not in appFw.so code mapping\n"); ok = 0;
    }
    if (ok && !range_is_appfw_code(base + S_FUNC_OFF, S_FUNC_LEN)) {
        puts_("!! convert2MovieMainParams not in appFw.so code mapping\n"); ok = 0;
    }
    if (ok) {
        int g1 = check_func_sha(base, RD_FUNC_OFF, RD_FUNC_LEN, RD_FUNC_SHA);
        int g2 = check_func_sha(base, S_FUNC_OFF, S_FUNC_LEN, S_FUNC_SHA);
        puts_("guard mpr_SetMovieRecParam "); puts_(g1 ? "SAME\n" : "DIFFERS\n");
        puts_("guard convert2MovieMainParams "); puts_(g2 ? "SAME\n" : "DIFFERS\n");
        if (!g1 || !g2) ok = 0;
    }

    int all_want = 1, all_done = 1;
    if (ok) {
        for (int s = 0; s < 5; s++) {
            u32 cur = rd32(base + SITES[s].off);
            u32 want_before = HS_MODE ? SITES[s].old_w : SITES[s].new_w;
            u32 want_after  = HS_MODE ? SITES[s].new_w : SITES[s].old_w;
            if (cur != want_before) all_want = 0;
            if (cur != want_after)  all_done = 0;
        }
        if (all_done) {
            puts_("all 5 sites already in target state\n");
            puts_("VERDICT NOTHING TO DO (already in target state)\n");
            puts_("== done\n");
            sys_close((int)fd); out_fd = -1;
            return;
        }
        if (!all_want) {
            puts_("!! unexpected mixed or foreign bytes at sites; nothing written\n");
            ok = 0;
        }
    }

    if (ok) {
        int written = 0;
        for (int s = 0; s < 5; s++) {
            u32 cur = rd32(base + SITES[s].off);
            u32 target = HS_MODE ? SITES[s].new_w : SITES[s].old_w;
            puts_("site "); puts_(SITES[s].name); puts_(" before="); put_hex32(cur);
            if (!set_code(base + SITES[s].off, target)) {
                puts_(" WRITE FAILED\n");
                ok = 0;
                break;
            }
            written++;
            puts_(" after="); put_hex32(rd32(base + SITES[s].off)); puts_("\n");
        }
        if (!ok && written > 0) {
            puts_("rolling back ");
            for (int r = written - 1; r >= 0; r--) {
                u32 orig = HS_MODE ? SITES[r].old_w : SITES[r].new_w;
                (void)set_code(base + SITES[r].off, orig);
            }
            puts_("done\n");
        }
    }

    puts_(ok ? "VERDICT READY (written and read back)\n" : "VERDICT NOT READY (see above)\n");
    puts_("== done\n");
    sys_close((int)fd);
    out_fd = -1;
}

__attribute__((constructor)) static void ntsc30_hevc_ctor(void) { run_step(); }

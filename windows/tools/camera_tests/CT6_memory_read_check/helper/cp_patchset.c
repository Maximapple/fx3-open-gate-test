/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 apply/putback helper for byte-level CP RAM patchsets.
 * Handles arbitrary byte lengths and alignments across up to 32 unique 4 KiB
 * cpapp-b.bin pages with inverted-fill DMA double-read verification, exact
 * guard checks, global stock/target precheck, full-page readback verify, and
 * LIFO rollback on error. */
#ifndef PATCHSET_H
#error "Build with -DPATCHSET_H=\"...\""
#endif
#include PATCHSET_H

#ifndef BODY_TAG
#define BODY_TAG "cp"
#endif

#ifndef LEVEL
#error "Build with -DLEVEL=..."
#endif

#ifndef APPLY
#error "Build with -DAPPLY=0 or -DAPPLY=1"
#endif

#if APPLY
#define SECTION "== level " LEVEL_STR ": apply " DESIGN_NAME " (" BODY_TAG ")\n"
#else
#define SECTION "== level " LEVEL_STR ": put back " DESIGN_NAME " (" BODY_TAG ")\n"
#endif

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
enum {
    PAGE = 4096,
    OPENAT = 56,
    CLOSE = 57,
    WRITE = 64,
    GETEUID = 175,
    MUNMAP = 215,
    MMAP = 222
};

extern u64 alloc(u32, u32 *) __asm__("_Z9dmm_allocjPj");
extern u64 release(u32) __asm__("_Z8dmm_freej");
extern u32 sen_dma_transfer(u32, u64, u64, u32);

#ifdef HOST_TEST
extern long sc(long, long, long, long, long, long, long);
static void barrier(void) {}
#else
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
static void barrier(void) { asm volatile("dsb sy" ::: "memory"); }
#endif

struct output {
    long fd;
    u64 total;
    int failed;
};

static void text(struct output *o, const char *s)
{
    u64 n = 0;
    while (s[n]) ++n;
    while (n && !o->failed) {
        long w = sc(WRITE, o->fd, (long)s, n, 0, 0, 0);
        if (w == -4) continue; /* EINTR */
        if (w <= 0 || (u64)w > n) {
            o->failed = 1;
            break;
        }
        o->total += (u64)w;
        n -= (u64)w;
        s += w;
    }
}

static void decimal(struct output *o, u64 n)
{
    char buf[21];
    unsigned i = 20;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + n % 10);
    } while ((n /= 10) != 0);
    text(o, buf + i);
}

static void hex32(struct output *o, u32 a)
{
    char buf[] = "0x00000000";
    for (unsigned i = 10; i > 2;) {
        buf[--i] = "0123456789abcdef"[a & 15];
        a >>= 4;
    }
    text(o, buf);
}

static void note_addr(struct output *o, const char *msg, u32 a, const char *tail)
{
    text(o, msg);
    hex32(o, a);
    text(o, tail);
}

struct dma {
    u64 phys;
    volatile u8 *buf;
};

static __attribute__((noinline)) int read_page(struct dma *d, u32 page, u8 *capture, const u8 *compare)
{
    for (unsigned i = 0; i < PAGE; ++i)
        d->buf[i] = compare ? (u8)~compare[i] : 0xa5;
    barrier();
    u32 rc = sen_dma_transfer(0, page, d->phys, PAGE);
    barrier();
    if (rc) return 0;
    for (unsigned i = 0; i < PAGE; ++i) {
        u8 b = d->buf[i];
        if (compare && b != compare[i]) return 0;
        if (capture) capture[i] = b;
    }
    return 1;
}

static __attribute__((noinline)) int write_page(struct dma *d, u32 page, const u8 *image)
{
    for (unsigned i = 0; i < PAGE; ++i) d->buf[i] = image[i];
    barrier();
    u32 rc = sen_dma_transfer(1, d->phys, page, PAGE);
    barrier();
    return rc == 0;
}

static int find_page(const u32 *pages, unsigned npages, u32 addr)
{
    u32 pg = addr & ~(u32)(PAGE - 1);
    for (unsigned i = 0; i < npages; ++i) {
        if (pages[i] == pg) return (int)i;
    }
    return -1;
}

#if !APPLY
static int overlaps_write(u32 addr, u32 len)
{
    u32 end = addr + len;
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        u32 wa = patch_writes[i].addr;
        u32 wb = wa + patch_writes[i].len;
        if (addr < wb && wa < end) return 1;
    }
    return 0;
}
#endif

static int validate(struct output *o)
{
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        u32 a = patch_writes[i].addr;
        u32 l = patch_writes[i].len;
        if (l == 0 || l > PAGE || (a & (PAGE - 1)) > PAGE - l) goto invalid;
        if (patch_writes[i].page >= WRITE_PAGE_COUNT) goto invalid;
        if ((a & ~(u32)(PAGE - 1)) != write_pages[patch_writes[i].page]) goto invalid;
        if (find_page(all_pages, ALL_PAGE_COUNT, a) < 0) goto invalid;
        for (unsigned j = 0; j < i; ++j) {
            u32 ja = patch_writes[j].addr;
            u32 jl = patch_writes[j].len;
            if (a < ja + jl && ja < a + l) goto invalid;
        }
    }
    for (unsigned i = 0; i < GUARD_COUNT; ++i) {
        u32 a = patch_guards[i].addr;
        u32 l = patch_guards[i].len;
        if (l == 0 || l > PAGE || (a & (PAGE - 1)) > PAGE - l) goto invalid;
        if (find_page(all_pages, ALL_PAGE_COUNT, a) < 0) goto invalid;
    }
    return 1;
invalid:
    text(o, "!! invalid patchset metadata; nothing is written\nNOT DONE: invalid patch plan\n");
    return 0;
}

static u8 before[ALL_PAGE_COUNT][PAGE];
static u8 expected[WRITE_PAGE_COUNT][PAGE];

static void transact(struct output *o, struct dma *d)
{
    int all_stock = 1, all_target = 1;
    unsigned touched = 0;

    for (unsigned p = 0; p < ALL_PAGE_COUNT; ++p) {
        if (!read_page(d, all_pages[p], before[p], 0) || !read_page(d, all_pages[p], 0, before[p])) {
            note_addr(o, "!! DMA precheck failed at ", all_pages[p], "; nothing is written\n");
            text(o, "NOT DONE: precheck failed\n");
            return;
        }
    }

    for (unsigned p = 0; p < WRITE_PAGE_COUNT; ++p) {
        int ap = find_page(all_pages, ALL_PAGE_COUNT, write_pages[p]);
        for (unsigned i = 0; i < PAGE; ++i) expected[p][i] = before[ap][i];
    }

    for (unsigned w = 0; w < WRITE_COUNT; ++w) {
        const struct patch_write *pw = &patch_writes[w];
        int ap = find_page(all_pages, ALL_PAGE_COUNT, pw->addr);
        unsigned off = pw->addr & (PAGE - 1);
        for (unsigned i = 0; i < pw->len; ++i) {
            u8 b = before[ap][off + i];
            all_stock &= (b == pw->old_bytes[i]);
            all_target &= (b == pw->new_bytes[i]);
            expected[pw->page][off + i] = APPLY ? pw->new_bytes[i] : pw->old_bytes[i];
        }
    }

    if (!all_stock && !all_target) {
        text(o, "!! mixed or unexpected site bytes; nothing is written\nNOT DONE: global precheck refused\n");
        return;
    }

    if (APPLY ? all_target : all_stock) {
        text(o, APPLY ? "NOTHING TO DO: every site already holds the target bytes\n"
                      : "NOTHING TO DO: every site already holds the stock bytes\n");
        return;
    }

    for (unsigned g = 0; g < GUARD_COUNT; ++g) {
        const struct patch_guard *pg = &patch_guards[g];
#if !APPLY
        if (overlaps_write(pg->addr, pg->len)) continue;
#endif
        int ap = find_page(all_pages, ALL_PAGE_COUNT, pg->addr);
        unsigned off = pg->addr & (PAGE - 1);
        for (unsigned i = 0; i < pg->len; ++i) {
            if (before[ap][off + i] != pg->bytes[i]) {
                note_addr(o, "!! unexpected guard bytes at ", pg->addr, "; nothing is written\n");
                text(o, "NOT DONE: guard refused\n");
                return;
            }
        }
    }

    for (unsigned p = 0; p < WRITE_PAGE_COUNT; ++p) {
        int ap = find_page(all_pages, ALL_PAGE_COUNT, write_pages[p]);
        if (!read_page(d, write_pages[p], 0, before[ap])) {
            note_addr(o, "!! pre-write page comparison failed at ", write_pages[p],
                      touched ? "\n" : "; nothing is written\n");
            goto undo;
        }
        touched = p + 1;
        if (!write_page(d, write_pages[p], expected[p])) {
            note_addr(o, "!! DMA write failed at ", write_pages[p], "\n");
            goto undo;
        }
        if (!read_page(d, write_pages[p], 0, expected[p])) {
            note_addr(o, "!! full-page readback failed at ", write_pages[p], "\n");
            goto undo;
        }
    }

    text(o, APPLY ? "DONE: every site holds the target bytes; " : "DONE: every site holds the stock bytes; ");
    decimal(o, WRITE_PAGE_COUNT);
    text(o, " full pages verified\n");
    return;

undo:;
    int incomplete = 0;
    unsigned count = touched;
    while (touched) {
        unsigned p = --touched;
        int ap = find_page(all_pages, ALL_PAGE_COUNT, write_pages[p]);
        int wrote = write_page(d, write_pages[p], before[ap]);
        int verified = read_page(d, write_pages[p], 0, before[ap]);
        if (!wrote || !verified) {
            incomplete = 1;
            note_addr(o, "!! UNDO INCOMPLETE at ", write_pages[p], "\n");
        }
    }
    text(o, incomplete ? "NOT DONE: battery pull required\n"
                       : count ? "NOT DONE: original pages restored and verified\n"
                               : "NOT DONE: no CP write attempted\n");
}

static void run_step(void)
{
    struct output o = {sc(OPENAT, -100, (long)"/tmp_wbshd/readcheck_result.txt", 0xc1, 0644, 0, 0), 0, 0};
    if (o.fd < 0) return; /* O_EXCL: existing result means no side effects */
    text(&o, "readcheck 1 level ");
    decimal(&o, LEVEL);
    text(&o, "\neuid ");
    decimal(&o, (u32)sc(GETEUID, 0, 0, 0, 0, 0, 0));
    text(&o, "\n" SECTION);
    if (!o.failed && validate(&o)) {
        u32 h = 0;
        u64 phys = alloc(PAGE, &h);
        if (!phys) {
            text(&o, "!! DMA allocation failed; nothing is written\nNOT DONE: allocation\n");
        } else {
            if (!(phys & 63) && phys >= 0x400000000UL && phys <= 0x500000000UL - PAGE) {
                long fd = sc(OPENAT, -100, (long)"/dev/mem", 0x101002, 0, 0, 0);
                if (fd >= 0) {
                    u64 lead = phys & (PAGE - 1);
                    u64 len = (lead + PAGE + PAGE - 1) & ~(u64)(PAGE - 1);
                    long map = sc(MMAP, 0, len, 3, 1, fd, phys - lead);
                    if (map >= 0) {
                        struct dma d = {phys, (volatile u8 *)map + lead};
                        transact(&o, &d);
                        sc(MUNMAP, map, len, 0, 0, 0, 0);
                    } else {
                        text(&o, "!! DMA buffer mapping failed; nothing is written\nNOT DONE: mmap\n");
                    }
                    sc(CLOSE, fd, 0, 0, 0, 0, 0);
                } else {
                    text(&o, "!! cannot open /dev/mem; nothing is written\nNOT DONE: buffer unavailable\n");
                }
            } else {
                text(&o, "!! invalid DMA buffer address; nothing is written\nNOT DONE: DMM address\n");
            }
            release(h);
        }
    }
    text(&o, "== done, bytes written before this line: ");
    decimal(&o, o.total);
    text(&o, "\n");
    sc(CLOSE, o.fd, 0, 0, 0, 0, 0);
}

#ifndef HOST_TEST
__attribute__((constructor)) static void go(void)
{
    run_step();
}
#endif

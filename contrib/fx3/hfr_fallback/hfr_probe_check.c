/* FX3 7.02 / FX3A 2.02 hfr_fallback_fx3_v3 drive-mode probe (0x127b520) + cpapp state checker. READ-ONLY.
 * Reuses fx3read.c (unmodified) for syscalls, output, SHA-256 and the single read-only
 * coprocessor transfer call (direction 0: coprocessor -> main memory).
 * 1. Verifies the analysed cpapp-b.bin 7.02 Imager code pages (0x857000, 0x859000) by SHA-256.
 * 2. Dumps *(uint16_t*)0x127b520 (Imager 0x127aff0 + 0x530) plus surrounding Imager, debug,
 *    and C-column map words so 0x127b520 can be confirmed live before any write step.
 * 3. Checks every hfr_fallback_fx3_v3 cpapp guard and site (cave + 4 atomic hook words) and reports
 *    READY (stock), APPLIED (target), or NOT READY. Zero write paths. */
#define constructor unused
#include "fx3read.c"
#undef constructor
#include "expected_hfr_probe_check_fx3_v3.h"

struct probe_range { const char *name; u32 addr; u32 len; };
static const struct probe_range probe_ranges[] = {
    { "imager_mode",   0x127b500, 128 },   /* +0x20 = 0x127b520 (Imager + 0x530: drive_mode) */
    { "imager_head",   0x127aff0, 64 },    /* Imager singleton head 0x127aff0 */
    { "old_debug_blk", 0x100d6b0, 160 },   /* negative control: debug-flag block */
    { "cp_col_regs",   0x0c53588, 32 },    /* C-column map (+0x00=0x820, +0x10=0x8c0) */
};

static void put32(u32 v)
{
    u8 b[4] = { (u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v };
    puts_("0x"); puthex(b, 4);
}

static void put16(u32 v)
{
    u8 b[2] = { (u8)((v >> 8) & 0xffU), (u8)(v & 0xffU) };
    puts_("0x"); puthex(b, 2);
}

static void probe_and_check_cp(void)
{
    u32 handle = 0;
    cp_phys = cam_dmm_alloc(CP_PAGE, &handle);
    if (!cp_phys) { puts_("!! buffer allocation failed\n"); return; }
    if ((cp_phys & 0x3f) || cp_phys < RAM_LO || cp_phys + CP_PAGE > RAM_HI) {
        puts_("!! buffer address not usable\n");
        cam_dmm_free(handle);
        return;
    }
    i64 fd = sys_open("/dev/mem", F_RDONLY_SYNC, 0);
    if (fd < 0) { puts_("!! /dev/mem open failed\n"); cam_dmm_free(handle); return; }
    u64 lead = cp_phys & 0xfff, maplen = (lead + CP_PAGE + 0xfff) & ~0xfffUL;
    i64 m = sys_mmap_ro((int)fd, maplen, cp_phys - lead);
    if (m == -1) { puts_("!! mmap of the buffer failed\n"); sys_close((int)fd); cam_dmm_free(handle); return; }
    cp_buf = (const u8 *)m + lead;
    cp_ok = 1;

    int same_code = 1;
    for (u64 i = 0; i < sizeof code_pages / sizeof code_pages[0] && same_code; i++) {
        struct sha s; u8 dg[32];
        puts_("code "); put32(code_pages[i].address);
        if (!cp_page(code_pages[i].address)) { puts_(" READ_FAIL\n"); same_code = 0; break; }
        sha_init(&s); sha_add(&s, cp_buf, CP_PAGE); sha_end(&s, dg);
        same_code = same(dg, code_pages[i].sha256, 32);
        puts_(same_code ? " SAME\n" : " DIFFERS\n");
    }
    if (!same_code) {
        puts_("!! the code is not the analysed 7.02 code; no data was read\n");
        puts_("== level 15 verdict: NOT READY: code page mismatch\n");
        sys_munmap((void *)m, maplen);
        sys_close((int)fd);
        cam_dmm_free(handle);
        return;
    }

    u32 read_err = 0;
    u32 val_127b520 = 0, col_820 = 0, col_8c0 = 0;
    int got_dm = 0, got_cols = 0;
    for (u64 i = 0; i < sizeof probe_ranges / sizeof probe_ranges[0]; i++) {
        static u8 data[256];
        if (!cp_bytes(probe_ranges[i].addr, data, probe_ranges[i].len)) {
            puts_("data "); puts_(probe_ranges[i].name); puts_(" READ_FAIL\n");
            read_err++;
            continue;
        }
        if (probe_ranges[i].addr == 0x127b500) {
            val_127b520 = (u32)data[0x20] | ((u32)data[0x21] << 8);
            got_dm = 1;
        } else if (probe_ranges[i].addr == 0x0c53588) {
            col_820 = (u32)data[0x00];
            col_8c0 = (u32)data[0x10];
            got_cols = 1;
        }
        puts_("data "); puts_(probe_ranges[i].name); puts_(" "); put32(probe_ranges[i].addr);
        puts_(" "); puthex(data, probe_ranges[i].len); puts_("\n");
    }
    if (got_dm && got_cols) {
        puts_("probe val_127b520="); put16(val_127b520);
        puts_(" masked="); put16(val_127b520 & 0x1fffU);
        puts_(" col_820="); putnum((i64)col_820);
        puts_(" col_8c0="); putnum((i64)col_8c0); puts_("\n");
    }

    u32 g_ok = 0, g_total = (u32)(sizeof chk_guards / sizeof chk_guards[0]);
    for (u32 i = 0; i < g_total; i++) {
        u8 buf[16];
        if (!cp_bytes(chk_guards[i].address, buf, chk_guards[i].len)) {
            puts_("guard "); put32(chk_guards[i].address); puts_(" READ_FAIL\n");
            read_err++;
            continue;
        }
        if (same(buf, chk_guards[i].bytes, chk_guards[i].len)) {
            g_ok++;
        } else {
            puts_("guard "); put32(chk_guards[i].address); puts_(" MISMATCH ");
            puthex(buf, chk_guards[i].len); puts_("\n");
        }
    }
    puts_("guards "); putnum(g_ok); puts_("/"); putnum(g_total); puts_("\n");

    u32 w_total = (u32)(sizeof chk_words / sizeof chk_words[0]);
    u32 n_stock = 0, n_target = 0, n_other = 0;
    for (u32 i = 0; i < w_total; i++) {
        u8 buf[4];
        if (!cp_bytes(chk_words[i].address, buf, 4)) {
            puts_("site "); put32(chk_words[i].address); puts_(" READ_FAIL\n");
            read_err++;
            continue;
        }
        if (same(buf, chk_words[i].stock, 4)) {
            n_stock++;
        } else if (same(buf, chk_words[i].changed, 4)) {
            n_target++;
        } else {
            puts_("site "); put32(chk_words[i].address); puts_(" OTHER ");
            puthex(buf, 4); puts_("\n");
            n_other++;
        }
    }
    puts_("sites stock="); putnum(n_stock); puts_(" target="); putnum(n_target);
    puts_(" other="); putnum(n_other); puts_(" total="); putnum(w_total); puts_("\n");

    if (read_err) {
        puts_("== level 15 verdict: NOT READY: read error\n");
    } else if (g_ok != g_total) {
        puts_("== level 15 verdict: NOT READY: guard mismatch\n");
    } else if (n_stock == w_total) {
        puts_("== level 15 verdict: READY: all guards and sites stock\n");
    } else if (n_target == w_total) {
        puts_("== level 15 verdict: APPLIED: all guards and sites target\n");
    } else {
        puts_("== level 15 verdict: NOT READY: partial or foreign state\n");
    }

    sys_munmap((void *)m, maplen);
    sys_close((int)fd);
    cam_dmm_free(handle);
}

__attribute__((constructor)) static void hfr_probe_check_ctor(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level 15\n");
    puts_("== level 15: probe_127b520 + check (read-only) hfr_fallback_fx3_v3\n");
    probe_and_check_cp();
    puts_("== done\n");
    sys_close((int)fd);
    out_fd = -1;
}

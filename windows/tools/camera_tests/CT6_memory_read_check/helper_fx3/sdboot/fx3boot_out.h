/* Kit step result output and paths for FX3 7.02 sdboot steps (no libc). */
#ifndef FX3BOOT_OUT_H
#define FX3BOOT_OUT_H
#include "fx3boot_sys.h"

#define S(x) S_(x)
#define S_(x) #x
#ifndef LEVEL
#error "build with -DLEVEL=<n>"
#endif
#define STAGE "/tmp_wbshd/fx3boot"
#define FLASH "/etc/fx3boot"
#define PRELOAD "/etc/ld.so.preload"
#define PRELOAD_TEXT "/etc/fx3boot/fx3boot_hook.so\n"
#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define RUN_LOG "/tmp_wbshd/fx3boot.log"

static int out_fd = -1;
static u64 out_total;
static void putb(const u8 *b, u64 n)
{
    if (out_fd < 0 || out_total >= 524288) return;
    if (n > 524288 - out_total) n = 524288 - out_total;
    for (u64 p = 0; p < n; ) {
        i64 w = sys_write(out_fd, b + p, n - p);
        if (w <= 0) { out_fd = -1; return; }
        p += (u64)w; out_total += (u64)w;
    }
}
static void put(const char *s) { putb((const u8 *)s, slen(s)); }
__attribute__((unused)) static void puttext(const u8 *b, u64 n)
{
    for (u64 i = 0; i < n; i++) { u8 c = b[i]; if (c < 0x20 || c > 0x7e) c = c == '\n' || c == '\t' ? c : '?'; putb(&c, 1); }
}
__attribute__((unused)) static void putn(i64 v)
{
    char t[24];
    if (v < 0) { put("-"); v = -v; }
    utoa((u64)v, t);
    put(t);
}
static int out_begin(const char *title)
{
    i64 fd = sys_open(RESULT_PATH, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 0;
    out_fd = (int)fd;
    put("readcheck 1 level " S(LEVEL) " (FX3 7.02 sdboot): "); put(title); put("\neuid 0\n");
    return 1;
}
static void out_end(void) { put("== done\n"); sys_close(out_fd); out_fd = -1; }

__attribute__((unused)) static i64 slurp(const char *path, u8 *b, u64 cap)
{
    i64 fd = sys_open(path, O_RDONLY, 0), got = 0, r;
    if (fd < 0) return -1;
    while (got < (i64)cap && (r = sys_read(fd, b + got, cap - (u64)got)) > 0) got += r;
    sys_close(fd);
    return got;
}

#endif

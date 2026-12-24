/* Zero-flash RAM-only USB launcher for Sony USB-C 3.0 SSD Slot Redirection.
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * - Writes ONLY inside RAM disk /tmp_wbshd/.
 * - If TARGET_LOG_PATH exists from an earlier run, fetches it into readcheck_result.txt
 *   (up to 24 KB) and unlinks it.
 * - Otherwise stages the embedded AArch64 daemon into TARGET_BIN_PATH and double-forks it.
 */
#include <stddef.h>
#include <stdint.h>

#include "usb_ssd_target.h"
#include "usb_ssd_ram_payload.h"

#define RESULT_PATH  "/tmp_wbshd/readcheck_result.txt"

#define O_RDONLY     0
#define O_WRONLY     1
#define O_CREAT      0x40
#define O_EXCL       0x80
#define O_TRUNC      0x200
#define F_NEW        (O_WRONLY | O_CREAT | O_EXCL)

#define NR_unlinkat  35
#define NR_fchmodat  53
#define NR_geteuid   175
#define AT_FDCWD     (-100)

extern int     open(const char *path, int flags, ...);
extern int     close(int fd);
extern int64_t read(int fd, void *buf, uint64_t count);
extern int64_t write(int fd, const void *buf, uint64_t count);
extern int     fork(void);
extern int     setsid(void);
extern void    _exit(int status);
extern int     execl(const char *path, const char *arg, ...);
extern int     dup2(int oldfd, int newfd);

static int64_t sc6(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    register int64_t x8 __asm__("x8") = nr;
    register int64_t x0 __asm__("x0") = a0;
    register int64_t x1 __asm__("x1") = a1;
    register int64_t x2 __asm__("x2") = a2;
    register int64_t x3 __asm__("x3") = a3;
    register int64_t x4 __asm__("x4") = a4;
    register int64_t x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
    return x0;
}

static void    sys_unlink(const char *p)            { (void)sc6(NR_unlinkat, AT_FDCWD, (int64_t)p, 0, 0, 0, 0); }
static int64_t sys_chmod(const char *p, uint32_t m) { return sc6(NR_fchmodat, AT_FDCWD, (int64_t)p, (int64_t)m, 0, 0, 0); }

static int g_fd = -1;
static uint64_t g_tot = 0;

static void out_raw(const char *p, uint64_t n) {
    if (g_fd < 0) return;
    while (n > 0) {
        int64_t w = write(g_fd, p, n);
        if (w <= 0) { g_fd = -1; return; }
        p += w;
        n -= (uint64_t)w;
        g_tot += (uint64_t)w;
    }
}
static void out_s(const char *s) { uint64_t n = 0; while (s[n]) n++; out_raw(s, n); }
static void out_dec(int64_t v) {
    char b[32];
    int i = 0;
    uint64_t u;
    if (v < 0) { out_raw("-", 1); u = (uint64_t)(-(v + 1)) + 1ULL; }
    else u = (uint64_t)v;
    if (u == 0) { out_raw("0", 1); return; }
    while (u > 0) { b[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) out_raw(&b[--i], 1);
}

static int dump_prev_log(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    out_s("--- PREV USB-C SSD LOG ---\n");
    char buf[1024];
    int total = 0;
    while (total < 24576) {
        int64_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        out_raw(buf, (uint64_t)r);
        total += (int)r;
    }
    close(fd);
    out_s("\n--- END PREV USB-C SSD LOG ---\n");
    return (total > 0);
}

static int stage_daemon(void) {
    sys_unlink(TARGET_BIN_PATH);
    int fd = open(TARGET_BIN_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return -1;
    uint64_t off = 0;
    while (off < USB_SSD_RAM_LEN) {
        int64_t w = write(fd, USB_SSD_RAM_PAYLOAD + off, USB_SSD_RAM_LEN - off);
        if (w <= 0) { close(fd); sys_unlink(TARGET_BIN_PATH); return -2; }
        off += (uint64_t)w;
    }
    close(fd);
    (void)sys_chmod(TARGET_BIN_PATH, 0755);
    return 0;
}

static int spawn_daemon(void) {
    int p1 = fork();
    if (p1 < 0) return -1;
    if (p1 > 0) return 0;
    (void)setsid();
    int p2 = fork();
    if (p2 != 0) _exit(0);

    int dn = open("/dev/null", O_RDONLY);
    if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
    int lf = open(TARGET_LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (lf >= 0) { dup2(lf, 1); dup2(lf, 2); if (lf > 2) close(lf); }
    for (int fd = 3; fd < 64; fd++) close(fd);

    execl(TARGET_BIN_PATH, TARGET_DAEMON_NAME, (char *)0);
    _exit(127);
    return -1;
}

static void run_loader(void) {
    g_fd = open(RESULT_PATH, F_NEW, 0600);
    if (g_fd < 0) return;
    g_tot = 0;

    out_s("readcheck 1 level 95\n");
    int64_t uid = sc6(NR_geteuid, 0, 0, 0, 0, 0, 0);
    out_s("euid "); out_dec(uid); out_s("\n");
    out_s("== "); out_s(TARGET_LABEL); out_s(": RAM-Only USB-C 3.0 SSD (0 flash writes) ==\n");
    if (uid != 0) { out_s("!! ABORT: not root\n"); goto done; }

    if (dump_prev_log(TARGET_LOG_PATH)) {
        sys_unlink(TARGET_LOG_PATH);
        out_s("OUTCOME: USB_SSD_LOG_FETCHED\n");
        goto done;
    }

    int st = stage_daemon();
    out_s("stage bytes="); out_dec(USB_SSD_RAM_LEN); out_s(" rc="); out_dec(st); out_s("\n");
    if (st != 0) { out_s("!! ABORT: stage failed\n"); goto done; }

    int rc = spawn_daemon();
    out_s("spawn rc="); out_dec(rc); out_s("\n");
    if (rc != 0) { out_s("!! ABORT: fork failed\n"); goto done; }

    out_s("OUTCOME: USB_SSD_DAEMON_STARTED\n");

done:
    out_s("== done, bytes written before this line: "); out_dec((int64_t)g_tot); out_s("\n");
    close(g_fd);
    g_fd = -1;
}

__attribute__((constructor))
static void usb_ssd_ram_loader_ctor(void) { run_loader(); }

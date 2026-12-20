/* Clean, hardened RAM-only USB-C 3.0 SSD Slot Redirection Daemon.
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Safety invariants:
 *   - 100% RAM-only: zero flash writes (/usr, /etc, /var, /setting, Backup.bin untouched).
 *   - Zero /dev/mem mappings and zero /proc/udm writes.
 *   - Zero external/unsigned kernel modules: loads only stock Sony /usr/kmod .ko files if missing.
 *   - Zero broad SIGKILL: uses exclusive flock() on TARGET_LOCK_PATH in RAM.
 *   - Opens /dev/sda with O_RDONLY for detection/header check (zero writes from this daemon).
 *   - Validates exact devinfo entry + old_fn == mcmn_drv_rm_open (or already scsi_open).
 *   - Preflights all 5 instruction old-value guards BEFORE writing any code word.
 *   - Applies and reads back all 5 code words BEFORE flipping devinfo[i].open.
 *   - Dual-slot targets refuse if target slot resolves to Slot 1; single-slot targets
 *     require an exact live MCFG match with no blind fallback.
 *   - Power-off / battery pull reverts 100% to factory stock.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "usb_ssd_target.h"

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 1
#endif
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#define PTRACE_SETREGSET 0x4205
#endif
#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

#define USB_PWR_CTRL_PATH \
    "/sys/devices/platform/soc/f1080000.usbs/f10c0000.usb/power/control"

/* Verified across FX3 7.02, FX3A 2.02, A7S III 5.01, and ZV-E1 2.02 */
#define OTGCORE_IOCTL_STOP        0xe304UL
#define OTGCORE_IOCTL_START_HOST  0xe306UL
#define OTGCORE_IOCTL_SET_SPEED   0x4001e30cUL
#define BUSPWR_IOCTL_SET_ROLE     0xf20dUL

struct ssd_aarch64_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct scsi_patch_entry {
    uint64_t off;
    uint32_t orig;
    uint32_t repl;
    const char *tag;
};

static const struct scsi_patch_entry g_patches[5] = {
    { MCMN_PATCH_ADRP_OFF, MCMN_PATCH_ADRP_ORIG, MCMN_PATCH_ADRP_NEW, "ADRP-SDA" },
    { MCMN_PATCH_ADD_OFF,  MCMN_PATCH_ADD_ORIG,  MCMN_PATCH_ADD_NEW,  "ADD-SDA"  },
    { MCMN_PATCH_XFER_OFF, MCMN_PATCH_XFER_ORIG, MCMN_PATCH_XFER_NEW, "1MB-DMA"  },
    { MCMN_PATCH_SPD_OFF,  MCMN_PATCH_SPD_ORIG,  MCMN_PATCH_SPD_NEW,  "V90-720M" },
    { MCMN_PATCH_TYPE_OFF, MCMN_PATCH_TYPE_ORIG, MCMN_PATCH_TYPE_NEW, "SDXC8202" },
};

static volatile sig_atomic_t g_stop = 0;

static void on_term_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void log_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ======================== Optional Verified Tally LED ======================== */
#if TARGET_HAS_VERIFIED_TALLY
typedef int (*osal_valloc_fn)(uint32_t qid, void **out, uint32_t sz, uint32_t prio);
typedef int (*osal_set_src_fn)(void *msg, uint32_t src_qid);
typedef int (*osal_snd_msg_fn)(uint32_t qid, void *msg);
typedef int (*osal_free_msg_fn)(uint32_t qid, void *msg);

static struct {
    void *h;
    osal_valloc_fn valloc;
    osal_set_src_fn set_src;
    osal_snd_msg_fn snd;
    osal_free_msg_fn free_msg;
    int ok;
} g_tally;

static void tally_init(void) {
    g_tally.h = dlopen("/usr/lib/libosal_uipc.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_tally.h) return;
    g_tally.valloc   = (osal_valloc_fn)dlsym(g_tally.h, "osal_valloc_msg_wait");
    g_tally.set_src  = (osal_set_src_fn)dlsym(g_tally.h, "osal_set_msg_src");
    g_tally.snd      = (osal_snd_msg_fn)dlsym(g_tally.h, "osal_snd_msg");
    g_tally.free_msg = (osal_free_msg_fn)dlsym(g_tally.h, "osal_free_msg");
    g_tally.ok = (g_tally.valloc && g_tally.set_src && g_tally.snd && g_tally.free_msg);
}

static void tally_set(int on) {
    if (!g_tally.ok) return;
    static const uint32_t ids[4] = { 0x6a, 0x83, 0x67, 0xd2 };
    for (int i = 0; i < 4; i++) {
        void *msg = NULL;
        if (g_tally.valloc(TARGET_OSAL_TALLY_LED, &msg, 36u, 1u) != 0 || !msg) continue;
        g_tally.set_src(msg, TARGET_OSAL_SRC_QID);
        uint32_t *m = (uint32_t *)msg;
        memset(m, 0, 36u);
        m[0] = 1u;
        m[1] = ids[i];
        m[3] = on ? 1u : 0u;
        m[4] = 0xffffffffu;
        m[5] = 0xffffffffu;
        if (g_tally.snd(TARGET_OSAL_TALLY_LED, msg) != 0) {
            (void)g_tally.free_msg(TARGET_OSAL_TALLY_LED, msg);
        }
    }
}

static void tally_blink(int count, int ms) {
    for (int i = 0; i < count; i++) {
        tally_set(1);
        usleep((useconds_t)ms * 1000u);
        tally_set(0);
        usleep((useconds_t)ms * 1000u);
    }
}
#else
static void tally_init(void) {}
static void tally_set(int on) { (void)on; }
static void tally_blink(int count, int ms) { (void)count; (void)ms; }
#endif

/* ======================== Memory & Process Helpers ======================== */
static int mem_rd(int fd, uint64_t addr, void *buf, size_t n) {
    return (fd >= 0 && pread(fd, buf, n, (off_t)addr) == (ssize_t)n) ? 0 : -1;
}
static int mem_wr(int fd, uint64_t addr, const void *buf, size_t n) {
    return (fd >= 0 && pwrite(fd, buf, n, (off_t)addr) == (ssize_t)n) ? 0 : -1;
}
static int mem_rd16(int fd, uint64_t addr, uint16_t *v) { return mem_rd(fd, addr, v, 2); }
static int mem_rd32(int fd, uint64_t addr, uint32_t *v) { return mem_rd(fd, addr, v, 4); }
static int mem_rd64(int fd, uint64_t addr, uint64_t *v) { return mem_rd(fd, addr, v, 8); }
static int mem_wr32(int fd, uint64_t addr, uint32_t v)  { return mem_wr(fd, addr, &v, 4); }
static int mem_wr64(int fd, uint64_t addr, uint64_t v)  { return mem_wr(fd, addr, &v, 8); }

static int mem_rd_cstr(int fd, uint64_t addr, char *out, size_t cap) {
    if (cap < 2 || addr < 0x10000ULL) return -1;
    out[0] = '\0';
    for (size_t i = 0; i < cap - 1; i++) {
        if (mem_rd(fd, addr + i, &out[i], 1) != 0) {
            out[i] = '\0';
            return (i > 0) ? 0 : -1;
        }
        if (out[i] == '\0') return 0;
    }
    out[cap - 1] = '\0';
    return 0;
}

static int find_im_pid(void) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    int pid = -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int p = atoi(de->d_name);
        if (p <= 1) continue;
        char path[64], cmd[256];
        snprintf(path, sizeof(path), "/proc/%d/cmdline", p);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n <= 0) continue;
        cmd[n] = '\0';
        const char *base = strrchr(cmd, '/');
        base = base ? (base + 1) : cmd;
        if (strcmp(base, "im.elf") == 0) {
            pid = p;
            break;
        }
    }
    closedir(d);
    return pid;
}

static int find_im_libs(int im_pid, uint64_t *out_mcmn, uint64_t *out_mcfg) {
    *out_mcmn = 0;
    *out_mcfg = 0;
    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/maps", im_pid);
    FILE *f = fopen(mp, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0, off = 0;
        char perms[8];
        if (sscanf(line, "%llx-%llx %7s %llx", &s, &e, perms, &off) != 4) continue;
        if (off != 0 || perms[2] != 'x') continue;
        if (!*out_mcmn && strstr(line, "libInfraMediaCommon.so")) *out_mcmn = (uint64_t)s;
        if (!*out_mcfg && strstr(line, "libInfraMediaConfig.so")) *out_mcfg = (uint64_t)s;
    }
    fclose(f);
    return (*out_mcmn != 0) ? 0 : -2;
}

/* ======================== Stock Sony Kernel Module Check ======================== */
static int kmod_is_loaded(const char *mod_name) {
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return 0;
    char line[256];
    size_t nlen = strlen(mod_name);
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, mod_name, nlen) == 0 && (line[nlen] == ' ' || line[nlen] == '\t')) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static void ensure_stock_usb_kmods(void) {
    static const struct { const char *file; const char *name; } mods[] = {
        { "xhci-hcd.ko",      "xhci_hcd"      },
        { "xhci-plat-hcd.ko", "xhci_plat_hcd" },
        { "usb_current.ko",   "usb_current"   },
        { "usb_buspwr.ko",    "usb_buspwr"    },
        { "scsi_mod.ko",      "scsi_mod"      },
        { "sd_mod.ko",        "sd_mod"        },
        { "usb-storage.ko",   "usb_storage"   },
    };
    for (size_t i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        if (kmod_is_loaded(mods[i].name)) continue;
        char path[96];
        snprintf(path, sizeof(path), "/usr/kmod/%s", mods[i].file);
        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
            log_msg("  kmod %s skipped (missing/invalid)", mods[i].file);
            continue;
        }
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        void *buf = malloc((size_t)st.st_size);
        if (!buf) { close(fd); continue; }
        size_t got = 0;
        while (got < (size_t)st.st_size) {
            ssize_t r = read(fd, (uint8_t *)buf + got, (size_t)st.st_size - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == (size_t)st.st_size) {
            long rc = syscall(SYS_init_module, buf, (unsigned long)st.st_size, "");
            log_msg("  kmod %s -> rc=%ld errno=%d", mods[i].file, rc, (rc == 0) ? 0 : errno);
        }
        free(buf);
    }
}

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t w = write(fd, val, strlen(val));
    int e = (w > 0) ? 0 : -errno;
    close(fd);
    return e;
}

/* ======================== Remote /dev/usb/otgcore ioctl ======================== */
static int find_im_otgcore_fd(int im_pid) {
    char fddir[64];
    snprintf(fddir, sizeof(fddir), "/proc/%d/fd", im_pid);
    DIR *fd_d = opendir(fddir);
    if (!fd_d) return -1;
    int found = -1;
    struct dirent *fde;
    while ((fde = readdir(fd_d)) != NULL) {
        if (fde->d_name[0] < '0' || fde->d_name[0] > '9') continue;
        char lp[96], dst[128];
        snprintf(lp, sizeof(lp), "%s/%s", fddir, fde->d_name);
        ssize_t n = readlink(lp, dst, sizeof(dst) - 1);
        if (n > 0) {
            dst[n] = '\0';
            if (strstr(dst, "/dev/usb/otgcore")) {
                found = atoi(fde->d_name);
                break;
            }
        }
    }
    closedir(fd_d);
    return found;
}

static uint64_t find_im_svc0_addr(int im_pid, int fd_mem) {
    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/maps", im_pid);
    FILE *f = fopen(mp, "r");
    if (!f) return 0;
    char line[512];
    uint64_t svc_va = 0;
    uint32_t buf[1024];
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, " r-xp ")) continue;
        if (!strstr(line, "libc-") && !strstr(line, "libc.so")) continue;
        unsigned long long s = 0, e = 0;
        if (sscanf(line, "%llx-%llx", &s, &e) != 2 || e <= s) continue;
        uint64_t scan_end = s + 256ULL * 1024ULL;
        if (scan_end > e) scan_end = e;
        for (uint64_t va = s; va + sizeof(buf) <= scan_end; va += sizeof(buf)) {
            if (mem_rd(fd_mem, va, buf, sizeof(buf)) != 0) break;
            for (size_t i = 0; i < sizeof(buf) / 4u; i++) {
                if (buf[i] == 0xd4000001u) { /* svc #0 */
                    svc_va = va + (uint64_t)i * 4ULL;
                    break;
                }
            }
            if (svc_va) break;
        }
        if (svc_va) break;
    }
    fclose(f);
    return svc_va;
}

static int ptrace_run_ioctl(pid_t tid, uint64_t svc_va, const struct ssd_aarch64_regs *base_regs,
                            int fd, unsigned long req, uint64_t arg, long *out_ret) {
    struct ssd_aarch64_regs r = *base_regs;
    r.pc = svc_va;
    r.regs[0] = (uint64_t)(int64_t)fd;
    r.regs[1] = (uint64_t)req;
    r.regs[2] = arg;
    r.regs[8] = (uint64_t)__NR_ioctl;
    struct iovec iov = { .iov_base = &r, .iov_len = sizeof(r) };
    if (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) return -1;

    for (int phase = 0; phase < 2; phase++) {
        int sig = 0;
        int hit = 0;
        for (int guard = 0; guard < 16; guard++) {
            if (ptrace(PTRACE_SYSCALL, tid, NULL, (void *)(uintptr_t)sig) != 0) return -2;
            int st = 0;
            if (waitpid(tid, &st, __WALL) < 0) return -3;
            if (!WIFSTOPPED(st)) return -4;
            int ws = WSTOPSIG(st);
            if (ws == (SIGTRAP | 0x80)) { hit = 1; break; }
            sig = (ws == SIGSTOP || ws == SIGTRAP) ? 0 : ws;
        }
        if (!hit) return -5;
    }
    if (ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) return -6;
    if (out_ret) *out_ret = (long)(int64_t)r.regs[0];
    return 0;
}

static int remote_otgcore_start_host(int im_pid, int fd_mem, int im_fd) {
    uint64_t svc_va = find_im_svc0_addr(im_pid, fd_mem);
    if (!svc_va || (svc_va & 3ULL) != 0) {
        log_msg("  ptrace: no aligned svc #0 found in im.elf libc");
        return -1;
    }

    pid_t chosen = -1;
    struct ssd_aarch64_regs orig_regs;
    memset(&orig_regs, 0, sizeof(orig_regs));
    int was_erestart = 0;

    char taskdir[64];
    snprintf(taskdir, sizeof(taskdir), "/proc/%d/task", im_pid);
    DIR *td = opendir(taskdir);
    pid_t cand[24];
    int ncand = 0;
    if (td) {
        struct dirent *de;
        while ((de = readdir(td)) != NULL && ncand < 24) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            pid_t t = (pid_t)atoi(de->d_name);
            if (t > 1) cand[ncand++] = t;
        }
        closedir(td);
    }
    if (ncand == 0) cand[ncand++] = (pid_t)im_pid;

    for (int pass = 0; pass < 2 && chosen < 0; pass++) {
        for (int i = 0; i < ncand; i++) {
            pid_t t = cand[i];
            if (ptrace(PTRACE_ATTACH, t, NULL, NULL) != 0) continue;
            int st = 0;
            if (waitpid(t, &st, __WALL) < 0 || !WIFSTOPPED(st)) {
                (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                continue;
            }
            struct ssd_aarch64_regs rr;
            struct iovec iov = { .iov_base = &rr, .iov_len = sizeof(rr) };
            if (ptrace(PTRACE_GETREGSET, t, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
                (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                continue;
            }
            int64_t x0 = (int64_t)rr.regs[0];
            int er = (x0 <= -512 && x0 >= -516);
            if (pass == 0 && er) {
                (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                continue;
            }
            chosen = t;
            orig_regs = rr;
            was_erestart = er;
            break;
        }
    }
    if (chosen < 0) {
        log_msg("  ptrace attach failed errno=%d", errno);
        return -2;
    }

    (void)ptrace(PTRACE_SETOPTIONS, chosen, NULL, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD);

    int rc = -3;
    long r0 = -999, r1 = -999, r2 = -999;
    uint64_t scratch = (orig_regs.sp > 256ULL) ? ((orig_regs.sp - 128ULL) & ~15ULL) : 0ULL;
    uint8_t saved[16], payload[16];
    memset(saved, 0, sizeof(saved));
    memset(payload, 0, sizeof(payload));
    payload[0] = 6u; /* SuperSpeed USB 3.0 */

    if (scratch > 0x10000ULL &&
        mem_rd(fd_mem, scratch, saved, sizeof(saved)) == 0) {
        if (mem_wr(fd_mem, scratch, payload, sizeof(payload)) == 0) {
            int e0 = ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_STOP, 0ULL, &r0);
            int e1 = (e0 == 0) ? ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_SET_SPEED, scratch, &r1) : -1;
            int e2 = (e1 == 0) ? ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_START_HOST, 0ULL, &r2) : -1;
            rc = (e0 == 0 && e1 == 0 && e2 == 0) ? 0 : -4;
        }
        (void)mem_wr(fd_mem, scratch, saved, sizeof(saved));
    }

    if (was_erestart) orig_regs.regs[0] = (uint64_t)(int64_t)-4; /* -EINTR */
    struct iovec iov = { .iov_base = &orig_regs, .iov_len = sizeof(orig_regs) };
    (void)ptrace(PTRACE_SETREGSET, chosen, (void *)(uintptr_t)NT_PRSTATUS, &iov);
    (void)ptrace(PTRACE_DETACH, chosen, NULL, NULL);

    log_msg("  remote ioctl tid=%d fd=%d rc=%d stop=%ld spd6=%ld host=%ld",
            (int)chosen, im_fd, rc, r0, r1, r2);
    return (rc == 0 && r2 == 0) ? 0 : -5;
}

/* ======================== Slot Discovery & Guarded RAM Patch ======================== */
static int discover_target_slot_path(int fd_mem, uint64_t mcfg_base, char *out_path, size_t cap) {
    out_path[0] = '\0';
    char slot1_path[24];
    slot1_path[0] = '\0';
    int found_target = 0;

    if (mcfg_base) {
        uint64_t ins = 0, tbl = 0;
        if (mem_rd64(fd_mem, mcfg_base + MCFG_SINGLETON_PTR_OFF, &ins) == 0 && ins >= 0x10000ULL &&
            mem_rd64(fd_mem, ins + 0x18ULL, &tbl) == 0 && tbl >= 0x10000ULL) {
            for (int i = 0; i < 16; i++) {
                uint64_t ent = tbl + (uint64_t)i * 0x110ULL;
                uint32_t mid = 0xffffu;
                uint16_t devid = 0;
                char path[24];
                memset(path, 0, sizeof(path));
                if (mem_rd32(fd_mem, ent + 0x00ULL, &mid) != 0 || mid == 0xffffu) continue;
                (void)mem_rd16(fd_mem, ent + 0x06ULL, &devid);
                (void)mem_rd(fd_mem, ent + 0x08ULL, path, 20);
                path[20] = '\0';
                if (path[0] == '/') {
                    log_msg("  MCFG[%d] ID=0x%x DEVID=0x%04x PATH=%s", i, mid, devid, path);
                    if (mid == TARGET_SLOT1_ID) {
                        snprintf(slot1_path, sizeof(slot1_path), "%s", path);
                    }
                    if (mid == TARGET_MEDIA_ID) {
                        snprintf(out_path, cap, "%s", path);
                        found_target = 1;
                    }
                }
            }
        }
    }

    if (!found_target) {
#ifdef TARGET_SLOT_FALLBACK
        snprintf(out_path, cap, "%s", TARGET_SLOT_FALLBACK);
        log_msg("  MCFG target 0x%x not read -> using verified fallback %s",
                TARGET_MEDIA_ID, out_path);
#else
        log_msg("  ERR: MCFG target 0x%x not found and no fallback allowed on this model",
                TARGET_MEDIA_ID);
        return -1;
#endif
    }

#if TARGET_REQUIRE_DISTINCT_SLOT1
    if (slot1_path[0] != '\0' && strcmp(out_path, slot1_path) == 0) {
        log_msg("  ERR: target %s collides with Slot 1 (%s) — aborting", out_path, slot1_path);
        return -2;
    }
#endif
    log_msg("  target %s path: %s", TARGET_SLOT_DESC, out_path);
    return 0;
}

static int patch_slot_to_scsi_in_ram(int fd_mem, uint64_t mcmn_base, const char *target_path) {
    uint64_t dev_arr = 0;
    uint32_t dev_cnt = 0;
    if (mem_rd64(fd_mem, mcmn_base + MCMN_DEVINFO_PTR_OFF, &dev_arr) != 0 ||
        mem_rd32(fd_mem, mcmn_base + MCMN_DEVINFO_CNT_OFF, &dev_cnt) != 0) {
        log_msg("  ERR: failed to read libInfraMediaCommon devinfo pointers");
        return -1;
    }
    if (dev_arr < 0x10000ULL || dev_cnt == 0 || dev_cnt > 128u) {
        log_msg("  ERR: invalid devinfo table bounds (arr=0x%llx cnt=%u)",
                (unsigned long long)dev_arr, dev_cnt);
        return -2;
    }

    /* 1. Locate exact single devinfo entry and validate old_fn guard before any writes. */
    uint64_t fn_scsi_open = mcmn_base + MCMN_FN_SCSI_OPEN_OFF;
    uint64_t fn_rm_open   = mcmn_base + MCMN_FN_RM_OPEN_OFF;
    uint64_t match_ent = 0;
    uint64_t match_old = 0;
    int matches = 0;

    for (uint32_t i = 0; i < dev_cnt; i++) {
        uint64_t ent = dev_arr + (uint64_t)i * 0x20ULL;
        uint64_t name_ptr = 0;
        if (mem_rd64(fd_mem, ent, &name_ptr) != 0) continue;
        char name[32];
        if (mem_rd_cstr(fd_mem, name_ptr, name, sizeof(name)) != 0) continue;
        if (strcmp(name, target_path) == 0) {
            uint64_t old_fn = 0;
            if (mem_rd64(fd_mem, ent + 0x18ULL, &old_fn) != 0) return -3;
            match_ent = ent;
            match_old = old_fn;
            matches++;
        }
    }
    if (matches != 1) {
        log_msg("  ERR: expected 1 devinfo entry for %s, found %d", target_path, matches);
        return -4;
    }
    if (match_old != fn_rm_open && match_old != fn_scsi_open) {
        log_msg("  ERR: devinfo open guard mismatch for %s (got 0x%llx, expected rm_open 0x%llx)",
                target_path, (unsigned long long)(match_old - mcmn_base),
                (unsigned long long)MCMN_FN_RM_OPEN_OFF);
        return -5;
    }

    /* 2. Preflight ALL 5 instruction words in mcmn_drv_scsi_open before writing anything. */
    for (int i = 0; i < 5; i++) {
        uint32_t cur = 0;
        if (mem_rd32(fd_mem, mcmn_base + g_patches[i].off, &cur) != 0) {
            log_msg("  ERR: patch %s read failed", g_patches[i].tag);
            return -6;
        }
        if (cur != g_patches[i].orig && cur != g_patches[i].repl) {
            log_msg("  ERR: patch %s guard mismatch got=0x%08x orig=0x%08x",
                    g_patches[i].tag, cur, g_patches[i].orig);
            return -7;
        }
    }

    /* 3. Write & verify all 5 code words first (so devinfo is never flipped on failure). */
    for (int i = 0; i < 5; i++) {
        uint32_t cur = 0;
        if (mem_rd32(fd_mem, mcmn_base + g_patches[i].off, &cur) != 0) return -8;
        if (cur == g_patches[i].orig) {
            if (mem_wr32(fd_mem, mcmn_base + g_patches[i].off, g_patches[i].repl) != 0) {
                log_msg("  ERR: patch %s write failed errno=%d", g_patches[i].tag, errno);
                return -9;
            }
        }
        uint32_t rb = 0;
        if (mem_rd32(fd_mem, mcmn_base + g_patches[i].off, &rb) != 0 || rb != g_patches[i].repl) {
            log_msg("  ERR: patch %s verify failed", g_patches[i].tag);
            return -10;
        }
    }
    log_msg("  scsi_open RAM patch: 5/5 verified (direct /dev/sda + 1MB DMA + V90 + SDXC)");

    /* 4. Redirect devinfo[target].open -> mcmn_drv_scsi_open and read back. */
    if (match_old != fn_scsi_open) {
        if (mem_wr64(fd_mem, match_ent + 0x18ULL, fn_scsi_open) != 0) {
            log_msg("  ERR: devinfo open write failed errno=%d", errno);
            return -11;
        }
    }
    uint64_t rb_fn = 0;
    if (mem_rd64(fd_mem, match_ent + 0x18ULL, &rb_fn) != 0 || rb_fn != fn_scsi_open) {
        log_msg("  ERR: devinfo open verify failed");
        return -12;
    }
    log_msg("  devinfo %s open: 0x%llx -> scsi_open (0x%llx)",
            target_path, (unsigned long long)(match_old - mcmn_base),
            (unsigned long long)MCMN_FN_SCSI_OPEN_OFF);
    return 0;
}


/* ======================== Read-Only Sysfs USB/SSD Diagnostics ======================== */
static int read_sysfs_trim(const char *path, char *out, size_t cap) {
    if (cap < 2) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) { out[0] = '\0'; return -1; }
    out[n] = '\0';
    size_t start = 0;
    while (start < (size_t)n && (out[start] == ' ' || out[start] == '\t' || out[start] == '\r' || out[start] == '\n')) {
        start++;
    }
    size_t end = (size_t)n;
    while (end > start && (out[end - 1] == ' ' || out[end - 1] == '\t' || out[end - 1] == '\r' || out[end - 1] == '\n')) {
        end--;
    }
    if (start > 0) memmove(out, out + start, end - start);
    out[end - start] = '\0';
    return 0;
}

static void log_ssd_usb_diagnostics(void) {
    char vendor[32], model[64], product[64], tmp[64];
    unsigned long max_kb = 0, speed_mbps = 0, vid = 0, pid = 0;
    vendor[0] = '\0'; model[0] = '\0'; product[0] = '\0';

    if (read_sysfs_trim("/sys/block/sda/queue/max_sectors_kb", tmp, sizeof(tmp)) == 0) {
        max_kb = strtoul(tmp, NULL, 10);
    }
    (void)read_sysfs_trim("/sys/block/sda/device/vendor", vendor, sizeof(vendor));
    (void)read_sysfs_trim("/sys/block/sda/device/model", model, sizeof(model));

    DIR *dir = opendir("/sys/bus/usb/devices");
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char p[320];
            snprintf(p, sizeof(p), "/sys/bus/usb/devices/%s/idVendor", de->d_name);
            if (read_sysfs_trim(p, tmp, sizeof(tmp)) != 0) continue;
            unsigned long v = strtoul(tmp, NULL, 16);
            if (v == 0UL || v == 0x1d6bUL) continue; /* skip Linux xHCI root hubs */
            vid = v;
            snprintf(p, sizeof(p), "/sys/bus/usb/devices/%s/idProduct", de->d_name);
            if (read_sysfs_trim(p, tmp, sizeof(tmp)) == 0) pid = strtoul(tmp, NULL, 16);
            snprintf(p, sizeof(p), "/sys/bus/usb/devices/%s/speed", de->d_name);
            if (read_sysfs_trim(p, tmp, sizeof(tmp)) == 0) speed_mbps = strtoul(tmp, NULL, 10);
            snprintf(p, sizeof(p), "/sys/bus/usb/devices/%s/product", de->d_name);
            (void)read_sysfs_trim(p, product, sizeof(product));
            break;
        }
        closedir(dir);
    }

    log_msg("  usb diag: %04lx:%04lx vendor=\"%s\" model=\"%s\" product=\"%s\" speed=%luMbps max_sectors_kb=%lu",
            vid, pid, vendor, model, product, speed_mbps, max_kb);
    if (speed_mbps > 0 && speed_mbps < 5000UL) {
        log_msg("  WARN: USB link negotiated %lu Mbps (< 5000 Mbps) — try a 10 Gbps USB-C cable/enclosure",
                speed_mbps);
    }
}

static int sda_present_ro(void) {
    char tmp[32];
    if (read_sysfs_trim("/sys/block/sda/size", tmp, sizeof(tmp)) != 0) return 0;
    return (strtoull(tmp, NULL, 10) > 0ULL) ? 1 : 0;
}

static void teardown_usb(int otg_fd, int bp_fd) {
    if (otg_fd >= 0) {
        (void)ioctl(otg_fd, OTGCORE_IOCTL_STOP);
        close(otg_fd);
    }
    if (bp_fd >= 0) {
        (void)ioctl(bp_fd, BUSPWR_IOCTL_SET_ROLE, 1UL);
        close(bp_fd);
    }
    (void)write_sysfs_str(USB_PWR_CTRL_PATH, "auto");
}

int main(void) {
    signal(SIGTERM, on_term_signal);
    signal(SIGINT, on_term_signal);

    /* Exclusive RAM lock prevents duplicate daemons without blind SIGKILL. */
    int lock_fd = open(TARGET_LOCK_PATH, O_CREAT | O_RDWR, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        log_msg("another instance already holds %s — exiting", TARGET_LOCK_PATH);
        if (lock_fd >= 0) close(lock_fd);
        return 0;
    }

    log_msg("== %s RAM-Only USB-C 3.0 SSD Recorder (%s) ==", TARGET_LABEL, TARGET_SLOT_DESC);
    log_msg("STATUS: OFFLINE-EMULATED ONLY — not yet tested on physical hardware");
    tally_init();
    tally_blink(2, 100);

    sleep(2);
    int im_pid = find_im_pid();
    uint64_t mcmn_base = 0, mcfg_base = 0;
    int lib_rc = (im_pid > 0) ? find_im_libs(im_pid, &mcmn_base, &mcfg_base) : -1;
    log_msg("[0] im.elf pid=%d lib_rc=%d mcmn=0x%llx mcfg=0x%llx",
            im_pid, lib_rc, (unsigned long long)mcmn_base, (unsigned long long)mcfg_base);
    if (im_pid <= 0 || lib_rc != 0) {
        log_msg("OUTCOME: FAIL_NO_IM_LIBS");
        tally_blink(5, 80);
        return 1;
    }

    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/mem", im_pid);
    int fd_mem = open(mp, O_RDWR);
    if (fd_mem < 0) {
        log_msg("ERR: open %s errno=%d", mp, errno);
        log_msg("OUTCOME: FAIL_IM_MEM");
        return 1;
    }

    /* Ensure stock Sony USB 3.0 Host + SCSI kernel modules are present. */
    log_msg("[1] checking stock Sony USB3/SCSI kernel modules");
    ensure_stock_usb_kmods();

    /* Countdown for user to unplug host PC USB-C cable. */
    log_msg("[2] unplug PC USB-C cable (switching to USB3 host in 6s)");
    for (int s = 6; s > 0 && !g_stop; s--) sleep(1);
    if (g_stop) { close(fd_mem); return 0; }

    int prc = write_sysfs_str(USB_PWR_CTRL_PATH, "on");
    int bp_fd = open("/dev/usb/buspwr", O_RDWR);
    int brc = (bp_fd >= 0) ? ioctl(bp_fd, BUSPWR_IOCTL_SET_ROLE, 2UL) : -1;
    usleep(300000u);

    int host_ok = 0;
    int otg_fd = open("/dev/usb/otgcore", O_RDWR);
    if (otg_fd >= 0) {
        int r0 = ioctl(otg_fd, OTGCORE_IOCTL_STOP);
        uint8_t mode = 6u;
        int r1 = ioctl(otg_fd, OTGCORE_IOCTL_SET_SPEED, &mode);
        int r2 = ioctl(otg_fd, OTGCORE_IOCTL_START_HOST);
        log_msg("  direct host pwr=%d src=%d stop=%d spd6=%d host=%d errno=%d",
                prc, brc, r0, r1, r2, errno);
        host_ok = (r2 == 0);
    } else {
        int im_otg_fd = find_im_otgcore_fd(im_pid);
        log_msg("  otgcore held by im.elf fd=%d (pwr=%d src=%d)", im_otg_fd, prc, brc);
        if (im_otg_fd >= 0) {
            host_ok = (remote_otgcore_start_host(im_pid, fd_mem, im_otg_fd) == 0);
        }
    }
    if (!host_ok) {
        log_msg("OUTCOME: FAIL_USB_HOST");
        teardown_usb(otg_fd, bp_fd);
        close(fd_mem);
        tally_blink(5, 80);
        return 2;
    }

    log_msg("[3] waiting up to 30s for /dev/sda (exFAT USB-C SSD)");
    int sda_ok = 0;
    uint64_t ssd_bytes = 0;
    for (int s = 30; s > 0 && !g_stop; s--) {
        tally_set((s & 1) ? 1 : 0);
        int sfd = open("/dev/sda", O_RDONLY);
        if (sfd >= 0) {
            uint64_t sz = 0;
            if (ioctl(sfd, BLKGETSIZE64, &sz) == 0 && sz > 0) {
                ssd_bytes = sz;
                uint8_t sec0[512];
                if (pread(sfd, sec0, 512, 0) == 512) {
                    int is_exfat = (memcmp(sec0 + 3, "EXFAT   ", 8) == 0);
                    log_msg("  detected /dev/sda %.2f GB sig=%02X%02X p0=%02X exfat=%d",
                            (double)ssd_bytes / (1024.0 * 1024.0 * 1024.0),
                            sec0[510], sec0[511], sec0[446 + 4], is_exfat);
                }
                sda_ok = 1;
                close(sfd);
                log_ssd_usb_diagnostics();
                break;
            }
            close(sfd);
        }
        sleep(1);
    }
    tally_set(0);

    if (!sda_ok) {
        log_msg("OUTCOME: NO_SSD_DETECTED");
        teardown_usb(otg_fd, bp_fd);
        close(fd_mem);
        tally_blink(3, 120);
        return 3;
    }

    log_msg("[4] discovering live target slot & patching im.elf RAM");
    char target_path[24];
    int drc = discover_target_slot_path(fd_mem, mcfg_base, target_path, sizeof(target_path));
    int pr = (drc == 0) ? patch_slot_to_scsi_in_ram(fd_mem, mcmn_base, target_path) : drc;
    close(fd_mem);
    if (pr != 0) {
        log_msg("OUTCOME: FAIL_PATCH_%d", pr);
        teardown_usb(otg_fd, bp_fd);
        tally_blink(5, 80);
        return 4;
    }

    log_msg("OUTCOME: USB_SSD_RAM_ARMED (%s %s -> /dev/sda)", TARGET_SLOT_DESC, target_path);
    tally_blink(3, 100);

    /* Hold otg_fd / bp_fd open until SIGTERM or power-off (battery pull reverts 100% to stock).
     * Read-only edge-triggered /sys/block/sda/size poll logs disconnect/reappear without mutating im.elf. */
    int was_present = 1;
    while (!g_stop) {
        sleep(2);
        int cur_present = sda_present_ro();
        if (cur_present != was_present) {
            log_msg(cur_present ? "INFO: /dev/sda reappeared" : "WARN: /dev/sda disconnected");
            if (cur_present) log_ssd_usb_diagnostics();
            was_present = cur_present;
        }
    }
    teardown_usb(otg_fd, bp_fd);
    return 0;
}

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

struct usb_host_state {
    int otg_fd;
    int bp_fd;
    int remote_started;
    int im_pid;
    int im_otg_fd;
    int usb_touched;
};

struct scsi_patch_backup {
    int active;
    int devinfo_flipped;
    uint8_t word_patched[5];
    uint64_t mcmn_base;
    uint64_t devinfo_open_addr;
    uint64_t orig_open_fn;
    uint64_t new_open_fn;
    char target_path[24];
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

static void log_checkpoint(const char *stage, const char *detail) {
    log_msg("CHECKPOINT: %s (%s)", stage, detail ? detail : "");
    (void)fsync(fileno(stderr));
}

/* ======================== Stage 45 State & Recovery Classification ======================== */
enum start_state_kind {
    START_VERIFIED_STOCK = 0,
    START_PRE_MODIFIED_FULL = 1,
    START_PRE_MODIFIED_PARTIAL = 2,
    START_UNEXPECTED = 3,
};

static const char *start_state_name(enum start_state_kind st) {
    switch (st) {
    case START_VERIFIED_STOCK:       return "VERIFIED_STOCK";
    case START_PRE_MODIFIED_FULL:    return "PRE_MODIFIED_FULL";
    case START_PRE_MODIFIED_PARTIAL: return "PRE_MODIFIED_PARTIAL";
    default:                         return "UNEXPECTED";
    }
}

static enum start_state_kind classify_starting_state(int devinfo_is_stock, int devinfo_is_repl,
                                                     int words_stock, int words_repl,
                                                     int total_words) {
    if (total_words <= 0) return START_UNEXPECTED;
    if (devinfo_is_stock && !devinfo_is_repl && words_stock == total_words && words_repl == 0) {
        return START_VERIFIED_STOCK;
    }
    if (!devinfo_is_stock && devinfo_is_repl && words_repl == total_words && words_stock == 0) {
        return START_PRE_MODIFIED_FULL;
    }
    if ((devinfo_is_stock || devinfo_is_repl) &&
        !(devinfo_is_stock && devinfo_is_repl) &&
        words_stock >= 0 && words_repl >= 0 &&
        (words_stock + words_repl == total_words)) {
        return START_PRE_MODIFIED_PARTIAL;
    }
    return START_UNEXPECTED;
}

enum restore_rc_kind {
    RESTORE_UNKNOWN_EXTERNAL = -8,
    RESTORE_NOTHING_TO_RESTORE = 0,
    RESTORE_VERIFIED = 1,
};

static const char *classify_ram_recovery(int ram_touched, int restore_rc) {
    if (!ram_touched && restore_rc == RESTORE_NOTHING_TO_RESTORE) {
        return "Nothing to restore";
    }
    if (restore_rc == RESTORE_VERIFIED) {
        return "Verified";
    }
    if (restore_rc == RESTORE_UNKNOWN_EXTERNAL) {
        return "Unknown";
    }
    return "Failed";
}

static const char *classify_usb_recovery(int usb_touched, int teardown_rc) {
    if (!usb_touched && teardown_rc == 0) {
        return "Nothing to restore";
    }
    if (teardown_rc == 0) {
        return "Verified";
    }
    return "Failed";
}

static const char *combine_recovery_status(const char *ram_st, const char *usb_st) {
    if (strcmp(ram_st, "Failed") == 0 || strcmp(usb_st, "Failed") == 0) {
        return "Failed";
    }
    if (strcmp(ram_st, "Unknown") == 0 || strcmp(usb_st, "Unknown") == 0) {
        return "Unknown";
    }
    if (strcmp(ram_st, "Verified") == 0 || strcmp(usb_st, "Verified") == 0) {
        return "Verified";
    }
    return "Nothing to restore";
}

static int compute_final_exit_code(int end_exit, const char *recovery_status) {
    if (end_exit != 0) return end_exit;
    if (strcmp(recovery_status, "Failed") == 0) return 5;
    if (strcmp(recovery_status, "Unknown") == 0) return 6;
    return 0;
}

struct ssd_identity {
    uint64_t size_bytes;
    uint64_t vbr_lba;
    uint32_t vol_serial;
    char vendor[32];
    char model[64];
    char sysfs_devpath[160];
    char fs_kind[32];
};

static int ssd_identity_matches(const struct ssd_identity *expected,
                                const struct ssd_identity *current,
                                char *mismatch_reason, size_t cap) {
    if (mismatch_reason && cap > 0) mismatch_reason[0] = '\0';
    if (!expected || !current) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "null_identity");
        return 0;
    }
    if (expected->size_bytes != current->size_bytes) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "size_bytes");
        return 0;
    }
    if (expected->vbr_lba != current->vbr_lba) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "vbr_lba");
        return 0;
    }
    if (expected->vol_serial != current->vol_serial) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "vol_serial");
        return 0;
    }
    if (strcmp(expected->vendor, current->vendor) != 0) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "vendor");
        return 0;
    }
    if (strcmp(expected->model, current->model) != 0) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "model");
        return 0;
    }
    if (strcmp(expected->sysfs_devpath, current->sysfs_devpath) != 0) {
        if (mismatch_reason && cap > 0) snprintf(mismatch_reason, cap, "sysfs_devpath");
        return 0;
    }
    return 1;
}

__attribute__((unused))
static const char *assess_operator_log_report(const char *log_text) {
    if (!log_text || !log_text[0]) return "Unknown";
    int entered_critical = (strstr(log_text, "CHECKPOINT: PRE_USB_HOST") != NULL) ||
                           (strstr(log_text, "CHECKPOINT: PRE_RAM_PATCH") != NULL);
    if (entered_critical) {
        if (strstr(log_text, "CHECKPOINT: POST_RECOVERY") == NULL ||
            strstr(log_text, "RECOVERY_STATUS: ") == NULL ||
            strstr(log_text, "EXIT_CODE: ") == NULL) {
            return "Unknown";
        }
    }
    const char *needle = "RECOVERY_STATUS: ";
    const char *last = NULL;
    const char *p = log_text;
    while ((p = strstr(p, needle)) != NULL) {
        last = p;
        p += strlen(needle);
    }
    if (!last) return "Unknown";
    const char *val = last + strlen(needle);
    size_t len = 0;
    while (val[len] != '\0' && val[len] != '\r' && val[len] != '\n') len++;
    if (len == 8 && memcmp(val, "Verified", 8) == 0) return "Verified";
    if (len == 6 && memcmp(val, "Failed", 6) == 0) return "Failed";
    if (len == 7 && memcmp(val, "Unknown", 7) == 0) return "Unknown";
    if (len == 18 && memcmp(val, "Nothing to restore", 18) == 0) return "Nothing to restore";
    return "Unknown";
}
/* ======================== End Stage 45 Classification ======================== */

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
                            int fd, unsigned long req, uint64_t arg, long *out_ret, int *out_dead) {
    if (out_dead) *out_dead = 0;
    struct ssd_aarch64_regs r = *base_regs;
    r.pc = svc_va;
    r.regs[0] = (uint64_t)(int64_t)fd;
    r.regs[1] = (uint64_t)req;
    r.regs[2] = arg;
    r.regs[8] = (uint64_t)__NR_ioctl;
    struct iovec iov = { .iov_base = &r, .iov_len = sizeof(r) };
    if (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
        int e = errno;
        log_msg("  ptrace ioctl req=0x%lx SETREGSET failed errno=%d", req, e);
        if (out_dead && e == ESRCH) *out_dead = 1;
        return -1;
    }

    for (int phase = 0; phase < 2; phase++) {
        int sig = 0;
        int hit = 0;
        for (int guard = 0; guard < 16; guard++) {
            if (ptrace(PTRACE_SYSCALL, tid, NULL, (void *)(uintptr_t)sig) != 0) {
                int e = errno;
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d PTRACE_SYSCALL failed errno=%d",
                        req, phase, guard, e);
                if (out_dead && e == ESRCH) *out_dead = 1;
                return -2;
            }
            int st = 0;
            if (waitpid(tid, &st, __WALL) < 0) {
                int e = errno;
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d waitpid failed errno=%d",
                        req, phase, guard, e);
                if (out_dead && (e == ECHILD || e == ESRCH)) *out_dead = 1;
                return -3;
            }
            if (WIFEXITED(st)) {
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d tracee exited code=%d",
                        req, phase, guard, WEXITSTATUS(st));
                if (out_dead) *out_dead = 1;
                return -4;
            }
            if (WIFSIGNALED(st)) {
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d tracee killed sig=%d",
                        req, phase, guard, WTERMSIG(st));
                if (out_dead) *out_dead = 1;
                return -4;
            }
            if (!WIFSTOPPED(st)) {
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d unexpected wait status=0x%x",
                        req, phase, guard, st);
                return -4;
            }
            int ws = WSTOPSIG(st);
            if (ws == (SIGTRAP | 0x80)) { hit = 1; break; }
            if (ws == SIGSTOP || ws == SIGTRAP) {
                sig = 0;
            } else {
                log_msg("  ptrace ioctl req=0x%lx phase=%d guard=%d forwarding unrelated stop sig=%d",
                        req, phase, guard, ws);
                sig = ws;
            }
        }
        if (!hit) {
            log_msg("  ptrace ioctl req=0x%lx phase=%d syscall stop guard exhausted", req, phase);
            return -5;
        }
    }
    if (ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
        int e = errno;
        log_msg("  ptrace ioctl req=0x%lx GETREGSET failed errno=%d", req, e);
        if (out_dead && e == ESRCH) *out_dead = 1;
        return -6;
    }
    if (out_ret) *out_ret = (long)(int64_t)r.regs[0];
    return 0;
}

static int ptrace_attach_im_tid(int im_pid, pid_t *out_tid, struct ssd_aarch64_regs *out_regs,
                                int *out_erestart) {
    *out_tid = -1;
    memset(out_regs, 0, sizeof(*out_regs));
    *out_erestart = 0;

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

    int last_err = 0;
    for (int pass = 0; pass < 2 && *out_tid < 0; pass++) {
        for (int i = 0; i < ncand; i++) {
            pid_t t = cand[i];
            if (ptrace(PTRACE_ATTACH, t, NULL, NULL) != 0) {
                last_err = errno;
                continue;
            }
            int st = 0;
            if (waitpid(t, &st, __WALL) < 0) {
                last_err = errno;
                if (last_err != ECHILD && last_err != ESRCH) {
                    (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                }
                continue;
            }
            if (!WIFSTOPPED(st)) {
                log_msg("  ptrace attach tid=%d did not stop (status=0x%x)", (int)t, st);
                if (!WIFEXITED(st) && !WIFSIGNALED(st)) {
                    (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                }
                continue;
            }
            struct ssd_aarch64_regs rr;
            struct iovec iov = { .iov_base = &rr, .iov_len = sizeof(rr) };
            if (ptrace(PTRACE_GETREGSET, t, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
                last_err = errno;
                (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                continue;
            }
            int64_t x0 = (int64_t)rr.regs[0];
            int er = (x0 <= -512 && x0 >= -516);
            if (pass == 0 && er) {
                (void)ptrace(PTRACE_DETACH, t, NULL, NULL);
                continue;
            }
            *out_tid = t;
            *out_regs = rr;
            *out_erestart = er;
            break;
        }
    }
    if (*out_tid < 0) {
        log_msg("  ptrace attach failed errno=%d", last_err);
        return -1;
    }
    if (ptrace(PTRACE_SETOPTIONS, *out_tid, NULL, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) != 0) {
        log_msg("  ptrace SETOPTIONS tid=%d errno=%d", (int)*out_tid, errno);
    }
    return 0;
}

static void ptrace_restore_and_detach(pid_t tid, struct ssd_aarch64_regs *orig_regs,
                                      int was_erestart, int tracee_dead) {
    if (tracee_dead) {
        log_msg("  ptrace tid=%d already exited/signaled; skipping restore/detach", (int)tid);
        return;
    }
    if (was_erestart) orig_regs->regs[0] = (uint64_t)(int64_t)-4; /* -EINTR */
    struct iovec iov = { .iov_base = orig_regs, .iov_len = sizeof(*orig_regs) };
    if (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
        log_msg("  WARN: ptrace restore SETREGSET tid=%d errno=%d", (int)tid, errno);
    }
    if (ptrace(PTRACE_DETACH, tid, NULL, NULL) != 0) {
        log_msg("  WARN: ptrace DETACH tid=%d errno=%d", (int)tid, errno);
    }
}

static int remote_otgcore_start_host(int im_pid, int fd_mem, int im_fd) {
    uint64_t svc_va = find_im_svc0_addr(im_pid, fd_mem);
    if (!svc_va || (svc_va & 3ULL) != 0) {
        log_msg("  ptrace: no aligned svc #0 found in im.elf libc");
        return -1;
    }

    pid_t chosen = -1;
    struct ssd_aarch64_regs orig_regs;
    int was_erestart = 0;
    if (ptrace_attach_im_tid(im_pid, &chosen, &orig_regs, &was_erestart) != 0) {
        return -2;
    }

    int rc = -3;
    int dead = 0;
    long r0 = -999, r1 = -999, r2 = -999;
    uint64_t scratch = (orig_regs.sp > 256ULL) ? ((orig_regs.sp - 128ULL) & ~15ULL) : 0ULL;
    uint8_t saved[16], payload[16];
    memset(saved, 0, sizeof(saved));
    memset(payload, 0, sizeof(payload));
    payload[0] = 6u; /* SuperSpeed USB 3.0 */

    if (scratch > 0x10000ULL &&
        mem_rd(fd_mem, scratch, saved, sizeof(saved)) == 0) {
        if (mem_wr(fd_mem, scratch, payload, sizeof(payload)) == 0) {
            int e0 = ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_STOP, 0ULL, &r0, &dead);
            int e1 = (e0 == 0 && !dead) ? ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_SET_SPEED, scratch, &r1, &dead) : -1;
            int e2 = (e1 == 0 && !dead) ? ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_START_HOST, 0ULL, &r2, &dead) : -1;
            rc = (e0 == 0 && e1 == 0 && e2 == 0) ? 0 : -4;
        }
        if (!dead) (void)mem_wr(fd_mem, scratch, saved, sizeof(saved));
    }

    ptrace_restore_and_detach(chosen, &orig_regs, was_erestart, dead);

    log_msg("  remote ioctl tid=%d fd=%d rc=%d stop=%ld spd6=%ld host=%ld dead=%d",
            (int)chosen, im_fd, rc, r0, r1, r2, dead);
    return (rc == 0 && r2 == 0) ? 0 : -5;
}

static int remote_otgcore_stop(int im_pid, int im_fd) {
    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/mem", im_pid);
    int fd_mem = open(mp, O_RDWR);
    if (fd_mem < 0) {
        log_msg("  remote STOP: open %s errno=%d", mp, errno);
        return -1;
    }
    uint64_t svc_va = find_im_svc0_addr(im_pid, fd_mem);
    close(fd_mem);
    if (!svc_va || (svc_va & 3ULL) != 0) {
        log_msg("  remote STOP: no aligned svc #0 found in im.elf libc");
        return -2;
    }
    pid_t chosen = -1;
    struct ssd_aarch64_regs orig_regs;
    int was_erestart = 0;
    if (ptrace_attach_im_tid(im_pid, &chosen, &orig_regs, &was_erestart) != 0) {
        return -3;
    }
    int dead = 0;
    long r0 = -999;
    int e0 = ptrace_run_ioctl(chosen, svc_va, &orig_regs, im_fd, OTGCORE_IOCTL_STOP, 0ULL, &r0, &dead);
    ptrace_restore_and_detach(chosen, &orig_regs, was_erestart, dead);
    log_msg("  remote STOP tid=%d fd=%d rc=%d stop=%ld dead=%d", (int)chosen, im_fd, e0, r0, dead);
    return (e0 == 0 && r0 == 0) ? 0 : -4;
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

static int restore_slot_from_scsi_in_ram(int im_pid, struct scsi_patch_backup *bk) {
    if (!bk) return RESTORE_NOTHING_TO_RESTORE;
    int any_flag = bk->active || bk->devinfo_flipped;
    for (int i = 0; i < 5; i++) {
        if (bk->word_patched[i]) any_flag = 1;
    }
    if (!any_flag) return RESTORE_NOTHING_TO_RESTORE;
    if (im_pid <= 0) {
        log_msg("  WARN: restore impossible (invalid im_pid=%d)", im_pid);
        return -1;
    }
    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/mem", im_pid);
    int fd_mem = open(mp, O_RDWR);
    if (fd_mem < 0) {
        log_msg("  WARN: restore open %s errno=%d", mp, errno);
        return -1;
    }

    int hard_err = 0;
    int ext_changed = 0;
    int needed_any = 0;
    int restored_any = 0;
    if (bk->devinfo_flipped) {
        needed_any = 1;
        uint64_t cur_fn = 0;
        if (mem_rd64(fd_mem, bk->devinfo_open_addr, &cur_fn) != 0) {
            log_msg("  WARN: restore read devinfo %s failed", bk->target_path);
            hard_err = -2;
        } else if (cur_fn == bk->new_open_fn) {
            if (mem_wr64(fd_mem, bk->devinfo_open_addr, bk->orig_open_fn) != 0) {
                log_msg("  WARN: restore write devinfo %s failed errno=%d", bk->target_path, errno);
                hard_err = -3;
            } else {
                uint64_t rb_fn = 0;
                if (mem_rd64(fd_mem, bk->devinfo_open_addr, &rb_fn) != 0 || rb_fn != bk->orig_open_fn) {
                    log_msg("  WARN: restore verify devinfo %s failed", bk->target_path);
                    hard_err = -4;
                } else {
                    bk->devinfo_flipped = 0;
                    restored_any = 1;
                    log_msg("  restored devinfo %s open -> 0x%llx",
                            bk->target_path, (unsigned long long)(bk->orig_open_fn - bk->mcmn_base));
                }
            }
        } else {
            ext_changed = 1;
            log_msg("  WARN: restore skipped devinfo %s (changed externally: 0x%llx)",
                    bk->target_path, (unsigned long long)cur_fn);
        }
    }

    int words_restored = 0;
    int words_needed = 0;
    for (int i = 0; i < 5; i++) {
        if (!bk->word_patched[i]) continue;
        needed_any = 1;
        words_needed++;
        uint32_t cur = 0;
        uint64_t addr = bk->mcmn_base + g_patches[i].off;
        if (mem_rd32(fd_mem, addr, &cur) != 0) {
            log_msg("  WARN: restore read %s failed", g_patches[i].tag);
            hard_err = -5;
            continue;
        }
        if (cur == g_patches[i].repl) {
            if (mem_wr32(fd_mem, addr, g_patches[i].orig) != 0) {
                log_msg("  WARN: restore write %s failed errno=%d", g_patches[i].tag, errno);
                hard_err = -6;
                continue;
            }
            uint32_t rb = 0;
            if (mem_rd32(fd_mem, addr, &rb) != 0 || rb != g_patches[i].orig) {
                log_msg("  WARN: restore verify %s failed", g_patches[i].tag);
                hard_err = -7;
                continue;
            }
            bk->word_patched[i] = 0;
            words_restored++;
            restored_any = 1;
        } else {
            ext_changed = 1;
            log_msg("  WARN: restore skipped %s (changed externally: 0x%08x)", g_patches[i].tag, cur);
        }
    }
    if (words_needed > 0) {
        log_msg("  restored scsi_open RAM words: %d/%d", words_restored, words_needed);
    }
    close(fd_mem);
    if (hard_err != 0) {
        bk->active = 1;
        return hard_err;
    }
    if (ext_changed != 0) {
        bk->active = 1;
        return RESTORE_UNKNOWN_EXTERNAL;
    }
    bk->active = 0;
    if (needed_any == 0) {
        return RESTORE_NOTHING_TO_RESTORE;
    }
    return restored_any ? RESTORE_VERIFIED : RESTORE_NOTHING_TO_RESTORE;
}

static int patch_slot_to_scsi_in_ram(int fd_mem, uint64_t mcmn_base, const char *target_path,
                                     struct scsi_patch_backup *bk,
                                     enum start_state_kind *out_start_state) {
    memset(bk, 0, sizeof(*bk));
    if (out_start_state) *out_start_state = START_UNEXPECTED;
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

    int devinfo_is_stock = (match_old == fn_rm_open);
    int devinfo_is_repl  = (match_old == fn_scsi_open);

    /* 2. Preflight ALL 5 instruction words in mcmn_drv_scsi_open before writing anything. */
    int words_stock = 0;
    int words_repl = 0;
    for (int i = 0; i < 5; i++) {
        uint32_t cur = 0;
        if (mem_rd32(fd_mem, mcmn_base + g_patches[i].off, &cur) != 0) {
            log_msg("  ERR: patch %s read failed", g_patches[i].tag);
            return -6;
        }
        if (cur == g_patches[i].orig) {
            words_stock++;
        } else if (cur == g_patches[i].repl) {
            words_repl++;
        } else {
            log_msg("  ERR: patch %s guard mismatch got=0x%08x orig=0x%08x",
                    g_patches[i].tag, cur, g_patches[i].orig);
            if (out_start_state) *out_start_state = START_UNEXPECTED;
            return -7;
        }
    }

    enum start_state_kind st = classify_starting_state(
        devinfo_is_stock, devinfo_is_repl, words_stock, words_repl, 5);
    if (out_start_state) *out_start_state = st;
    log_msg("STARTING_STATE: %s", start_state_name(st));

    if (st == START_PRE_MODIFIED_FULL) {
        log_msg("  ERR: target RAM is already fully modified — refusing with zero writes");
        return -14;
    }
    if (st == START_PRE_MODIFIED_PARTIAL) {
        log_msg("  ERR: target RAM is partially modified (devinfo=%s stock=%d repl=%d) — refusing with zero writes",
                devinfo_is_stock ? "stock" : "repl", words_stock, words_repl);
        return -13;
    }
    if (st != START_VERIFIED_STOCK) {
        log_msg("  ERR: target RAM starting state is unexpected — refusing with zero writes");
        return -7;
    }

    bk->mcmn_base = mcmn_base;
    bk->devinfo_open_addr = match_ent + 0x18ULL;
    bk->orig_open_fn = fn_rm_open;
    bk->new_open_fn = fn_scsi_open;
    snprintf(bk->target_path, sizeof(bk->target_path), "%s", target_path);

    /* 3. Write & verify all 5 code words first (so devinfo is never flipped on failure). */
    for (int i = 0; i < 5; i++) {
        uint32_t cur = 0;
        if (mem_rd32(fd_mem, mcmn_base + g_patches[i].off, &cur) != 0) return -8;
        if (cur == g_patches[i].orig) {
            if (mem_wr32(fd_mem, mcmn_base + g_patches[i].off, g_patches[i].repl) != 0) {
                log_msg("  ERR: patch %s write failed errno=%d", g_patches[i].tag, errno);
                return -9;
            }
            bk->word_patched[i] = 1u;
            bk->active = 1;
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
        bk->devinfo_flipped = 1;
        bk->active = 1;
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

/* ======================== Strict exFAT Disk Validation ======================== */
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static int read_sector_checked(int fd, uint64_t disk_bytes, uint64_t lba, uint8_t *out) {
    if (disk_bytes < 512ULL || lba > (disk_bytes - 512ULL) / 512ULL) return -1;
    off_t off = (off_t)(lba * 512ULL);
    return (pread(fd, out, 512, off) == 512) ? 0 : -1;
}

static int is_exfat_vbr(const uint8_t *sec) {
    return (memcmp(sec + 3, "EXFAT   ", 8) == 0);
}

static int validate_exfat_disk(int fd, uint64_t disk_bytes, char *out_kind, size_t kind_cap,
                               uint32_t *out_vol_serial, uint64_t *out_vbr_lba) {
    if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "unknown");
    if (out_vol_serial) *out_vol_serial = 0u;
    if (out_vbr_lba) *out_vbr_lba = 0ULL;
    uint8_t sec0[512];
    if (read_sector_checked(fd, disk_bytes, 0ULL, sec0) != 0) {
        if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "unreadable_lba0");
        return -1;
    }

    /* (a) Superfloppy: exFAT VBR directly at LBA 0. */
    if (is_exfat_vbr(sec0)) {
        if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "superfloppy");
        if (out_vol_serial) *out_vol_serial = rd_le32(sec0 + 0x64);
        if (out_vbr_lba) *out_vbr_lba = 0ULL;
        return 1;
    }

    if (sec0[510] != 0x55u || sec0[511] != 0xaau) {
        if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "no_mbr_sig");
        return 0;
    }

    /* (b) Standard MBR partition entries (4 entries at offset 446). */
    int has_protective_gpt = 0;
    for (int i = 0; i < 4; i++) {
        const uint8_t *pe = sec0 + 446 + i * 16;
        uint8_t ptype = pe[4];
        uint32_t lba_start = rd_le32(pe + 8);
        uint32_t lba_count = rd_le32(pe + 12);
        if (ptype == 0xeeu && lba_start != 0u) {
            has_protective_gpt = 1;
            continue;
        }
        if (ptype == 0u || lba_start == 0u || lba_count == 0u) continue;
        uint8_t vbr[512];
        if (read_sector_checked(fd, disk_bytes, (uint64_t)lba_start, vbr) == 0 && is_exfat_vbr(vbr)) {
            if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "mbr_p%d", i + 1);
            if (out_vol_serial) *out_vol_serial = rd_le32(vbr + 0x64);
            if (out_vbr_lba) *out_vbr_lba = (uint64_t)lba_start;
            return 1;
        }
    }

    /* (c) Protective MBR (0xEE) -> GPT header at LBA 1 (bounded <= 128 entries). */
    if (has_protective_gpt) {
        uint8_t gpt[512];
        if (read_sector_checked(fd, disk_bytes, 1ULL, gpt) == 0 &&
            memcmp(gpt, "EFI PART", 8) == 0) {
            uint64_t entry_lba = rd_le64(gpt + 72);
            uint32_t num_entries = rd_le32(gpt + 80);
            uint32_t entry_size = rd_le32(gpt + 84);
            if (num_entries > 128u) num_entries = 128u;
            if (entry_lba >= 2ULL && entry_size >= 128u && entry_size <= 4096u) {
                for (uint32_t i = 0; i < num_entries; i++) {
                    uint64_t byte_off = entry_lba * 512ULL + (uint64_t)i * (uint64_t)entry_size;
                    if (byte_off > disk_bytes || disk_bytes - byte_off < 128ULL) break;
                    uint8_t ent[128];
                    if (pread(fd, ent, sizeof(ent), (off_t)byte_off) != (ssize_t)sizeof(ent)) break;
                    int zero_guid = 1;
                    for (int g = 0; g < 16; g++) {
                        if (ent[g] != 0u) { zero_guid = 0; break; }
                    }
                    if (zero_guid) continue;
                    uint64_t first_lba = rd_le64(ent + 32);
                    uint64_t last_lba  = rd_le64(ent + 40);
                    if (first_lba == 0ULL || last_lba < first_lba) continue;
                    uint8_t vbr[512];
                    if (read_sector_checked(fd, disk_bytes, first_lba, vbr) == 0 && is_exfat_vbr(vbr)) {
                        if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "gpt_p%u", i + 1u);
                        if (out_vol_serial) *out_vol_serial = rd_le32(vbr + 0x64);
                        if (out_vbr_lba) *out_vbr_lba = first_lba;
                        return 1;
                    }
                }
            }
        }
    }

    if (out_kind && kind_cap > 0) snprintf(out_kind, kind_cap, "non_exfat");
    return 0;
}

/* ======================== UDC Cable Check & Disk Monitors ======================== */
static int check_udc_disconnected(int timeout_sec) {
    int waited = 0;
    for (;;) {
        DIR *dir = opendir("/sys/class/udc");
        if (!dir) {
            log_msg("  udc check: no /sys/class/udc directory (continuing)");
            return 1;
        }
        int saw_state_file = 0;
        int still_attached = 0;
        char attached_name[64];
        char attached_state[64];
        char last_state[64];
        attached_name[0] = '\0';
        attached_state[0] = '\0';
        last_state[0] = '\0';

        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char p[320], st[64];
            snprintf(p, sizeof(p), "/sys/class/udc/%s/state", de->d_name);
            if (read_sysfs_trim(p, st, sizeof(st)) != 0) continue;
            saw_state_file = 1;
            snprintf(last_state, sizeof(last_state), "%s", st);
            if (strcmp(st, "configured") == 0 || strcmp(st, "attached") == 0) {
                still_attached = 1;
                snprintf(attached_name, sizeof(attached_name), "%s", de->d_name);
                snprintf(attached_state, sizeof(attached_state), "%s", st);
                break;
            }
        }
        closedir(dir);

        if (!saw_state_file) {
            log_msg("  udc check: no /sys/class/udc/*/state file (continuing)");
            return 1;
        }
        if (!still_attached) {
            log_msg("  udc check: disconnected (state=%s)", last_state);
            return 1;
        }
        if (waited >= timeout_sec || g_stop) {
            log_msg("  ERR: PC USB cable still connected (udc=%s state=%s)",
                    attached_name, attached_state);
            return 0;
        }
        sleep(1);
        waited++;
    }
}

static int read_sysfs_sda_identity(struct ssd_identity *out,
                                   uint64_t size_bytes, uint64_t vbr_lba,
                                   uint32_t vol_serial, const char *fs_kind) {
    memset(out, 0, sizeof(*out));
    out->size_bytes = size_bytes;
    out->vbr_lba = vbr_lba;
    out->vol_serial = vol_serial;
    if (fs_kind) snprintf(out->fs_kind, sizeof(out->fs_kind), "%s", fs_kind);
    (void)read_sysfs_trim("/sys/block/sda/device/vendor", out->vendor, sizeof(out->vendor));
    (void)read_sysfs_trim("/sys/block/sda/device/model", out->model, sizeof(out->model));
    ssize_t rl = readlink("/sys/block/sda", out->sysfs_devpath, sizeof(out->sysfs_devpath) - 1);
    out->sysfs_devpath[(rl > 0) ? (size_t)rl : 0] = '\0';
    return 0;
}

static int read_current_sda_sysfs(struct ssd_identity *out, const struct ssd_identity *armed) {
    char tmp[32];
    if (read_sysfs_trim("/sys/block/sda/size", tmp, sizeof(tmp)) != 0) return 0;
    uint64_t sectors = (uint64_t)strtoull(tmp, NULL, 10);
    if (sectors == 0ULL) return 0;
    uint64_t bytes = (sectors > (UINT64_MAX / 512ULL)) ? 0ULL : (sectors * 512ULL);
    (void)read_sysfs_sda_identity(out, bytes, armed->vbr_lba, armed->vol_serial, armed->fs_kind);
    return 1;
}

static int scan_other_sd_disk(char *out_name, size_t cap) {
    if (out_name && cap > 0) out_name[0] = '\0';
    DIR *dir = opendir("/sys/block");
    if (!dir) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strncmp(de->d_name, "sd", 2) != 0) continue;
        if (strcmp(de->d_name, "sda") == 0) continue;
        char p[320], tmp[32];
        snprintf(p, sizeof(p), "/sys/block/%s/size", de->d_name);
        if (read_sysfs_trim(p, tmp, sizeof(tmp)) != 0) continue;
        if (strtoull(tmp, NULL, 10) > 0ULL) {
            if (out_name && cap > 0) snprintf(out_name, cap, "%s", de->d_name);
            found = 1;
            break;
        }
    }
    closedir(dir);
    return found;
}

static int teardown_usb(struct usb_host_state *hs) {
    if (!hs || !hs->usb_touched) {
        return 0;
    }
    int err_mask = 0;
    if (hs->otg_fd >= 0) {
        if (ioctl(hs->otg_fd, OTGCORE_IOCTL_STOP) != 0) {
            log_msg("  WARN: teardown otgcore STOP failed errno=%d", errno);
            err_mask |= (1 << 0);
        }
        close(hs->otg_fd);
        hs->otg_fd = -1;
    } else if (hs->remote_started && hs->im_pid > 0 && hs->im_otg_fd >= 0) {
        if (remote_otgcore_stop(hs->im_pid, hs->im_otg_fd) != 0) {
            log_msg("  WARN: teardown remote otgcore STOP failed");
            err_mask |= (1 << 1);
        }
        hs->remote_started = 0;
    }
    if (hs->bp_fd >= 0) {
        if (ioctl(hs->bp_fd, BUSPWR_IOCTL_SET_ROLE, 1UL) != 0) {
            log_msg("  WARN: teardown buspwr SET_ROLE(1) failed errno=%d", errno);
            err_mask |= (1 << 2);
        }
        close(hs->bp_fd);
        hs->bp_fd = -1;
    }
    int prc = write_sysfs_str(USB_PWR_CTRL_PATH, "auto");
    if (prc != 0) {
        log_msg("  WARN: teardown usb power/control auto failed rc=%d", prc);
        err_mask |= (1 << 3);
    }
    return (err_mask == 0) ? 0 : -err_mask;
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

    int im_pid = -1;
    int fd_mem = -1;
    struct usb_host_state hs = {
        .otg_fd = -1,
        .bp_fd = -1,
        .remote_started = 0,
        .im_pid = -1,
        .im_otg_fd = -1,
        .usb_touched = 0,
    };
    struct scsi_patch_backup patch_bk;
    memset(&patch_bk, 0, sizeof(patch_bk));
    struct ssd_identity armed_id;
    memset(&armed_id, 0, sizeof(armed_id));
    enum start_state_kind start_state = START_UNEXPECTED;
    const char *start_state_str = "UNCHECKED";
    char end_reason_buf[64];
    end_reason_buf[0] = '\0';
    const char *end_reason = "UNKNOWN";
    int end_exit = 0;
    int blink_count = 0;
    int blink_ms = 0;

    log_msg("== %s RAM-Only USB-C 3.0 SSD Recorder (%s) ==", TARGET_LABEL, TARGET_SLOT_DESC);
    log_msg("STATUS: OFFLINE-EMULATED ONLY — not yet tested on physical hardware");
    tally_init();
    tally_blink(2, 100);

    sleep(2);
    im_pid = find_im_pid();
    hs.im_pid = im_pid;
    uint64_t mcmn_base = 0, mcfg_base = 0;
    int lib_rc = (im_pid > 0) ? find_im_libs(im_pid, &mcmn_base, &mcfg_base) : -1;
    log_msg("[0] im.elf pid=%d lib_rc=%d mcmn=0x%llx mcfg=0x%llx",
            im_pid, lib_rc, (unsigned long long)mcmn_base, (unsigned long long)mcfg_base);
    if (im_pid <= 0 || lib_rc != 0) {
        log_msg("OUTCOME: FAIL_NO_IM_LIBS");
        end_reason = "FAIL_NO_IM_LIBS";
        end_exit = 1;
        blink_count = 5;
        blink_ms = 80;
        goto cleanup;
    }

    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/mem", im_pid);
    fd_mem = open(mp, O_RDWR);
    if (fd_mem < 0) {
        log_msg("ERR: open %s errno=%d", mp, errno);
        log_msg("OUTCOME: FAIL_IM_MEM");
        end_reason = "FAIL_IM_MEM";
        end_exit = 1;
        goto cleanup;
    }

    /* Ensure stock Sony USB 3.0 Host + SCSI kernel modules are present. */
    log_msg("[1] checking stock Sony USB3/SCSI kernel modules");
    ensure_stock_usb_kmods();

    /* Countdown + UDC state check before switching to host mode. */
    log_msg("[2] unplug PC USB-C cable (switching to USB3 host in 6s)");
    for (int s = 6; s > 0 && !g_stop; s--) sleep(1);
    if (g_stop) {
        end_reason = "SIGNAL_STOP";
        end_exit = 0;
        goto cleanup;
    }

    if (!check_udc_disconnected(10)) {
        log_msg("OUTCOME: REFUSED_USB_HOST_CABLE_ATTACHED");
        end_reason = "REFUSED_USB_HOST_CABLE_ATTACHED";
        end_exit = 2;
        blink_count = 5;
        blink_ms = 80;
        goto cleanup;
    }

    log_checkpoint("PRE_USB_HOST", "switching USB-C to host mode");
    hs.usb_touched = 1;
    int prc = write_sysfs_str(USB_PWR_CTRL_PATH, "on");
    hs.bp_fd = open("/dev/usb/buspwr", O_RDWR);
    int brc = (hs.bp_fd >= 0) ? ioctl(hs.bp_fd, BUSPWR_IOCTL_SET_ROLE, 2UL) : -1;
    usleep(300000u);

    int host_ok = 0;
    hs.otg_fd = open("/dev/usb/otgcore", O_RDWR);
    if (hs.otg_fd >= 0) {
        int r0 = ioctl(hs.otg_fd, OTGCORE_IOCTL_STOP);
        uint8_t mode = 6u;
        int r1 = ioctl(hs.otg_fd, OTGCORE_IOCTL_SET_SPEED, &mode);
        int r2 = ioctl(hs.otg_fd, OTGCORE_IOCTL_START_HOST);
        log_msg("  direct host pwr=%d src=%d stop=%d spd6=%d host=%d errno=%d",
                prc, brc, r0, r1, r2, errno);
        host_ok = (r2 == 0);
    } else {
        hs.im_otg_fd = find_im_otgcore_fd(im_pid);
        log_msg("  otgcore held by im.elf fd=%d (pwr=%d src=%d)", hs.im_otg_fd, prc, brc);
        if (hs.im_otg_fd >= 0) {
            host_ok = (remote_otgcore_start_host(im_pid, fd_mem, hs.im_otg_fd) == 0);
            if (host_ok) hs.remote_started = 1;
        }
    }
    if (!host_ok) {
        log_msg("OUTCOME: FAIL_USB_HOST");
        end_reason = "FAIL_USB_HOST";
        end_exit = 2;
        blink_count = 5;
        blink_ms = 80;
        goto cleanup;
    }

    log_msg("[3] waiting up to 30s for /dev/sda (exFAT USB-C SSD)");
    int sda_ok = 0;
    int sda_refused = 0;
    uint64_t ssd_bytes = 0;
    for (int s = 30; s > 0 && !g_stop; s--) {
        tally_set((s & 1) ? 1 : 0);
        int sfd = open("/dev/sda", O_RDONLY);
        if (sfd >= 0) {
            uint64_t sz = 0;
            if (ioctl(sfd, BLKGETSIZE64, &sz) == 0 && sz > 0) {
                ssd_bytes = sz;
                char fs_kind[32];
                uint32_t vol_serial = 0u;
                uint64_t vbr_lba = 0ULL;
                int ex_rc = validate_exfat_disk(sfd, ssd_bytes, fs_kind, sizeof(fs_kind),
                                                &vol_serial, &vbr_lba);
                log_msg("  detected /dev/sda %.2f GB exfat=%d kind=%s",
                        (double)ssd_bytes / (1024.0 * 1024.0 * 1024.0),
                        (ex_rc > 0) ? 1 : 0, fs_kind);
                close(sfd);
                if (ex_rc <= 0) {
                    sda_refused = 1;
                    break;
                }
                (void)read_sysfs_sda_identity(&armed_id, ssd_bytes, vbr_lba, vol_serial, fs_kind);
                log_msg("SSD_IDENTITY: size=%llu vbr_lba=%llu vol_serial=0x%08x kind=%s vendor=\"%s\" model=\"%s\" devpath=\"%s\"",
                        (unsigned long long)armed_id.size_bytes,
                        (unsigned long long)armed_id.vbr_lba,
                        armed_id.vol_serial,
                        armed_id.fs_kind,
                        armed_id.vendor,
                        armed_id.model,
                        armed_id.sysfs_devpath);
                sda_ok = 1;
                log_ssd_usb_diagnostics();
                break;
            }
            close(sfd);
        }
        sleep(1);
    }
    tally_set(0);

    if (sda_refused) {
        log_msg("OUTCOME: REFUSED_NON_EXFAT_SSD");
        end_reason = "REFUSED_NON_EXFAT_SSD";
        end_exit = 3;
        blink_count = 5;
        blink_ms = 80;
        goto cleanup;
    }

    if (!sda_ok) {
        log_msg("OUTCOME: NO_SSD_DETECTED");
        end_reason = "NO_SSD_DETECTED";
        end_exit = 3;
        blink_count = 3;
        blink_ms = 120;
        goto cleanup;
    }

    log_msg("[4] discovering live target slot & patching im.elf RAM");
    char target_path[24];
    int drc = discover_target_slot_path(fd_mem, mcfg_base, target_path, sizeof(target_path));
    int pr = drc;
    if (drc == 0) {
        log_checkpoint("PRE_RAM_PATCH", target_path);
        pr = patch_slot_to_scsi_in_ram(fd_mem, mcmn_base, target_path, &patch_bk, &start_state);
        start_state_str = start_state_name(start_state);
        char cp_buf[64];
        snprintf(cp_buf, sizeof(cp_buf), "pr=%d state=%s", pr, start_state_str);
        log_checkpoint("POST_RAM_PATCH", cp_buf);
    }
    close(fd_mem);
    fd_mem = -1;
    if (pr != 0) {
        if (pr == -13 || pr == -14) {
            log_msg("OUTCOME: REFUSED_NON_STOCK_START");
            end_reason = "REFUSED_NON_STOCK_START";
        } else {
            log_msg("OUTCOME: FAIL_PATCH_%d", pr);
            snprintf(end_reason_buf, sizeof(end_reason_buf), "FAIL_PATCH_%d", pr);
            end_reason = end_reason_buf;
        }
        end_exit = 4;
        blink_count = 5;
        blink_ms = 80;
        goto cleanup;
    }

    log_msg("OUTCOME: USB_SSD_RAM_ARMED (%s %s -> /dev/sda)", TARGET_SLOT_DESC, target_path);
    tally_blink(3, 100);

    /* Hold loop: monitor /dev/sda disappearance and /dev/sd* re-enumeration.
     * On disconnect or SIGTERM/SIGINT, restore TARGET_SLOT_DESC -> mcmn_drv_rm_open + 5 original words
     * and tear down USB host mode cleanly. */
    int disconnected = 0;
    int identity_changed = 0;
    char last_renum[32];
    last_renum[0] = '\0';
    while (!g_stop) {
        sleep(2);
        char other_sd[32];
        if (scan_other_sd_disk(other_sd, sizeof(other_sd)) &&
            strcmp(other_sd, last_renum) != 0) {
            log_msg("WARN: SSD_RENUMBERED (/dev/%s appeared while %s targets /dev/sda)",
                    other_sd, TARGET_SLOT_DESC);
            snprintf(last_renum, sizeof(last_renum), "%s", other_sd);
        }
        struct ssd_identity cur_id;
        if (!read_current_sda_sysfs(&cur_id, &armed_id)) {
            log_msg("WARN: SSD_DISCONNECTED (/dev/sda disappeared — restoring %s and tearing down)",
                    TARGET_SLOT_DESC);
            if (scan_other_sd_disk(other_sd, sizeof(other_sd))) {
                log_msg("WARN: SSD_RENUMBERED (/dev/%s detected after disconnect)", other_sd);
            }
            disconnected = 1;
            break;
        }
        char mismatch_field[32];
        if (!ssd_identity_matches(&armed_id, &cur_id, mismatch_field, sizeof(mismatch_field))) {
            int vfd = open("/dev/sda", O_RDONLY);
            if (vfd >= 0) {
                uint8_t vbr[512];
                if (read_sector_checked(vfd, cur_id.size_bytes, armed_id.vbr_lba, vbr) == 0 &&
                    is_exfat_vbr(vbr)) {
                    log_msg("  observed vbr vol_serial=0x%08x at lba=%llu",
                            rd_le32(vbr + 0x64), (unsigned long long)armed_id.vbr_lba);
                }
                close(vfd);
            }
            log_msg("WARN: SSD_IDENTITY_CHANGED (field=%s)", mismatch_field);
            identity_changed = 1;
            break;
        }
    }
    end_reason = identity_changed ? "SSD_IDENTITY_CHANGED" :
                 (disconnected ? "SSD_DISCONNECTED" : "SIGNAL_STOP");
    end_exit = 0;

cleanup:
    log_checkpoint("PRE_RECOVERY", end_reason);
    if (fd_mem >= 0) {
        close(fd_mem);
        fd_mem = -1;
    }
    int ram_touched = patch_bk.active ? 1 : 0;
    if (patch_bk.devinfo_flipped) ram_touched = 1;
    for (int i = 0; i < 5; i++) {
        if (patch_bk.word_patched[i]) ram_touched = 1;
    }
    int restore_rc = ram_touched
        ? restore_slot_from_scsi_in_ram(im_pid, &patch_bk)
        : RESTORE_NOTHING_TO_RESTORE;
    int teardown_rc = hs.usb_touched ? teardown_usb(&hs) : 0;

    const char *ram_st = classify_ram_recovery(ram_touched, restore_rc);
    const char *usb_st = classify_usb_recovery(hs.usb_touched, teardown_rc);
    const char *recovery_status = combine_recovery_status(ram_st, usb_st);
    int final_exit = compute_final_exit_code(end_exit, recovery_status);

    log_msg("STARTING_STATE: %s", start_state_str);
    log_msg("END_REASON: %s", end_reason);
    log_msg("RECOVERY_RAM: %s (rc=%d)", ram_st, restore_rc);
    log_msg("RECOVERY_USB: %s (rc=%d)", usb_st, teardown_rc);
    log_msg("RECOVERY_STATUS: %s", recovery_status);
    log_msg("EXIT_CODE: %d", final_exit);
    log_checkpoint("POST_RECOVERY", recovery_status);

    if (blink_count > 0) tally_blink(blink_count, blink_ms);
    close(lock_fd);
    return final_exit;
}

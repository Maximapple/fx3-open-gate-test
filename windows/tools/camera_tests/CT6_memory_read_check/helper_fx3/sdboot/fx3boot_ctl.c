/*
 * fx3boot_ctl: the kit steps that manage the FX3 7.02 start-up loader (-DMODE=...).
 *
 *   MODE_STATUS     read-only. Installed copy, RAM copy, file SHA-256 verification, SD block status, helper log & reports.
 *   MODE_RUN        RAM only. Checks files on RAM disk against build manifest, starts fx3boot_helper from RAM once ("now").
 *   MODE_PLAN       RAM only. Writes chosen plan name to RAM copy (/tmp_wbshd/fx3boot/plan) for MODE_RUN.
 *   MODE_OFF / _ON  FLASH. Creates / removes /etc/fx3boot/off (empty file).
 *   MODE_INSTALL    FLASH. Copies checked files from RAM disk to /etc/fx3boot, verifies each SHA-256, writes /etc/ld.so.preload last.
 *                   Note: at boot time, the plan comes ONLY from FX3BOOT.TXT on the SD card (AGENTS.md § 4).
 *   MODE_UNINSTALL  FLASH. Unlinks /etc/ld.so.preload FIRST, then /etc/fx3boot/ files and RAM staging files.
 */
#include "fx3boot_out.h"
#include "fx3boot_manifest.h"           /* FX3BOOT_BUILD, fx3boot_files[], fx3boot_plans[] */
#include "fx3boot_hookfile.h"           /* fx3boot_hook */

#define MODE_STATUS 1
#define MODE_RUN 2
#define MODE_PLAN 3
#define MODE_OFF 4
#define MODE_ON 5
#define MODE_INSTALL 6
#define MODE_UNINSTALL 7
#ifndef MODE
#error "build with -DMODE=MODE_..."
#endif
#define MAX_FILE (256 * 1024)
#define RUN_DIR "/tmp_wbshd"
#define NR_FILES (sizeof fx3boot_files / sizeof fx3boot_files[0])
#define CLONE_VM 0x100
#define CLONE_VFORK 0x4000

#define MAYBE __attribute__((unused))
MAYBE static u8 big[MAX_FILE];
static char path_a[200], path_b[200];

MAYBE static int known_plan(const u8 *b, i64 n)
{
    for (u64 i = 0; i < sizeof fx3boot_plans / sizeof fx3boot_plans[0]; i++)
        if (n == (i64)slen(fx3boot_plans[i]) && same(b, (const u8 *)fx3boot_plans[i], (u64)n)) return 1;
    return 0;
}

MAYBE static int plan_of(const char *dir, char *out)
{
    u8 b[40];
    out[0] = 0;
    if (!join(path_a, sizeof path_a, dir, "/plan")) return -1;
    i64 n = slurp(path_a, b, sizeof b);
    if (n == -1) return 0;
    if (n < 1 || n > 31 || !known_plan(b, n)) return -1;
    for (i64 i = 0; i < n; i++) out[i] = (char)b[i];
    out[n] = 0;
    return 1;
}

MAYBE static int file_state(const char *dir, const struct fx3boot_file *f)
{
    u8 got[32];
    if (!join(path_a, sizeof path_a, dir, "/") || !join(path_b, sizeof path_b, path_a, f->name)) return -1;
    if (!sys_exists(path_b)) return 0;
    return sha_file(path_b, MAX_FILE, got) == (i64)f->size && same(got, f->sha256, 32) ? 1 : -1;
}

MAYBE static u64 folder_state(const char *dir, int list)
{
    u64 bad = 0;
    for (u64 i = 0; i <= NR_FILES; i++) {
        const struct fx3boot_file *f = i < NR_FILES ? &fx3boot_files[i] : &fx3boot_hook;
        int s = file_state(dir, f);
        if (s != 1) bad++;
        if (list) { put("  "); put(f->name); put(s == 1 ? ": this build's\n" : s == 0 ? ": absent\n" : ": NOT this build's file\n"); }
    }
    return bad;
}

MAYBE static u64 power_on_number(void)
{
    u8 b[32];
    u64 v = 0;
    i64 fd = sys_open("/sys/kernel/debug/suspend_stats", O_RDONLY, 0);
    if (fd < 0) return 0;
    i64 n = sys_read(fd, b, sizeof b);
    sys_close(fd);
    if (n < 10 || !same(b, (const u8 *)"success: ", 9)) return 0;
    for (i64 k = 9; k < n && b[k] >= '0' && b[k] <= '9'; k++) v = v * 10 + (u64)(b[k] - '0');
    return v;
}

MAYBE static int preload_state(int show)
{
    u8 b[256];
    i64 n = slurp(PRELOAD, b, sizeof b);
    if (n == -1) return 0;
    if (n == (i64)(sizeof PRELOAD_TEXT - 1) && same(b, (const u8 *)PRELOAD_TEXT, (u64)n)) return 1;
    if (show) { put("  it holds: "); puttext(b, n > 0 ? (u64)n : 0); put("\n"); }
    return 2;
}

#if MODE == MODE_STATUS || MODE == MODE_UNINSTALL
static int for_names(const char *dir, int (*want)(const char *name), void (*each)(const char *dir, const char *name), int again)
{
    static u8 d[4096];
    static char names[64][64];
    for (int pass = 0; pass < 16; pass++) {
        u64 count = 0;
        i64 fd = sys_open(dir, O_RDONLY | O_DIRECTORY, 0), n;
        if (fd < 0) return pass > 0;
        while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
            for (i64 p = 0; p < n; ) {
                u16 reclen = *(const u16 *)(d + p + 16);
                if (reclen == 0) break;
                const char *nm = (const char *)d + p + 19;
                u64 len = slen(nm);
                if (!(nm[0] == '.' && (nm[1] == 0 || (nm[1] == '.' && nm[2] == 0))) && len < 64 && count < 64 && (!want || want(nm))) {
                    for (u64 k = 0; k <= len; k++) names[count][k] = nm[k];
                    count++;
                }
                p += reclen;
            }
        sys_close(fd);
        for (u64 i = 0; i < count; i++) each(dir, names[i]);
        if (!again || count < 64) break;
    }
    return 1;
}
#endif

#if MODE == MODE_STATUS
static int is_ours(const char *name) { return starts(name, "fx3boot"); }
static int is_report(const char *name) { return starts(name, "fx3boot_"); }
static void list_name(const char *dir, const char *name) { (void)dir; put("  "); put(name); put("\n"); }
static int has_sub(const char *s, u64 len, const char *pat)
{
    u64 pl = slen(pat);
    if (!pl || len < pl) return 0;
    for (u64 i = 0; i + pl <= len; i++)
        if (same((const u8 *)s + i, (const u8 *)pat, pl)) return 1;
    return 0;
}
static void outcome_of(const char *dir, const char *name)
{
    if (!join(path_a, sizeof path_a, dir, "/") || !join(path_b, sizeof path_b, path_a, name)) return;
    i64 n = slurp(path_b, big, sizeof big);
    if (n <= 0) return;
    put("  "); put(name); put(":\n");
    u64 shown = 0, omitted = 0;
    for (i64 a = 0; a < n; ) {
        i64 e = a;
        while (e < n && big[e] != '\n') e++;
        const char *l = (const char *)big + a;
        u64 len = (u64)(e - a);
        int core = len > 5 && (starts(l, "DONE") || starts(l, "NOTHING") || starts(l, "NOT DONE") || starts(l, "VERDICT")
                               || starts(l, "UNDO") || starts(l, "== level") || starts(l, "lm ") || starts(l, "other "));
        int diag = !core && len > 5 && (starts(l, "!!") || has_sub(l, len, "DIFFERS") || has_sub(l, len, " OTHER")
                                        || has_sub(l, len, "NOT READY"));
        if (core || diag) {
            if (diag && shown >= 24) omitted++;
            else {
                if (diag) shown++;
                put("    "); puttext(big + a, len > 300 ? 300 : len); put("\n");
            }
        }
        a = e + 1;
    }
    if (omitted) {
        put("    ... ("); putn((i64)omitted); put(" more diagnostic line(s) omitted; full report in ");
        put(dir); put("/"); put(name); put(")\n");
    }
}

static void run(void)
{
    char plan[32];
    if (!out_begin("status of the start-up loader, build " FX3BOOT_BUILD "; read-only")) return;
    put("power-on number (completed suspends; 0 = cold boot or not readable): "); putn((i64)power_on_number()); put("\n");
    int p = preload_state(0);
    put(PRELOAD ": "); put(p == 0 ? "absent (as the firmware ships it)\n" : p == 1 ? "this loader's line: the start-up hook is INSTALLED\n" : "holds something that is not this loader's line\n");
    if (p == 2) preload_state(1);
    put("installed copy, " FLASH ":");
    if (!sys_exists(FLASH)) put(" absent\n");
    else {
        put("\n");
        u64 bad = folder_state(FLASH, 1);
        put("  off switch (" FLASH "/off): "); put(sys_exists(FLASH "/off") ? "SET: the hook starts nothing\n" : "not set\n");
        put("  Rule A counter (" FLASH "/nosd): "); put(sys_exists(FLASH "/nosd") ? "SET (1 no-card cold boot)\n" : "absent\n");
        put("  Rule B counters: try1="); put(sys_exists(FLASH "/try1") ? "SET" : "absent");
        put(" try2="); put(sys_exists(FLASH "/try2") ? "SET\n" : "absent\n");
        put(bad ? "  => the installed copy is NOT complete: the hook starts nothing\n" : "  => every file is this build's\n");
    }
    put("RAM copy, " STAGE ":");
    if (!sys_exists(STAGE)) put(" absent\n");
    else {
        put("\n");
        u64 bad = folder_state(STAGE, 1);
        int s = plan_of(STAGE, plan);
        put("  plan: "); put(s == 1 ? plan : s == 0 ? "none" : "NOT a known plan"); put("\n");
        put(bad ? "  => not complete\n" : "  => every file is this build's\n");
    }
    put("the helper's reports of its last run (RAM):\n");
    for_names(RUN_DIR, is_report, outcome_of, 0);
    put("the helper's log (RAM, the last 6000 characters):\n");
    i64 n = slurp(RUN_LOG, big, sizeof big);
    if (n == -1) put("  (none: the helper has not run since the battery was last out)\n");
    else if (n >= 0) puttext(big + (n > 6000 ? n - 6000 : 0), (u64)(n > 6000 ? 6000 : n));
    put("the loader's names on the RAM disk:\n");
    for_names(RUN_DIR, is_ours, list_name, 0);
    put("SD card block nodes (read-only; boot plan comes from FX3BOOT.TXT on the card):\n");
    {
        int a = sys_exists("/dev/mmcb1"), b = sys_exists("/dev/mmcb");
        if (a || b) { put("  present: "); put(a ? "/dev/mmcb1" : "/dev/mmcb"); put(a && b ? " and /dev/mmcb\n" : "\n"); }
        else put("  absent (/dev/mmcb1 and /dev/mmcb are absent)\n");
    }
    put("DONE: status read; nothing was written\n");
    out_end();
}
#endif

#if MODE == MODE_RUN
#define BUSY "/tmp_wbshd/fx3boot.busy"
__attribute__((noinline, noreturn)) static void child(void)
{
    static const u64 none = 0;
    static const char *const argv[] = { STAGE "/fx3boot_helper", STAGE, "usb", FX3BOOT_BUILD, "now", 0 };
    static const char *const envp[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/", 0 };
    for (int fd = 0; fd < 1024; fd++) sys_close(fd);
    if (sys_open("/dev/null", O_RDWR, 0) == 0) { sc(NR_dup3, 0, 1, 0, 0, 0, 0); sc(NR_dup3, 0, 2, 0, 0, 0, 0); }
    sc(NR_rt_sigprocmask, 2, (i64)&none, 0, 8, 0, 0);
    sc(NR_setsid, 0, 0, 0, 0, 0, 0);
    sc(NR_execve, (i64)(STAGE "/fx3boot_helper"), (i64)argv, (i64)envp, 0, 0, 0);
    sc(NR_exit_group, 127, 0, 0, 0, 0, 0);
    for (;;) { }
}

static void run(void)
{
    char plan[32];
    if (!out_begin("start the helper once, now, from the RAM copy (" STAGE "), build " FX3BOOT_BUILD "; no flash is written")) return;
    u64 bad = folder_state(STAGE, 1);
    int s = plan_of(STAGE, plan);
    if (bad) put("!! the RAM copy is not complete (send the loader's files first); nothing is written and nothing is started\n");
    else if (s != 1) put("!! no known plan is chosen on the RAM disk (run a plan step first); nothing is written and nothing is started\n");
    else {
        if (sys_exists(BUSY)) put("note: " BUSY " is there: a helper may still be at work\n");
        i64 pid = sc(NR_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0, 0);
        if (pid == 0) child();
        if (pid < 0) { put("NOT DONE: the helper could not be started ("); putn(pid); put(")\n"); }
        else {
            int status = -1;
            i64 w = sc(NR_wait4, pid, (i64)&status, 0, 0, 0, 0);
            put("DONE: the helper ran from the RAM copy with plan "); put(plan);
            put(" (pid "); putn(pid); put(", wait "); putn(w); put(", status "); putn(status); put(")\n");
        }
    }
    out_end();
}
#endif

__attribute__((unused)) static int place(const char *to, const u8 *bytes, u64 n, int mode)
{
    static u8 back[MAX_FILE];
    static char tmp[200];
    if (!join(tmp, sizeof tmp, to, ".new")) return 0;
    i64 fd = sys_open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return 0;
    i64 w = n ? sys_write(fd, bytes, n) : 0;
    sc(NR_fsync, fd, 0, 0, 0, 0, 0);
    sys_close(fd);
    if (w != (i64)n || slurp(tmp, back, sizeof back) != (i64)n || !same(back, bytes, n)) { sys_unlink(tmp); return 0; }
    if (sc(NR_renameat, AT_FDCWD, (i64)tmp, AT_FDCWD, (i64)to, 0, 0) < 0) { sys_unlink(tmp); return 0; }
    return 1;
}

#if MODE == MODE_PLAN
static void run(void)
{
    static const char name[] = PLAN_NAME;
    if (!out_begin("choose the plan " PLAN_NAME " for RAM-only run, on the RAM copy; no flash is written")) return;
    if (!known_plan((const u8 *)name, (i64)(sizeof name - 1))) put("!! " PLAN_NAME " is not a plan of this build; nothing is written\n");
    else if (!sys_exists(STAGE)) put("!! there is no RAM copy of the loader (send its files first); nothing is written\n");
    else if (place(STAGE "/plan", (const u8 *)name, sizeof name - 1, 0600))
        put("DONE: the RAM copy's plan is " PLAN_NAME " (written and read back)\n");
    else put("NOT DONE: the plan file could not be written\n");
    out_end();
}
#endif

#if MODE == MODE_OFF || MODE == MODE_ON
static void run(void)
{
    if (!out_begin(MODE == MODE_OFF ? "switch the start-up hook off (" FLASH "/off)" : "switch the start-up hook on again (remove " FLASH "/off)")) return;
    if (!sys_exists(FLASH)) put("!! the loader is not installed (" FLASH " is absent); nothing is written\n");
#if MODE == MODE_OFF
    else if (sys_exists(FLASH "/off")) put("NOTHING TO DO: the off switch is already set\n");
    else if (place(FLASH "/off", (const u8 *)"", 0, 0600) && sys_exists(FLASH "/off")) put("DONE: the off switch is set: no plan is applied until it is removed\n");
    else put("NOT DONE: the off switch could not be made\n");
#else
    else if (!sys_exists(FLASH "/off")) put("NOTHING TO DO: the off switch is not set\n");
    else { sys_unlink(FLASH "/off"); put(sys_exists(FLASH "/off") ? "NOT DONE: the off switch could not be removed\n" : "DONE: the off switch is removed\n"); }
#endif
    out_end();
}
#endif

#if MODE == MODE_INSTALL || MODE == MODE_UNINSTALL
static void fsync_dir(const char *path)
{
    i64 dfd = sys_open(path, O_RDONLY | O_DIRECTORY, 0);
    if (dfd >= 0) { sys_fsync(dfd); sys_close(dfd); }
}
#endif

#if MODE == MODE_INSTALL
static int copy_one(const struct fx3boot_file *f)
{
    u8 got[32];
    if (!join(path_a, sizeof path_a, STAGE "/", f->name)) return 0;
    i64 n = slurp(path_a, big, sizeof big);
    if (n != (i64)f->size) return 0;
    static char to[200];
    if (!join(to, sizeof to, FLASH "/", f->name) || !place(to, big, (u64)n, 0700)) return 0;
    return sha_file(to, MAX_FILE, got) == (i64)f->size && same(got, f->sha256, 32);
}

static void run(void)
{
    if (!out_begin("INSTALL the start-up loader, build " FX3BOOT_BUILD ": copies to flash (" FLASH ") and writes " PRELOAD)) return;
    int p = preload_state(1);
    u64 bad = folder_state(STAGE, 1);
    if (bad) put("!! the RAM copy is not complete (send the loader's files first); nothing is written\n");
    else if (p == 2) put("!! " PRELOAD " holds something that is not this loader's line (shown above): run the uninstall step first; nothing is written\n");
    else if (!power_on_number()) put("!! the kernel's count of suspends cannot be read or is 0: install from a resumed state; nothing is written\n");
    else {
        int had_preload = (p == 1);
        int ok = 1;
        if (had_preload) {
            sys_unlink(PRELOAD);
            sys_unlink(PRELOAD ".new");
            fsync_dir("/etc");
            if (preload_state(0) != 0) {
                put("NOT DONE: " PRELOAD " could not be removed before reinstall; nothing was copied\n");
                ok = 0;
            }
        }
        if (ok) {
            sys_unlink(FLASH "/nosd");
            sys_unlink(FLASH "/try1");
            sys_unlink(FLASH "/try2");
            i64 r = sys_mkdir(FLASH, 0700);
            ok = r == 0 || r == -EEXIST;
            if (!ok) { put("!! the folder " FLASH " could not be made ("); putn(r); put(")\n"); }
            for (u64 i = 0; ok && i <= NR_FILES; i++) {
                const struct fx3boot_file *f = i < NR_FILES ? &fx3boot_files[i] : &fx3boot_hook;
                ok = copy_one(f);
                put("  "); put(f->name); put(ok ? ": copied to flash, read back, SHA-256 as built\n" : ": !! the copy on flash is not as built\n");
            }
            if (ok) {
                fsync_dir(FLASH);
                if (folder_state(FLASH, 0)) { ok = 0; put("!! the installed copy does not check out as a whole\n"); }
            }
            if (!ok) put("NOT DONE: the copy failed; " PRELOAD " is not present, so nothing of this is used. Run the uninstall step, then start again\n");
            else if (!place(PRELOAD, (const u8 *)PRELOAD_TEXT, sizeof PRELOAD_TEXT - 1, 0644) || (fsync_dir("/etc"), preload_state(0) != 1))
                put("NOT DONE: " PRELOAD " could not be written; the files are on flash but nothing uses them. Run the uninstall step\n");
            else if (had_preload) { put("DONE: the start-up loader of build " FX3BOOT_BUILD " is REINSTALLED (" PRELOAD " removed first, written last)\n"); }
            else { put("DONE: the start-up loader is INSTALLED (plan selected at boot via FX3BOOT.TXT on SD card)\n"); }
        }
    }
    out_end();
}
#endif

#if MODE == MODE_UNINSTALL
static void remove_in(const char *dir, const char *name)
{
    if (join(path_a, sizeof path_a, dir, "/") && join(path_b, sizeof path_b, path_a, name)) sys_unlink(path_b);
}
static int is_mark(const char *name) { return starts(name, "fx3boot"); }

static void run(void)
{
    if (!out_begin("UNINSTALL the start-up loader: removes " PRELOAD " first, then " FLASH)) return;
    int p = preload_state(1);
    put(PRELOAD ": "); put(p == 0 ? "was absent\n" : p == 1 ? "held this loader's line\n" : "held something else (shown above)\n");
    sys_unlink(PRELOAD);
    sys_unlink(PRELOAD ".new");
    fsync_dir("/etc");
    int listed = for_names(FLASH, 0, remove_in, 1);
    sys_rmdir(FLASH);
    fsync_dir("/etc");
    put(FLASH ": "); put(listed ? "its files and the folder removed\n" : "was absent\n");
    for_names(STAGE, 0, remove_in, 1);
    sys_rmdir(STAGE);
    for_names("/tmp_wbshd", is_mark, remove_in, 1);
    if (sys_exists(PRELOAD) || sys_exists(FLASH))
        put("NOT DONE: something could not be removed (" PRELOAD " or " FLASH " is still there); run this step again\n");
    else put("DONE: " PRELOAD " and " FLASH " are gone: the camera starts its programs as the firmware ships it\n");
    out_end();
}
#endif

__attribute__((constructor)) static void fx3boot_ctl(void) { run(); }

"""Build the FX3 7.02 start-up loader ("sdboot") and its kit steps. Offline; nothing is sent anywhere.

  FX3_DEV=/path/to/0700_part_image/dev python3 -B build_fx3boot.py [--regen]

What it makes, in this folder:
  fx3boot_mp_gen.c            helper/readcheck.c with MP_EDITS (levels 18 to 20 for a process OUTSIDE im.elf)
  fx3boot_read_out_gen.c      helper_fx3/fx3read.c with OUT_EDITS (read-only check X61 for a process OUTSIDE im.elf)
  libJit_fx3_X60,X62..X71     encoder steps outside im.elf
  libJit_fx3_X61.so           read-only check outside im.elf (imports libsencore.so -> fx3boot_cp.so)
  fx3boot_cp.so               fx3boot_cp.c (soname libsencore.so)
  fx3boot_plans.h             build name and compiled-in plan allowlist for fx3boot_helper
  fx3boot_helper              static freestanding AArch64 binary (no PT_INTERP, no dynamic libs)
  fx3boot_manifest.h          build name, payload files (size + SHA-256), plan names
  fx3boot_hook.so             fx3boot_hook.c (holds fx3boot_manifest.h)
  fx3boot_hookfile.h          fx3boot_hook.so size + SHA-256 for MODE_INSTALL / MODE_STATUS
  put/*.h, libJit_fx3_W*.so   kit steps W1.. (stage pieces to RAM), W30 (run now), W40..W42, W50..W60
  fx3boot_pins.json           all built files and kit step pins (SHA-256 + size + description)

The coprocessor step libraries (L5, L16, S16, H5, N16, K16) are copied byte-for-byte
from .. and verified against fx3_run.py's pinned SHA-256s.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent                                  # helper_fx3
HELPER = KIT.parent / "helper"
REPO = KIT.parents[4]
BUILD = "fx3boot_v1"
LIMIT = 65520
CHUNK = 56000


def _default_zig():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    try:
        import ziglang  # noqa: F401
        return [sys.executable, "-m", "ziglang", "cc"]
    except ImportError:
        return [str(REPO / "work/venv_zig/Scripts/python.exe"), "-m", "ziglang", "cc"]


ZIG = _default_zig()
DEV = Path(os.environ["FX3_DEV"]) if os.environ.get("FX3_DEV") else REPO / "work/extracted/fx3_702/0700_part_image/dev"

FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
    "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
    "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
]
HELPER_FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
    "-fno-asynchronous-unwind-tables", "-static", "-Wl,--build-id=none", "-g0", "-s",
]

MP_DESIGN_2560 = "expected_mp_ogfile2560_hs_s_fx3_v3.h"
MP_DESIGN_2560_V1 = "expected_mp_ogfile2560_hs_s_fx3_v1.h"
MP_DESIGN_4224 = "expected_mp_ogfile4224_fx3_v1.h"
MP_DESIGN_4224_NM = "expected_mp_ogfile4224nm_fx3_v1.h"
MP_DESIGN_4224_R300 = "expected_mp_ogfile4224r300_fx3_v1.h"
MP_DESIGN_SI2560 = "expected_mp_ogfilesi2560_fx3_v2.h"

KIT_STEPS = ("L5", "L16", "S16", "H5", "N16", "K16")

# name -> (steps, put-back steps on failure / warm card-out, is_read)
PLANS = {
    "check":        (("X61",), (), 1),
    "og2560":       (("L5", "L16", "X62", "S16"), ("X63",), 0),
    "og2560si":     (("L5", "L16", "X62", "X70", "S16"), ("X71", "X63"), 0),
    "og2560nometa": (("L5", "L16", "X66", "S16"), ("X63",), 0),
    "og4224":       (("N16", "H5", "K16", "X64", "S16"), ("X65",), 0),
    "og4224nometa": (("N16", "H5", "K16", "X67", "S16"), ("X65",), 0),
    "og4224r300":   (("N16", "H5", "K16", "X68", "S16"), ("X69",), 0),
    "realrows":     (("H5", "L16", "X62", "S16"), ("X63",), 0),
    "realrowssi":   (("H5", "L16", "X62", "X70", "S16"), ("X71", "X63"), 0),
}

PAYLOAD = (
    "fx3boot_helper", "fx3boot_cp.so", "fx3boot_hook.so",
    "libJit_fx3_X61.so",
    "libJit_fx3_X60.so", "libJit_fx3_X62.so", "libJit_fx3_X63.so",
    "libJit_fx3_X64.so", "libJit_fx3_X65.so",
    "libJit_fx3_X66.so", "libJit_fx3_X67.so",
    "libJit_fx3_X68.so", "libJit_fx3_X69.so",
    "libJit_fx3_X70.so", "libJit_fx3_X71.so",
    "libJit_fx3_L5.so", "libJit_fx3_L16.so", "libJit_fx3_S16.so",
    "libJit_fx3_H5.so", "libJit_fx3_N16.so", "libJit_fx3_K16.so",
)

CTL = (
    ("W30", "MODE_RUN", None, "RAM only: start the start-up loader's helper once, now, from the RAM copy (the chosen plan); no flash is written"),
    ("W40", "MODE_INSTALL", None, "FLASH: install the start-up loader (copies its checked files to /etc/fx3boot and writes /etc/ld.so.preload)"),
    ("W41", "MODE_UNINSTALL", None, "FLASH: uninstall the start-up loader (removes /etc/ld.so.preload first, then /etc/fx3boot and RAM marks)"),
    ("W42", "MODE_STATUS", None, "read-only: status of the start-up loader (what is installed, RAM staging, helper log & reports)"),
    ("W50", "MODE_PLAN", "check", "RAM only: choose the helper's plan for W30: check (read-only X61 from outside im.elf)"),
    ("W51", "MODE_PLAN", "og2560", "RAM only: choose the helper's plan for W30: og2560 (3840x2560 open gate 24p/25p/30p NTSC/PAL)"),
    ("W52", "MODE_PLAN", "og2560si", "RAM only: choose the helper's plan for W30: og2560si (3840x2560 + XAVC S-I 4K)"),
    ("W53", "MODE_PLAN", "og2560nometa", "RAM only: choose the helper's plan for W30: og2560nometa (3840x2560 without MP4 headers)"),
    ("W54", "MODE_PLAN", "og4224", "RAM only: choose the helper's plan for W30: og4224 (4224x2816 open gate)"),
    ("W55", "MODE_PLAN", "og4224nometa", "RAM only: choose the helper's plan for W30: og4224nometa (4224x2816 without MP4 headers)"),
    ("W56", "MODE_PLAN", "og4224r300", "RAM only: choose the helper's plan for W30: og4224r300 (4224x2816 300 Mbps)"),
    ("W57", "MODE_PLAN", "realrows", "RAM only: choose the helper's plan for W30: realrows (4224x2816 sensor into 3840x2560)"),
    ("W58", "MODE_OFF", None, "FLASH (one empty file): switch the start-up hook off (/etc/fx3boot/off)"),
    ("W59", "MODE_ON", None, "FLASH: switch the start-up hook on again (removes /etc/fx3boot/off)"),
    ("W60", "MODE_PLAN", "realrowssi", "RAM only: choose the helper's plan for W30: realrowssi (realrows + XAVC S-I 4K)"),
)

APP_HELPERS = r'''/* ---- FX3 start-up loader, "outside" build (helper_fx3/sdboot/build_fx3boot.py). This library does NOT run inside im.elf:
 * it finds the one process named APP_COMM and reaches that process's MP_LIB through /proc/<pid>/maps and /proc/<pid>/mem. */
#define APP_COMM "im.elf"
static char app_maps[48], app_mem[48];
static i64 app_pid;
static int app_pm = -1;

__attribute__((noinline)) static int app_get(u64 addr, u8 *out, u32 len)
{
    return app_pm >= 0 && sc(67, app_pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

static void app_path(char *dst, const char *pid, const char *tail)
{
    static const char head[] = TEST_ROOT "/proc/";
    u64 k = 0;
    for (u64 i = 0; head[i]; i++) dst[k++] = head[i];
    for (u64 i = 0; pid[i] && i < 11; i++) dst[k++] = pid[i];
    for (u64 i = 0; tail[i]; i++) dst[k++] = tail[i];
    dst[k] = 0;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = APP_COMM;
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open("/proc", F_DIR, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                app_path(p, nm, "/comm");
                i64 cf = sys_open(p, F_RDONLY, 0);
                if (cf >= 0) {
                    i64 r = sys_read((int)cf, c, sizeof c - 1);
                    sys_close((int)cf);
                    if (r > 0 && c[r - 1] == '\n') r--;
                    int eq = r == (i64)(sizeof want - 1);
                    for (i64 k = 0; eq && k < r; k++) if (c[k] != want[k]) eq = 0;
                    if (eq) { if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k]; count++; }
                }
            }
            q += *(const unsigned short *)(d + q + 16);
        }
    sys_close((int)fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    app_path(app_maps, one, "/maps");
    app_path(app_mem, one, "/mem");
    return 1;
}

#if LEVEL == 18
static int app_lm_check(u64 lo, u64 hi, struct mp_tally *y)
{
    int all = 1;
    i64 pm = sys_open(app_mem, F_RDONLY, 0);
    if (pm < 0) { puts_("!! the camera application's memory file could not be opened "); putnum(pm); puts_("\n"); return 0; }
    app_pm = (int)pm;
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        if (e->len > 16 || e->off + e->len > hi - lo || !app_get(lo + e->off, got, e->len)) {
            puts_("  lm entry "); mp_putx(e->off); puts_(" !! could not be read from the camera application's memory\n"); y->other++; all = 0; continue;
        }
        mp_check("lm", e, 1, got, e->off, e->len, y);
    }
    sys_close((int)pm);
    app_pm = -1;
    return all;
}
#endif

'''

MP_LINE = '/* One line of /proc/self/maps: "start-end perms offset dev inode path". Taken when the path ends with /MP_LIB and the offset is 0. */'
LM_PASS1 = r'''__attribute__((noinline)) static int app_lm_pass1(u64 lo, u64 hi, u32 *n_todo)
{
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        mp_do_lm[i] = 0;
        if (e->len > 16 || e->off + e->len > hi - lo) return mp_refuse("lm", e, "lies outside the range that may be read");
        if (!app_get(lo + e->off, got, e->len)) return mp_refuse("lm", e, "cannot be read from the camera application's memory");
        if (!mp_pass1("lm", e, 1, &mp_do_lm[i], got, e->off, e->len, -1, n_todo)) return 0;
    }
    return 1;
}

'''
MP_RUN = "static void mp_run(volatile u8 *av, int fd, int pm, u64 lo, u64 hi)\n{"

MP_EDITS = (
    (MP_LINE, APP_HELPERS + MP_LINE, 1),
    ('static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);',
     'static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(app_maps, F_RDONLY, 0);', 1),
    ('static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    const volatile u8 *mem = (const volatile u8 *)lo;\n'
     '    for (u32 k = 0; k < e->len; k++) if (mem[e->off + k] != bytes[k]) return 0;\n    return 1;\n}',
     'static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    u8 got[16];\n'
     '    if (e->len > 16 || !app_get(lo + e->off, got, e->len)) return 0;\n    return mp_eq(got, bytes, e->len);\n}', 1),
    (MP_RUN, LM_PASS1 + MP_RUN, 1),
    ('    if (!mp_pass1("lm", mp_lm, n_lm, mp_do_lm, (const volatile u8 *)lo, 0, hi - lo, -1, &n_todo)) return;',
     '    if (!app_lm_pass1(lo, hi, &n_todo)) return;', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(TEST_ROOT "/proc/self/mem", F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! /proc/self/mem open failed "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above); nothing is written\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(app_mem, F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! the camera application\'s memory file could not be opened "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n'
     '            app_pm = (int)pm;\n'
     '            puts_("outside build: the camera application is process "); putnum(app_pid); puts_("; its " MP_LIB " is reached through its memory file\\n");\n', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings\\n");\n'
     '    else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above)\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings\\n");\n'
     '    else {\n'
     '        puts_("outside build: the camera application is process "); putnum(app_pid); puts_("\\n");\n', 1),
    ('        else { mp_check("lm", mp_lm, n_lm, (const u8 *)lo, 0, hi - lo, &lm); lm_read = 1; }     /* this process\'s own memory, inside that mapping only */',
     '        else lm_read = app_lm_check(lo, hi, &lm);', 1),
)

OUT_HELPERS = r'''/* ---- FX3 start-up loader, "outside" build of fx3read (X61). */
#define APP_COMM "im.elf"
static char app_maps[48], app_mem[48];
static i64 app_pid;
static int app_pm = -1;

__attribute__((noinline)) static int app_get(u64 addr, u8 *out, u32 len)
{
    return app_pm >= 0 && sc(67, app_pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

static void app_path(char *dst, const char *pid, const char *tail)
{
    static const char head[] = "/proc/";
    u64 k = 0;
    for (u64 i = 0; head[i]; i++) dst[k++] = head[i];
    for (u64 i = 0; pid[i] && i < 11; i++) dst[k++] = pid[i];
    for (u64 i = 0; tail[i]; i++) dst[k++] = tail[i];
    dst[k] = 0;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = APP_COMM;
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open("/proc", F_DIR, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                app_path(p, nm, "/comm");
                i64 cf = sys_open(p, F_RDONLY, 0);
                if (cf >= 0) {
                    i64 r = sys_read((int)cf, c, sizeof c - 1);
                    sys_close((int)cf);
                    if (r > 0 && c[r - 1] == '\n') r--;
                    int eq = r == (i64)(sizeof want - 1);
                    for (i64 k = 0; eq && k < r; k++) if (c[k] != want[k]) eq = 0;
                    if (eq) { if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k]; count++; }
                }
            }
            q += *(const unsigned short *)(d + q + 16);
        }
    sys_close((int)fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    app_path(app_maps, one, "/maps");
    app_path(app_mem, one, "/mem");
    return 1;
}
'''

OUT_ID_OLD = (
    '    puts_("== identity: files of this process\\n");\n'
    '    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) {\n'
    '        char path[200]; path[0] = 0;\n'
    '        u64 at = mapped_at(id_files[i].name, 0, path, sizeof path);\n'
    '        puts_("file "); puts_(id_files[i].name);\n'
    '        if (!path[0]) { puts_("  NOT MAPPED in this process\\n"); n_other++; continue; }'
)
OUT_ID_NEW = (
    '    puts_("== identity: files of the camera application, process "); putnum(app_pid); puts_("\\n");\n'
    '    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) {\n'
    '        char path[200]; path[0] = 0;\n'
    '        u64 at = mapped_at(id_files[i].name, 0, path, sizeof path);\n'
    '        puts_("file "); puts_(id_files[i].name);\n'
    '        if (!path[0]) { puts_("  NOT MAPPED in the camera application\\n"); n_other++; continue; }'
)

OUT_MP_OLD = (
    '    puts_("== main-processor sites: libmpr.so in this process\\n");\n'
    '    for (u64 i = 0; i < sizeof lm_sites / sizeof lm_sites[0]; i++) {\n'
    '        const struct mp_site *e = &lm_sites[i];\n'
    '        u64 at = mapped_at("/libmpr.so", e->offset, 0, 0);\n'
    '        puts_("lm "); putaddr(e->offset);\n'
    '        if (!at || !mapped_at("/libmpr.so", e->offset + e->length - 1, 0, 0)) { puts_("  NOT MAPPED\\n"); n_other++; continue; }\n'
    '        puts_(" at "); putaddr(at);\n'
    '        mp_report(e, (const u8 *)at);\n'
    '    }'
)
OUT_MP_NEW = (
    '    puts_("== main-processor sites: libmpr.so in the camera application\\n");\n'
    '    for (u64 i = 0; i < sizeof lm_sites / sizeof lm_sites[0]; i++) {\n'
    '        const struct mp_site *e = &lm_sites[i];\n'
    '        u8 got[16];\n'
    '        u64 at = mapped_at("/libmpr.so", e->offset, 0, 0);\n'
    '        puts_("lm "); putaddr(e->offset);\n'
    '        if (!at || !mapped_at("/libmpr.so", e->offset + e->length - 1, 0, 0)) { puts_("  NOT MAPPED\\n"); n_other++; continue; }\n'
    '        if (e->length > 16 || !app_get(at, got, e->length)) { puts_("  !! cannot be read from the camera application\'s memory\\n"); n_other++; continue; }\n'
    '        puts_(" at "); putaddr(at);\n'
    '        mp_report(e, got);\n'
    '    }'
)

OUT_EDITS = (
    ('static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }',
     'static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }\n\n' + OUT_HELPERS, 1),
    ('    maps_len = read_all("/proc/self/maps", maps, sizeof maps);',
     '    { int a_ = app_find();\n'
     '      if (a_ != 1) { app_say(a_); n_other++; }\n'
     '      else { app_pm = (int)sys_open(app_mem, F_RDONLY, 0); maps_len = read_all(app_maps, maps, sizeof maps); } }', 1),
    ('/* ------------------------------------------------------------------ B: identity of the files */',
     '/* ------------------------------------------------------------------ B: identity of the files */\n'
     'static void app_say(int found)\n'
     '{\n'
     '    if (found == 0) puts_("!! the camera application (a process named " APP_COMM ") was not found\\n");\n'
     '    else if (found < 0) puts_("!! more than one process is named " APP_COMM ": it is not known which one is the camera\\n");\n'
     '    else puts_("!! the camera application\'s list of mappings could not be read\\n");\n'
     '}', 1),
    (OUT_ID_OLD, OUT_ID_NEW, 1),
    (OUT_MP_OLD, OUT_MP_NEW, 1),
    ('    mp_part();',
     '    mp_part();\n'
     '    if (app_pm >= 0) { sys_close(app_pm); app_pm = -1; }', 1),
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dev_file(*rels):
    for rel in rels:
        p = DEV / rel
        if p.is_file():
            return p
    raise SystemExit("STOP: none of %s found under FX3_DEV=%s" % (rels, DEV))


def cc(args, out):
    env = os.environ.copy()
    cache_dir = HERE / ".zig-cache"
    cache_dir.mkdir(exist_ok=True)
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(cache_dir))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(cache_dir))
    r = subprocess.run(ZIG + args + ["-o", str(out)], capture_output=True, text=True, cwd=str(HERE), env=env)
    if r.returncode:
        raise SystemExit("STOP: the compiler failed for %s:\n%s\n%s" % (out.name, r.stdout[-3000:], r.stderr[-6000:]))
    for stray in (out.with_suffix(".lib"), out.with_suffix(".pdb")):
        stray.unlink(missing_ok=True)
    return out.read_bytes()


def elf_dyn(b):
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_shoff, = struct.unpack_from("<Q", b, 40)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", b, 54)
    phs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [(p[3], p[2], p[5]) for p in phs if p[0] == 1]
    v2o = lambda va: next(va - v + o for v, o, n in loads if v <= va < v + n)
    dyn, needed = {}, []
    for p in phs:
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", b, p[2] + k)
                if tag == 0:
                    break
                needed.append(val) if tag == 1 else dyn.setdefault(tag, val)
    st = v2o(dyn[5]) if 5 in dyn else None
    def s(o):
        end = b.find(b"\0", st + o)
        assert end >= st + o
        return b[st + o:end].decode()
    und, defd = [], []
    nsym = 0
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize)
        if sh[1] == 11:
            nsym = sh[5] // 24
    if not nsym and 4 in dyn:
        nsym = struct.unpack_from("<I", b, v2o(dyn[4]) + 4)[0]
    if 6 in dyn:
        so = v2o(dyn[6])
        for i in range(1, nsym):
            name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, so + i * 24)
            (und if shndx == 0 else defd).append(s(name))
    return {
        "needed": [s(o) for o in needed],
        "soname": s(dyn[14]) if 14 in dyn else None,
        "undefined": sorted(und),
        "defined": sorted(defd),
        "init_array": dyn.get(27, 0),
        "fini_array": dyn.get(28, 0),
    }


def check_freestanding(name, b, soname, needs=None):
    d = elf_dyn(b)
    if needs:
        assert d["needed"] == [needs[0]] and d["undefined"] == sorted(needs[1]), "%s needs %s / imports %s" % (name, d["needed"], d["undefined"])
    else:
        assert not d["needed"] and not d["undefined"], "%s needs %s / imports %s" % (name, d["needed"], d["undefined"])
    assert d["soname"] == soname and d["init_array"] == 8 and not d["fini_array"], "%s: soname %s, init_array %d" % (name, d["soname"], d["init_array"])
    assert len(b) <= LIMIT, "%s is %d bytes: over %d" % (name, len(b), LIMIT)


def check_static_helper(b):
    e_type, e_mach = struct.unpack_from("<HH", b, 16)
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", b, 54)
    assert e_type == 2 and e_mach == 183, (e_type, e_mach)
    pts = [struct.unpack_from("<I", b, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)]
    assert 2 not in pts and 3 not in pts, "fx3boot_helper must not have PT_DYNAMIC or PT_INTERP: %s" % pts
    assert len(b) <= 256 * 1024


def c_bytes(b):
    return ", ".join("0x%02x" % x for x in b)


def main():
    regen = "--regen" in sys.argv
    sys.path.insert(0, str(KIT.parent))
    import fx3_run  # noqa: E402

    gen = HERE / "fx3boot_mp_gen.c"
    src = HELPER / "readcheck.c"
    if regen or not gen.is_file():
        text = src.read_bytes().decode("utf8").replace("\r\n", "\n")
        for old, new, count in MP_EDITS:
            if text.count(old) != count:
                raise SystemExit("STOP: readcheck.c holds %d times (wanted %d) the text\n%s" % (text.count(old), count, old[:300]))
            text = text.replace(old, new)
        head = (
            "/* GENERATED by helper_fx3/sdboot/build_fx3boot.py from helper/readcheck.c (SHA-256 %s). Do not edit. */\n"
            % sha(src.read_bytes())
        )
        gen.write_bytes((head + text).encode("utf8"))
        print("generated", gen.name)

    pins = {}

    def pin(step, name, data, what):
        pins[step] = {"file": name, "sha256": sha(data), "size": len(data), "what": what}

    def build_mp(step, design_h, level, what):
        flags = FLAGS + ["-Wl,-soname,libJit.so", "-I", str(HELPER), '-DMP_H="%s"' % design_h, "-DAVCAM_PHYS=0x401000000UL"]
        b = cc(flags + ["-DLEVEL=%d" % level, gen.name], HERE / ("libJit_fx3_%s.so" % step))
        check_freestanding(step, b, "libJit.so")
        pin(step, "libJit_fx3_%s.so" % step, b, what)
        return b

    for old in HERE.glob("libJit_fx3_X*.so"):
        old.unlink()

    build_mp("X60", MP_DESIGN_2560, 18, "outside im.elf: read-only check of ogfile2560_hs_s_fx3_v3")
    build_mp("X62", MP_DESIGN_2560, 19, "outside im.elf: apply ogfile2560_hs_s_fx3_v3 (3840x2560 encoder + MP4 headers)")
    build_mp("X63", MP_DESIGN_2560, 20, "outside im.elf: put back ogfile2560_hs_s_fx3_v3")
    build_mp("X64", MP_DESIGN_4224, 19, "outside im.elf: apply ogfile4224_fx3_v1 (4224x2816 encoder + MP4 headers)")
    build_mp("X65", MP_DESIGN_4224, 20, "outside im.elf: put back ogfile4224_fx3_v1")
    build_mp("X66", MP_DESIGN_2560_V1, 19, "outside im.elf: apply ogfile2560_hs_s_fx3_v1 (3840x2560 without MP4 headers)")
    build_mp("X67", MP_DESIGN_4224_NM, 19, "outside im.elf: apply ogfile4224nm_fx3_v1 (4224x2816 without MP4 headers)")
    build_mp("X68", MP_DESIGN_4224_R300, 19, "outside im.elf: apply ogfile4224r300_fx3_v1 (4224x2816 300 Mbps)")
    build_mp("X69", MP_DESIGN_4224_R300, 20, "outside im.elf: put back ogfile4224r300_fx3_v1")
    build_mp("X70", MP_DESIGN_SI2560, 19, "outside im.elf: apply ogfilesi2560_fx3_v2 (XAVC S-I 4K at 3840x2560)")
    build_mp("X71", MP_DESIGN_SI2560, 20, "outside im.elf: put back ogfilesi2560_fx3_v2")

    osal_so = dev_file("nflasha15_unpacked/lib/libosal_uipc.so", "nflasha15/lib/libosal_uipc.so")
    libc_so = dev_file("nflasha7_unpacked/lib/libc-2.25.so", "nflasha7/lib/libc-2.25.so")
    cp = cc(FLAGS + ["-Wl,-soname,libsencore.so", "fx3boot_cp.c", str(osal_so), str(libc_so)], HERE / "fx3boot_cp.so")
    d = elf_dyn(cp)
    want_und = [
        "close", "ioctl", "open", "osal_dynamic_id", "osal_free_msg", "osal_rcv_msg_tmo",
        "osal_set_msg_src", "osal_snd_msg", "osal_snd_sync_msg", "osal_valloc_msg_wait", "write",
    ]
    assert d["needed"] == ["libosal_uipc.so", "libc.so.6"] and d["soname"] == "libsencore.so", d
    assert d["undefined"] == want_und, d["undefined"]
    assert set(d["defined"]) >= {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"} and not d["init_array"], d

    rgen = HERE / "fx3boot_read_out_gen.c"
    rsrc = KIT / "fx3read.c"
    if regen or not rgen.is_file():
        text = rsrc.read_bytes().decode("utf8").replace("\r\n", "\n")
        for old, new, count in OUT_EDITS:
            if text.count(old) != count:
                raise SystemExit("STOP: fx3read.c holds %d times (wanted %d) the text\n%s" % (text.count(old), count, old[:300]))
            text = text.replace(old, new)
        head = (
            "/* GENERATED by helper_fx3/sdboot/build_fx3boot.py from helper_fx3/fx3read.c (SHA-256 %s). Do not edit. */\n"
            % sha(rsrc.read_bytes())
        )
        rgen.write_bytes((head + text).encode("utf8"))
        print("generated", rgen.name)

    x61 = cc(FLAGS + ["-Wl,-soname,libJit.so", "-I", str(KIT), rgen.name, str(HERE / "fx3boot_cp.so")], HERE / "libJit_fx3_X61.so")
    check_freestanding("X61", x61, "libJit.so", needs=("libsencore.so", ["_Z8dmm_freej", "_Z9dmm_allocjPj", "sen_dma_transfer"]))
    pin("X61", "libJit_fx3_X61.so", x61, "outside im.elf: read-only check fx3read_v2 reading im.elf maps and memory")

    for step in KIT_STEPS:
        b = (KIT / ("libJit_fx3_%s.so" % step)).read_bytes()
        assert sha(b) == fx3_run.WRITE_STEPS[step][1], "%s is not the kit's pinned file" % step
        k = elf_dyn(b)
        assert k["needed"] in ([], ["libsencore.so"]) and set(k["undefined"]) <= set(d["defined"]), (step, k["needed"], k["undefined"])
        (HERE / ("libJit_fx3_%s.so" % step)).write_bytes(b)

    plan_rows = []
    for name, (steps, backs, is_read) in PLANS.items():
        s_init = ", ".join('"%s"' % x for x in steps) + ", 0"
        b_init = (", ".join('"%s"' % x for x in backs) + ", 0") if backs else "0"
        plan_rows.append('    { "%s", { %s }, %d, { %s } },' % (name, b_init, is_read, s_init))
    (HERE / "fx3boot_plans.h").write_bytes((
        "/* GENERATED by build_fx3boot.py. Compiled-in plan allowlist for fx3boot_helper. Do not edit. */\n"
        + '#define FX3BOOT_BUILD "%s"\n' % BUILD
        + "struct fx3boot_plan { const char *name; const char *backs[4]; int is_read; const char *steps[12]; };\n"
        + "static const struct fx3boot_plan fx3boot_plans[] = {\n" + "\n".join(plan_rows) + "\n};\n"
    ).encode("utf8"))

    helper_bin = cc(HELPER_FLAGS + ["fx3boot_helper.c"], HERE / "fx3boot_helper")
    check_static_helper(helper_bin)

    files = [n for n in PAYLOAD if n != "fx3boot_hook.so"]
    rows = []
    for n in files:
        b = (HERE / n).read_bytes()
        assert len(n) < 40 and len(b) <= 256 * 1024
        rows.append('    { "%s", %d, { %s } },' % (n, len(b), c_bytes(hashlib.sha256(b).digest())))

    (HERE / "fx3boot_manifest.h").write_bytes((
        "/* GENERATED by build_fx3boot.py. Files of build %s verified by fx3boot_hook. Do not edit. */\n" % BUILD
        + '#define FX3BOOT_BUILD "%s"\n' % BUILD
        + "struct fx3boot_file { char name[40]; unsigned int size; unsigned char sha256[32]; };\n"
        + "static const struct fx3boot_file fx3boot_files[] = {\n" + "\n".join(rows) + "\n};\n"
        + "__attribute__((unused)) static const char fx3boot_plans[][16] = { %s };\n" % ", ".join('"%s"' % p for p in PLANS)
    ).encode("utf8"))

    hook = cc(FLAGS + ["-Wl,-soname,fx3boot_hook.so", "fx3boot_hook.c"], HERE / "fx3boot_hook.so")
    check_freestanding("fx3boot_hook.so", hook, "fx3boot_hook.so")
    (HERE / "fx3boot_hookfile.h").write_bytes((
        "/* GENERATED by build_fx3boot.py. Start-up hook of build %s. Do not edit. */\n" % BUILD
        + 'static const struct fx3boot_file fx3boot_hook = { "fx3boot_hook.so", %d, { %s } };\n' % (len(hook), c_bytes(hashlib.sha256(hook).digest()))
    ).encode("utf8"))

    put_dir = HERE / "put"
    put_dir.mkdir(exist_ok=True)
    for old in list(put_dir.glob("*.h")) + [p for p in HERE.glob("libJit_fx3_W*.so")]:
        old.unlink()
    step = 0
    order = []
    for n in PAYLOAD:
        b = (HERE / n).read_bytes()
        parts = [(o, b[o:o + CHUNK]) for o in range(0, len(b), CHUNK)]
        for k, (off, chunk) in enumerate(parts):
            step += 1
            name = "W%d" % step
            h = put_dir / ("put_%s.h" % name)
            h.write_bytes((
                "/* GENERATED by build_fx3boot.py: %s, bytes %d to %d of %d. Do not edit. */\n" % (n, off, off + len(chunk), len(b))
                + '#define PUT_NAME "%s"\n#define PUT_TOTAL %dUL\n#define PUT_OFFSET %dUL\n' % (n, len(b), off)
                + "static const u8 put_bytes[%d] = { %s };\n" % (len(chunk), c_bytes(chunk))
            ).encode("utf8"))
            lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % step, '-DPUT_H="put/%s"' % h.name, "fx3boot_put.c"], HERE / ("libJit_fx3_%s.so" % name))
            check_freestanding(name, lib, "libJit.so")
            piece = "" if len(parts) == 1 else ", piece %d of %d" % (k + 1, len(parts))
            pin(name, "libJit_fx3_%s.so" % name, lib, "RAM only: bring %s (%d bytes%s) of the start-up loader to the camera's RAM disk" % (n, len(b), piece))
            order.append(name)
    assert step < 30, "too many stage pieces (%d >= 30)" % step

    for name, mode, plan, what in CTL:
        extra = ['-DPLAN_NAME="%s"' % plan] if plan else []
        lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%s" % name[1:], "-DMODE=%s" % mode] + extra + ["fx3boot_ctl.c"], HERE / ("libJit_fx3_%s.so" % name))
        check_freestanding(name, lib, "libJit.so")
        pin(name, "libJit_fx3_%s.so" % name, lib, what)

    out = {
        "build": BUILD,
        "readcheck_c_sha256_of_generated_source": gen.read_text(encoding="utf8").split("SHA-256 ")[1].split(")")[0],
        "stage_order": order,
        "plans": {k: {"steps": list(v[0]), "backs": list(v[1]), "is_read": bool(v[2])} for k, v in PLANS.items()},
        "files": {n: {"sha256": sha((HERE / n).read_bytes()), "size": (HERE / n).stat().st_size} for n in PAYLOAD},
        "steps": pins,
    }
    (HERE / "fx3boot_pins.json").write_bytes((json.dumps(out, indent=1) + "\n").encode("utf8"))
    for k, v in pins.items():
        print("%-4s %s %6d  %s" % (k, v["sha256"], v["size"], v["file"]))
    print("payload:", ", ".join("%s %d" % (n, (HERE / n).stat().st_size) for n in PAYLOAD))
    print("stage order:", " ".join(order))
    return 0


if __name__ == "__main__":
    sys.exit(main())

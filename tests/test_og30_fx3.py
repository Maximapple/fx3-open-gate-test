"""Offline tests for Sony FX3 (ILME-FX3 7.02) / FX3A (ILME-FX3A 2.02) 29.97p (30p) Open Gate.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import base64
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
MOD = ROOT / "windows/tools/modding/fx3"
DESIGNS = ROOT / "windows/tools/modding/designs"
HEADERS = CT6 / "helper"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(MOD))
import ct1_common as c  # noqa: E402
import emu_og30_fx3 as emu  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402

STEPS_30_NEW = ("TO5", "TO6", "TON19", "TON20", "TW5", "TW6")
STEPS_30_ALL = STEPS_30_NEW + ("L19", "L20", "I19", "I20", "K19", "K20", "J19", "R19", "R20")

LEAK_MARKERS = tuple(
    base64.b64decode(x)
    for x in (b"L1VzZXJzLw==", b"LnBhcmFkZXY=", b"Y2FtZXJhX3ByaXZhdGU=", b"RDA4RDYwMUY1M0Q5", b"L3RtcC8=")
)


def _run_apply(*args):
    return subprocess.run(
        [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *args],
        capture_output=True,
        text=True,
        encoding="utf8",
        errors="replace",
    )


def _plan_steps(stdout):
    return [
        ln.split()[1]
        for ln in stdout.splitlines()
        if ln[:4].strip().rstrip(".").isdigit() and len(ln.split()) > 1
    ]


def _audit_aarch64_elf(raw: bytes, step: str):
    assert len(raw) <= 65520, f"{step}: {len(raw)} > 65520"
    assert raw[:4] == b"\x7fELF" and raw[4] == 2, f"{step}: not ELF64"
    assert struct.unpack_from("<H", raw, 18)[0] == 183, f"{step}: not AArch64"
    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 0x20)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", raw, 0x36)
    loads, dyn = [], None
    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", raw, e_phoff + i * e_phentsize)
        if p[0] == 1:
            loads.append(p)
        elif p[0] == 2:
            dyn = p
    assert dyn is not None, f"{step}: missing PT_DYNAMIC"
    init_array = []
    relas = []
    for i in range(e_shnum):
        s = struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        sh_type, sh_off, sh_size = s[1], s[4], s[5]
        if sh_type == 14:
            init_array = list(struct.unpack_from(f"<{sh_size // 8}Q", raw, sh_off))
        elif sh_type == 4:
            for j in range(sh_size // 24):
                relas.append(struct.unpack_from("<QQq", raw, sh_off + j * 24))
    dt = {}
    for k in range(0, dyn[5], 16):
        tag, val = struct.unpack_from("<qQ", raw, dyn[2] + k)
        if tag == 0:
            break
        dt.setdefault(tag, []).append(val)
    needed = []
    if 5 in dt:
        str_va = dt[5][0]
        str_off = next(l[2] + (str_va - l[3]) for l in loads if l[3] <= str_va < l[3] + l[5])
        dynstr = raw[str_off:]
        for noff in dt.get(1, []):
            end = dynstr.find(b"\0", noff)
            needed.append(dynstr[noff:end].decode())
    if step in ("TO5", "TO6", "TW5", "TW6"):
        assert needed == ["libsencore.so"], f"{step}: unexpected DT_NEEDED={needed}"
    else:
        assert needed == [], f"{step}: unexpected DT_NEEDED={needed}"
    assert all(x == 0 for x in init_array), f"{step}: non-zero pre-reloc .init_array"
    init_va = dt[25][0]
    init_sz = dt[27][0]
    rel_map = {r_off: r_add for r_off, r_info, r_add in relas if (r_info & 0xFFFFFFFF) == 1027}
    assert any((init_va + off) in rel_map for off in range(0, init_sz, 8)), f"{step}: no .init_array reloc"
    for marker in LEAK_MARKERS:
        assert marker not in raw, f"{step}: leaked marker {marker!r} in ELF bytes"


def _fw_dev_or_none():
    try:
        return emu.find_fw()
    except FileNotFoundError:
        return None


class Og30Fx3Tests(unittest.TestCase):
    def test_all_steps_pinned_distinct_case_insensitive_and_under_limit(self):
        lower_names = {name.lower() for k, (name, _, _) in fx3_run.WRITE_STEPS.items() if k not in STEPS_30_NEW}
        for step in STEPS_30_NEW:
            self.assertIn(step, fx3_run.WRITE_STEPS, step)
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            self.assertNotIn(name.lower(), lower_names, f"case-collision on {name}")
            lower_names.add(name.lower())
        for step in STEPS_30_ALL:
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            path = fx3_run.S3 / name
            self.assertTrue(path.is_file(), f"missing {path}")
            raw = path.read_bytes()
            self.assertLessEqual(len(raw), 65520, f"{name} exceeds 65520 B limit")
            self.assertEqual(c.sha256(raw), sha, f"sha mismatch for {step} ({name})")

    def test_levels_unique_and_split_step_handles_two_and_three_letter_prefixes(self):
        used = [fx3_run.LEVELS[k] for k in fx3_run.WRITE_STEPS]
        self.assertEqual(len(set(used)), len(used))
        self.assertEqual(fx3_run._split_step("TO5"), ("TO", 5))
        self.assertEqual(fx3_run._split_step("TO6"), ("TO", 6))
        self.assertEqual(fx3_run._split_step("TON19"), ("TON", 19))
        self.assertEqual(fx3_run._split_step("TON20"), ("TON", 20))
        self.assertEqual(fx3_run._split_step("TW5"), ("TW", 5))
        self.assertEqual(fx3_run._split_step("TW6"), ("TW", 6))
        self.assertEqual(fx3_run.LEVELS["TO5"], 9105)
        self.assertEqual(fx3_run.LEVELS["TO6"], 9106)
        self.assertEqual(fx3_run.LEVELS["TON19"], 9219)
        self.assertEqual(fx3_run.LEVELS["TON20"], 9220)
        self.assertEqual(fx3_run.LEVELS["TW5"], 9405)
        self.assertEqual(fx3_run.LEVELS["TW6"], 9406)

    def test_sensor_designs_and_headers_merge_all_four_modes(self):
        for design_name, hdr_name in (
            ("ogsq_fx3_30_v1.json", "expected_sites_ogsq_fx3_30_v1.h"),
            ("ogh2816_fx3_30_v1.json", "expected_sites_ogh2816_fx3_30_v1.h"),
        ):
            d = json.loads((DESIGNS / design_name).read_text(encoding="utf8"))
            self.assertEqual(tuple(d["modes"]), ("0x820", "0x8c0", "0x2820", "0x28c0"))
            self.assertEqual(d["summary"]["modes"], 4)
            self.assertEqual(d["summary"]["rec_variants"], 2)
            self.assertEqual(d["summary"]["sites"], 78)
            self.assertEqual(d["summary"]["bytes"], 6368)
            self.assertEqual(d["summary"]["rec_bytes"], 62)
            hdr = (HEADERS / hdr_name).read_text(encoding="utf8")
            self.assertIn("#define MULTI_REC 1", hdr)
            self.assertIn("#define N_RECS 4", hdr)
            self.assertIn("#define REC_VARIANTS 2", hdr)

    def test_encoder_designs_and_headers_cover_24_25_30p_without_conflicts(self):
        specs = (
            ("ogfile2560_hs_s_fx3_v3.json", "expected_mp_ogfile2560_hs_s_fx3_v3.h", True),
            ("ogfile2560_hs_s_fx3_v3nm.json", "expected_mp_ogfile2560_hs_s_fx3_v3nm.h", False),
            ("ogfilesi2560_fx3_v2.json", "expected_mp_ogfilesi2560_fx3_v2.h", True),
            ("ogfile4224_fx3_v1.json", "expected_mp_ogfile4224_fx3_v1.h", True),
            ("ogfile4224nm_fx3_v1.json", "expected_mp_ogfile4224nm_fx3_v1.h", False),
            ("ogfile4224r300_fx3_v1.json", "expected_mp_ogfile4224r300_fx3_v1.h", True),
        )
        designs = {}
        for jname, hname, expect_meta in specs:
            d = json.loads((DESIGNS / jname).read_text(encoding="utf8"))
            designs[jname] = d
            self.assertIn("29.97p", d["rates"], jname)
            self.assertTrue((HEADERS / hname).is_file(), hname)
            if jname.startswith("ogfilesi"):
                self.assertEqual(len([p for p in d["patches"] if p["binary"] == "libmpr.so"]), 1, jname)
            else:
                l4_patches = [p for p in d["patches"] if p["binary"] == "libmpr.so" and p.get("kind") == "L4-mp4size"]
                if expect_meta:
                    self.assertGreater(len(l4_patches), 0, jname)
                else:
                    self.assertEqual(len(l4_patches), 0, jname)

        si_patches = designs["ogfilesi2560_fx3_v2.json"]["patches"]
        for other_name in ("ogfile2560_hs_s_fx3_v3.json", "ogfile2560_hs_s_fx3_v3nm.json"):
            other_patches = designs[other_name]["patches"]
            for p in si_patches:
                a0, an = int(p["file_off"], 16), len(p["old"]) // 2
                for q in other_patches:
                    if p["binary"] != q["binary"]:
                        continue
                    b0, bn = int(q["file_off"], 16), len(q["old"]) // 2
                    self.assertFalse(a0 < b0 + bn and b0 < a0 + an, (other_name, p, q))

    def test_dry_run_plans_selftest_and_refusals(self):
        cases = (
            (("apply30",), ("check", "TO5", "L16", "L19", "S16", "I19")),
            (("putback30",), ("I20", "S17", "L20", "L17", "TO6")),
            (("apply", "--rate30"), ("check", "TO5", "L16", "L19", "S16", "I19")),
            (("putback", "--rate30"), ("I20", "S17", "L20", "L17", "TO6")),
            (("apply", "--30p", "--si"), ("check", "TO5", "L16", "L19", "S16", "I19")),
            (("apply30", "--no-si"), ("check", "TO5", "L16", "L19", "S16")),
            (("putback30", "--no-si"), ("S17", "L20", "L17", "TO6")),
            (("apply30", "--no-meta"), ("check", "TO5", "L16", "TON19", "S16", "I19")),
            (("putback30", "--no-meta"), ("I20", "S17", "TON20", "L17", "TO6")),
            (("apply30", "--no-meta", "--no-si"), ("check", "TO5", "L16", "TON19", "S16")),
            (("apply4224-30",), ("check", "N16", "TW5", "K16", "K19", "S16")),
            (("putback4224-30",), ("S17", "K20", "K17", "TW6", "N17")),
            (("apply4224", "--rate30"), ("check", "N16", "TW5", "K16", "K19", "S16")),
            (("putback4224", "--30p"), ("S17", "K20", "K17", "TW6", "N17")),
            (("apply4224-30", "--rate300"), ("check", "N16", "TW5", "K16", "R19", "S16")),
            (("putback4224-30", "--rate300"), ("S17", "R20", "K17", "TW6", "N17")),
            (("apply4224-30", "--no-meta"), ("check", "N16", "TW5", "K16", "J19", "S16")),
            (("putback4224-30", "--no-meta"), ("S17", "K20", "K17", "TW6", "N17")),
            (("apply30", "--no-screen"), ("check", "TO5", "L16", "L19", "I19")),
            (("apply30", "--nr-off"), ("check", "TO5", "L16", "L19", "S16", "I19", "V16", "Y16")),
            (("apply30", "--ddxbase"), ("check", "TO5", "L16", "L19", "S16", "I19", "b15", "a16", "b16")),
        )
        for args, expected in cases:
            r = _run_apply(*args, "--dry-run")
            self.assertEqual(r.returncode, 0, (args, r.stdout[-300:], r.stderr[-300:]))
            self.assertEqual(tuple(_plan_steps(r.stdout)), expected, args)

        for args in (("apply30",), ("putback30",), ("apply4224-30",), ("putback4224-30",)):
            r = _run_apply(*args, "--selftest")
            self.assertEqual(r.returncode, 0, (args, r.stdout[-300:], r.stderr[-300:]))

        for bad in (
            ("apply30", "--rate300"),
            ("apply4224-30", "--si"),
            ("apply4224-30", "--no-si"),
            ("apply30", "--si", "--no-si"),
            ("apply", "--only-24p", "--rate30"),
            ("realrows", "--rate30"),
            ("screen", "--rate30"),
        ):
            r = _run_apply(*bad, "--dry-run")
            self.assertNotEqual(r.returncode, 0, bad)

    def test_kit_options_and_launchers(self):
        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        by_args = {tuple(a["args"]): a for a in ko["actions"]}
        for args in (
            ("apply30",),
            ("putback30",),
            ("apply4224-30",),
            ("apply4224-30", "--rate300"),
            ("putback4224-30",),
            ("putback4224-30", "--rate300"),
        ):
            self.assertIn(args, by_args, args)
        for apply_args in (("apply30",), ("apply4224-30",), ("apply4224-30", "--rate300")):
            self.assertIn("OFFLINE-EMULATED ONLY", by_args[apply_args]["text"])

        for stem in (
            "open_gate_apply_30p",
            "open_gate_putback_30p",
            "open_gate_apply_4224x2816_30p",
            "open_gate_putback_4224x2816_30p",
        ):
            mac = ROOT / "macos" / f"{stem}.command"
            lin = ROOT / "linux" / f"{stem}.sh"
            win = ROOT / "windows" / f"{stem}.cmd"
            for p in (mac, lin, win):
                self.assertTrue(p.is_file(), p)
                self.assertIn("OFFLINE-EMULATED ONLY", p.read_text(encoding="utf8"))
            self.assertTrue(os.access(mac, os.X_OK), f"{mac} is not executable")
            self.assertTrue(os.access(lin, os.X_OK), f"{lin} is not executable")

    def test_elf_static_audit_all_libs(self):
        for step in STEPS_30_ALL:
            name, _, _ = fx3_run.WRITE_STEPS[step]
            _audit_aarch64_elf((fx3_run.S3 / name).read_bytes(), step)

    def test_unicorn_emulation_4_suites(self):
        dev = _fw_dev_or_none()
        self.assertIsNotNone(dev, "FX3 7.02 firmware directory not available (set FX3_FW_DIR)")
        cp = emu.fw_file(dev, "nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin").read_bytes()
        av = emu.fw_file(dev, "nflasha3_unpacked/av-cam.bin", "nflasha3/av-cam.bin").read_bytes()
        lm = emu.fw_file(dev, "nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so").read_bytes()
        vcd = emu.fw_file(dev, "nflasha15_unpacked/codec/vcd_firmware_imola2.bin", "nflasha15/codec/vcd_firmware_imola2.bin").read_bytes()

        s_res = emu.test_sensor(cp)
        self.assertEqual(set(s_res.keys()), {"TO5", "TW5"})
        e_res = emu.test_encoders_elf(av, lm)
        self.assertEqual(e_res["combo_TON19_I19"], "ok")
        av_res = emu.test_avcam_and_libmpr(av, lm)
        self.assertEqual(av_res["3840x2560_meta+si"]["matched_descs"], 49)
        self.assertEqual(av_res["4224x2816_r300"]["matched_descs"], 43)
        vcd_res = emu.test_vcd_chmem(vcd)
        self.assertIn("4224x2816_hevc_422_pm3", vcd_res)


if __name__ == "__main__":
    unittest.main()

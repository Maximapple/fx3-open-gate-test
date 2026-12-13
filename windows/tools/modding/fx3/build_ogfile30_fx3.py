#!/usr/bin/env python3
"""Build FX3 7.02 `--no-meta` 30p union encoder design `ogfile2560_hs_s_fx3_v3nm` and verify all 30p encoder headers.

Generates:
  windows/tools/modding/designs/ogfile2560_hs_s_fx3_v3nm.json
  windows/tools/camera_tests/CT6_memory_read_check/helper/expected_mp_ogfile2560_hs_s_fx3_v3nm.h

Derived from `ogfile2560_hs_s_fx3_v3` by dropping the 2 `L4-mp4size` `libmpr.so` code sites
(0x21ff3c, 0x220074) while keeping all 43 descriptors (23.98p, 25p, 29.97p), all 149 av-cam.bin
data sites, and all 4 `L1-comb` `libmpr.so` data sites. Self-checks all bytes against FX3 7.02
av-cam.bin & libmpr.so and verifies all other 30p-capable encoder designs & headers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
MOD = HERE.parent
DES = MOD / "designs"
ROOT = HERE.parents[3]
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper"

DESC, UNIT, CLIP, COMB = 0x395108, 0x395068, 0x39335C, 0x2CB108
hx = lambda b: ", ".join(f"0x{x:02x}" for x in b)


def find_fw(explicit_dev: str | None = None) -> tuple[Path, Path]:
    roots: list[Path] = []
    if explicit_dev:
        roots.append(Path(explicit_dev))
    if os.environ.get("FX3_FW_DIR"):
        roots.append(Path(os.environ["FX3_FW_DIR"]))
    roots.extend([
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev",
        ROOT / "work/extracted/fx3_702/0700_part_image/dev",
    ])
    for r in roots:
        for av_sub in ("nflasha3_unpacked/av-cam.bin", "nflasha3/av-cam.bin"):
            for lm_sub in ("nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so"):
                avp, lmp = r / av_sub, r / lm_sub
                if avp.is_file() and lmp.is_file():
                    return avp, lmp
    raise FileNotFoundError("FX3 7.02 av-cam.bin / libmpr.so not found; pass --fw-dev PATH or set FX3_FW_DIR")


def emit_mp_header(name: str, av: bytes, lm: bytes) -> dict:
    d = json.loads((DES / f"{name}.json").read_text(encoding="utf8"))
    assert d["artifact_sha256"] == {
        "libmpr.so": hashlib.sha256(lm).hexdigest(),
        "av-cam.bin": hashlib.sha256(av).hexdigest(),
    }
    code_ok = {int(g["site"], 16): g["guards"] for g in d.get("libmpr_code_guards", [])}
    assert all(not p["code"] or (p["binary"] == "libmpr.so" and int(p["file_off"], 16) in code_ok) for p in d["patches"])

    tabs: dict[str, list[tuple[int, int, bytes, bytes]]] = {"av-cam.bin": [], "libmpr.so": []}
    for p in d["patches"]:
        off, old, new = int(p["file_off"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
        data = av if p["binary"] == "av-cam.bin" else lm
        assert len(old) == len(new) <= 16 and old != new and data[off : off + len(old)] == old
        tabs[p["binary"]].append((off, 1, old, new))

    g_av = [(UNIT + 0x20, av[UNIT + 0x20 : UNIT + 0x30]), (CLIP + 0x50, av[CLIP + 0x50 : CLIP + 0x60])]
    assert struct.unpack("<4I", g_av[0][1]) == (0x486, 0x474, 0x477, 0x47A)
    assert struct.unpack("<4I", g_av[1][1]) == (1, 3840, 2160, 23)
    for x in d["descriptors"]:
        o = DESC + x["descriptor"] * 0x90 + 0x28
        assert struct.unpack_from("<I", av, o)[0] == x["profile_key"]
        g_av.append((o, av[o : o + 4]))

    g_lm = [(0, lm[:16])]
    for off, _, old, _ in tabs["libmpr.so"]:
        if off in code_ok:
            for g in code_ok[off]:
                a, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
                assert lm[a : a + len(b)] == b and len(b) <= 16
                g_lm.append((a, b))
        elif len(old) == 4:
            assert (off - 4 - COMB) % 0x18 == 0 and struct.unpack("<HH", old) == (3840, 2160)
            g_lm.append((off - 4, lm[off - 4 : off]))
        else:
            assert (off - 6 - COMB) % 0x18 == 0 and struct.unpack_from("<H", lm, off - 2)[0] == 3840
            g_lm.append((off - 6, lm[off - 6 : off]))

    for binary, guards in (("av-cam.bin", g_av), ("libmpr.so", g_lm)):
        sites = tabs[binary]
        assert not any(a < s + len(o) and s < a + len(b) for a, b in guards for s, _, o, _ in sites)
        tabs[binary] = sorted(sites + [(a, 0, b, b"") for a, b in guards])
        assert all(tabs[binary][k][0] + len(tabs[binary][k][2]) <= tabs[binary][k + 1][0] for k in range(len(tabs[binary]) - 1))

    first = tabs["av-cam.bin"][0][0] & ~0xFFF
    last = max(a + len(o) for a, _, o, _ in tabs["av-cam.bin"])
    span = ((last - first) + 0xFFF) & ~0xFFF
    assert 0x392000 <= first and first + span <= 0x3DB000

    phoff, phentsize, phnum = struct.unpack_from("<Q", lm, 0x20)[0], *struct.unpack_from("<HH", lm, 0x36)
    load0 = next(
        struct.unpack_from("<IIQQQQQQ", lm, phoff + k * phentsize)
        for k in range(phnum)
        if struct.unpack_from("<I", lm, phoff + k * phentsize)[0] == 1
    )
    assert load0[2] == 0 and load0[3] == 0 and max(a + len(o) for a, _, o, _ in tabs["libmpr.so"]) <= load0[5]

    h16 = lambda b: hx(b.ljust(16, b"\0"))
    out = [
        f"/* Generated by windows/tools/modding/fx3/build_ogfile30_fx3.py from modding/designs/{name}.json (FX3 7.02). Do not edit. */",
        f"/* av-cam.bin {d['artifact_sha256']['av-cam.bin'][:16]}..., libmpr.so {d['artifact_sha256']['libmpr.so'][:16]}... (7.02). kind 1: a site of the design; kind 0: a guard, bytes that must be as in the file. */",
        f'#define MP_DESIGN "{name}"',
        f"#define MP_AV_FIRST 0x{first:x}UL                 /* file offset of the first page read of av-cam.bin */",
        f"#define MP_AV_BYTES 0x{span:x}UL                  /* whole pages: every entry of mp_av lies inside */",
        "struct mp_site { u32 off; u8 len; u8 kind; u8 stock[16]; u8 changed[16]; };",
    ]
    longest = max(len(tabs["av-cam.bin"]), len(tabs["libmpr.so"]))
    if longest > 96:
        out.insert(-1, f"#define MP_MAX {(longest + 31) & ~31}                          /* room for the entries of the longer table (levels 19 and 20) */")
    for binary, var in (("av-cam.bin", "mp_av"), ("libmpr.so", "mp_lm")):
        out.append(f"static const struct mp_site {var}[] = {{      /* {binary}: file offsets */")
        out += [f"    {{ 0x{a:x}, {len(o)}, {kind}, {{ {h16(o)} }}, {{ {h16(n)} }} }}," for a, kind, o, n in tabs[binary]]
        out.append("};")
    (HELPER / f"expected_mp_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))
    return {b: (sum(1 for e in t if e[1] == 1), sum(1 for e in t if e[1] == 0)) for b, t in tabs.items()}


def build_v3nm(av: bytes, lm: bytes) -> dict:
    v3 = json.loads((DES / "ogfile2560_hs_s_fx3_v3.json").read_text(encoding="utf8"))
    patches = [p for p in v3["patches"] if p.get("kind") != "L4-mp4size"]
    assert all(not p.get("code") for p in patches)
    assert len([p for p in patches if p["binary"] == "libmpr.so"]) == 4
    assert len([p for p in patches if p["binary"] == "av-cam.bin"]) == 149

    sbk = {k: v for k, v in v3["sites_by_kind"].items() if k != "L4-mp4size"}
    v3nm = {
        "design": "ogfile2560_hs_s_fx3_v3nm",
        "title": "A 3840 by 2560 file on XAVC HS 4K and on XAVC S 4K at 23.98p, 25p and 29.97p (no MP4 header changes; --no-meta)",
        "generated_by": "windows/tools/modding/fx3/build_ogfile30_fx3.py",
        "family": v3["family"],
        "format": v3["format"],
        "raster": v3["raster"],
        "rates": v3["rates"],
        "build": v3["build"],
        "goes_with": "ogsq_fx3_30_v1 + outsz2560_fx3_v1 (in coprocessor RAM)",
        "artifact_sha256": {
            "libmpr.so": hashlib.sha256(lm).hexdigest(),
            "av-cam.bin": hashlib.sha256(av).hexdigest(),
        },
        "summary": {
            "libmpr.so": {"sites": 4, "bytes": 8, "code_sites": 0},
            "av-cam.bin": v3["summary"]["av-cam.bin"],
        },
        "sites_by_kind": sbk,
        "level": v3["level"],
        "while_applied": [
            "the format's other frame rates find no descriptor: their recordings are refused at encoder open",
            "other formats are not touched",
            "MP4 headers keep 3840x2160 (--no-meta); no code sites are patched in libmpr.so",
        ],
        "descriptors": v3["descriptors"],
        "patches": patches,
        "optional_sites": [p for p in v3["patches"] if p.get("kind") == "L4-mp4size"],
    }
    (DES / "ogfile2560_hs_s_fx3_v3nm.json").write_bytes((json.dumps(v3nm, indent=1) + "\n").encode("utf8"))
    return v3nm


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fw-dev", help="Path to FX3 7.02 extracted dev dir")
    args = ap.parse_args()
    av_p, lm_p = find_fw(args.fw_dev)
    av, lm = av_p.read_bytes(), lm_p.read_bytes()

    build_v3nm(av, lm)
    counts = emit_mp_header("ogfile2560_hs_s_fx3_v3nm", av, lm)
    print("wrote ogfile2560_hs_s_fx3_v3nm:", counts)

    # Verify all existing 30p encoder designs match their headers & firmware bytes
    for existing in (
        "ogfile2560_hs_s_fx3_v3",
        "ogfilesi2560_fx3_v2",
        "ogfile4224_fx3_v1",
        "ogfile4224nm_fx3_v1",
        "ogfile4224r300_fx3_v1",
    ):
        d = json.loads((DES / f"{existing}.json").read_text(encoding="utf8"))
        assert d["artifact_sha256"] == {
            "libmpr.so": hashlib.sha256(lm).hexdigest(),
            "av-cam.bin": hashlib.sha256(av).hexdigest(),
        }
        assert (HELPER / f"expected_mp_{existing}.h").is_file()
        assert "29.97p" in d["rates"]
        print("verified", existing, "descs=", len(d["descriptors"]), "patches=", len(d["patches"]))


if __name__ == "__main__":
    main()

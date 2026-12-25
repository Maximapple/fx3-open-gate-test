#!/usr/bin/env python3
"""Guarded zero-flash RAM-only USB launcher for ILME-FX3 (7.02) and ILME-FX3A (2.02)
USB-C 3.0 SSD Slot-2 Redirection.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CT6 = HERE.parent
KIT = CT6.parent
sys.path.insert(0, str(KIT / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6 / "helper"))
sys.path.insert(0, str(CT6 / "helper_fx3"))

import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import fx3_run as FX  # noqa: E402

SUPPORTED_FIRMWARES = {
    "7.02": "ILME-FX3",
    "2.02": "ILME-FX3A",
}
LIB_PATH = HERE / "libJit_fx3_usb_ssd_ram.so"
LIB_SHA256 = "e2f276ff8126cef1bbb9aa30428cd36f0027bd12812cc672d5cc4278cb93157d"
DEVINFO = CT6 / "helper_fx3" / "DeviceInfo.xml"
OUT_ROOT = HERE / "out"

_orig_make_sim = R.make_sim


def check_result(data: bytes):
    text = data.decode("utf8", "replace")
    lines = text.split("\n")
    problems = [ln for ln in lines if ln.startswith("!!")]
    daemon_started = "OUTCOME: USB_SSD_DAEMON_STARTED" in text
    armed = "OUTCOME: USB_SSD_RAM_ARMED" in text
    log_fetched = "OUTCOME: USB_SSD_LOG_FETCHED" in text
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_ok": lines[0].startswith("readcheck 1 level 95"),
        "euid": "0",
        "sections": [ln for ln in lines if ln.startswith("== ")],
        "problems": len(problems),
        "complete": any(ln.startswith("== done") for ln in lines[-3:]),
        "daemon_started": daemon_started,
        "armed": armed,
        "log_fetched": log_fetched,
        "done": daemon_started or armed or log_fetched,
    }


def canned_helper(_data: bytes):
    text = (
        "readcheck 1 level 95\n"
        "euid 0\n"
        "== FX3 7.02 / FX3A 2.02: RAM-Only USB-C 3.0 SSD (0 flash writes) ==\n"
        "OUTCOME: USB_SSD_DAEMON_STARTED\n"
        "== done, bytes written before this line: 100\n"
    )
    return text.encode(), "canned"


def latest_saved_result_sha(out_root: Path = OUT_ROOT) -> str | None:
    if not out_root.is_dir():
        return None
    manifests = sorted(
        out_root.glob("CT6_*/manifest.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for mp in manifests:
        try:
            data = json.loads(mp.read_text(encoding="utf8"))
            sha = data.get("results", {}).get("ct6", {}).get("result", {}).get("sha256")
            if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha):
                return sha.lower()
        except Exception:
            continue
    return None


def resolve_clear_sha(arg: str | None, out_root: Path = OUT_ROOT) -> str | None:
    if arg is None:
        return None
    if arg == "auto":
        sha = latest_saved_result_sha(out_root)
        if not sha:
            raise SystemExit(f"No saved CT6_*/manifest.json with result sha256 found under {out_root}")
        return sha
    if not re.fullmatch(r"[0-9a-fA-F]{64}", arg):
        raise SystemExit("--clear-result expects a 64-hex SHA-256 or omit the value for auto-discovery")
    return arg.lower()


def make_sim(lib, files=None, fault=None):
    sim = _orig_make_sim(lib, files, fault)
    if "/usr/share/pmbp/DeviceInfo.xml" not in (files or {}):
        sim.fs["/usr/share/pmbp/DeviceInfo.xml"] = DEVINFO.read_bytes()
    return sim


class SlowReadInner:
    def __init__(self, inner, timeout_ms=20000):
        self._inner = inner
        self._timeout_ms = timeout_ms

    def read(self, length, ep=0, timeout=None):
        return self._inner.read(length, ep, self._timeout_ms if timeout is None else timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def configure(firmware: str) -> bytes:
    if firmware not in SUPPORTED_FIRMWARES:
        raise SystemExit(
            f"Unsupported firmware {firmware!r} (expected 7.02 for ILME-FX3 or 2.02 for ILME-FX3A)."
        )
    FX.set_target_firmware(firmware)
    R.LEVEL = 195
    R.DESIGN = "fx3_usb_ssd_ram"
    R.LIB = LIB_PATH
    R.LIB_SHA256 = LIB_SHA256
    R.KNOWN_LIBS = {LIB_SHA256: "fx3_usb_ssd_ram"}
    R.check_result = check_result
    R.known_answer = FX.known_answer
    R.run_helper = canned_helper
    R.make_sim = make_sim
    c.EXPECTED_FIRMWARE = firmware
    c.EXTRACTED = CT6 / "helper_fx3"
    R.KNOWN_FILE = "DeviceInfo.xml"
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    c.PRIVATE_ROOT = OUT_ROOT
    return R.library()


def selftest(lib: bytes, firmware: str) -> None:
    w_cmd, d_cmd = "SET_FILE2", "FILE_DELETE2"
    s, sim, stopped = R.simulate(lib, R.body_run)
    assert not stopped and not sim.unexpected
    assert R.sent(s).count(w_cmd) == 1 and R.sent(s).count(d_cmd) == 1
    assert "/tmp/jiritsu/libJit.so" not in sim.fs and sim.loads == 1
    assert s.results["ct6"]["result"]["header_ok"] and s.results["ct6"]["result"]["done"]
    refusals = R.refusals(lib)
    assert len(refusals) == 15, f"expected 15 CT6 refusals, got {len(refusals)}"
    model = SUPPORTED_FIRMWARES[firmware]
    # Verify --clear-result clears matching result and refuses mismatched content.
    prev_clear = R.CLEAR_SHA
    try:
        res_path = "/tmp_wbshd/readcheck_result.txt"
        old = b"earlier result"
        R.CLEAR_SHA = c.sha256(old)
        s_c, sim_c, stop_c = R.simulate(lib, R.body_clear_result, {res_path: old})
        assert not stop_c and res_path not in sim_c.fs and R.sent(s_c).count(d_cmd) == 1
        assert R.sent(s_c).count(w_cmd) == 0
        s_m, sim_m, stop_m = R.simulate(lib, R.body_clear_result, {res_path: b"different"})
        assert stop_m and sim_m.fs.get(res_path) == b"different" and R.sent(s_m).count(d_cmd) == 0
        s_r, sim_r, stop_r = R.simulate(lib, R.body_run, {res_path: old})
        assert not stop_r and R.sent(s_r).count(d_cmd) == 2 and R.sent(s_r).count(w_cmd) == 1
    finally:
        R.CLEAR_SHA = prev_clear
    print(f"PASS  {model} {firmware} RAM-only USB-C SSD launch + 15/15 CT6 safety refusals + clear-result")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--firmware-shown", default="7.02", choices=sorted(SUPPORTED_FIRMWARES))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--go", action="store_true")
    ap.add_argument(
        "--clear-result",
        nargs="?",
        const="auto",
        default=None,
        metavar="SHA",
        help="Delete saved readcheck_result.txt matching SHA-256 (omit SHA to use latest out/CT6_*/manifest.json)",
    )
    ap.add_argument(
        "--clear-only",
        action="store_true",
        help="Only clear readcheck_result.txt (requires --clear-result) without sending the library",
    )
    a = ap.parse_args()
    lib = configure(a.firmware_shown)
    selftest(lib, a.firmware_shown)
    if a.selftest or not a.go:
        return
    clear_sha = resolve_clear_sha(a.clear_result)
    if a.clear_only and not clear_sha:
        raise SystemExit("--clear-only requires --clear-result [SHA]")
    import ct1_stage2_service as service
    model = SUPPORTED_FIRMWARES[a.firmware_shown]
    R.CLEAR_SHA = clear_sha
    body = R.body_clear_result if (clear_sha and a.clear_only) else R.body_run
    tag = "clear_result" if (clear_sha and a.clear_only) else f"{model.lower()}_usb_ssd_ram"
    with c.Session(tag, test="CT6") as session:
        session.results.update(
            firmware_shown_on_camera=a.firmware_shown,
            model=model,
            which=tag,
            status="OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
            library_sha256=R.LIB_SHA256,
            pc={"platform": platform.platform(), "python": sys.version.split()[0]},
        )
        inner = SlowReadInner(service.connect(session), timeout_ms=20000)
        try:
            R.service_session(session, inner, lambda cam: body(session, cam, lib), lib)
        finally:
            time.sleep(2)
            out = session.results.get("ct6", {})
            print("Done. On camera after:", out.get("library_on_camera_after"))
            print("Saved to:", session.dir)


if __name__ == "__main__":
    main()

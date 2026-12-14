"""Print (or check) the LOADER_STEPS block of fx3_run.py from fx3boot_pins.json.

  python3 -B pins_for_runner.py            prints the block
  python3 -B pins_for_runner.py --check    fails unless fx3_run.py, files, and fx3boot_hook.so manifest match
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
pins = json.loads((HERE / "fx3boot_pins.json").read_text(encoding="utf8"))
steps = {k: v for k, v in pins["steps"].items() if k.startswith("W")}

if "--check" in sys.argv:
    sys.path.insert(0, str(HERE.parents[1]))
    import fx3_run  # noqa: E402

    bad = []
    for k, v in steps.items():
        got = fx3_run.WRITE_STEPS.get(k)
        if not got or got[0] != "sdboot/" + v["file"] or got[1] != v["sha256"] or got[2] != v["what"]:
            bad.append("%s: fx3_run.py does not hold this build's pin" % k)
        if hashlib.sha256((HERE / v["file"]).read_bytes()).hexdigest() != v["sha256"]:
            bad.append("%s: the file is not the one fx3boot_pins.json names" % k)
    extra = [k for k in fx3_run.LOADER_STEPS if k not in steps]
    if extra:
        bad.append("fx3_run.py has loader steps this build does not: %s" % extra)
    for n, v in pins["files"].items():
        if hashlib.sha256((HERE / n).read_bytes()).hexdigest() != v["sha256"]:
            bad.append("%s: the file is not the one fx3boot_pins.json names" % n)
    hook = (HERE / "fx3boot_hook.so").read_bytes()
    for n, v in pins["files"].items():
        if n == "fx3boot_hook.so":
            continue
        found = False
        for i in range(len(hook) - 76):
            if hook[i:i + 40].split(b"\0")[0] == n.encode() and struct.unpack_from("<I", hook, i + 40)[0] == v["size"] \
                    and hook[i + 44:i + 76].hex() == v["sha256"]:
                found = True
                break
        if not found:
            bad.append("fx3boot_hook.so: its built-in manifest does not hold %s at %d bytes" % (n, v["size"]))
    self_rec = 'static const struct fx3boot_file fx3boot_hook = { "fx3boot_hook.so", %d, { ' % len(hook)
    if self_rec not in (HERE / "fx3boot_hookfile.h").read_text(encoding="utf8"):
        bad.append("fx3boot_hookfile.h does not hold fx3boot_hook.so at %d bytes" % len(hook))
    print("\n".join(bad) if bad else "fx3_run.py holds the %d loader steps of build %s, and every file has its pinned SHA-256" % (len(steps), pins["build"]))
    sys.exit(1 if bad else 0)

print("LOADER_STEPS = {")
for k, v in steps.items():
    print('    "%s": ("sdboot/%s", "%s", %s),' % (k, v["file"], v["sha256"], json.dumps(v["what"])))
print("}")
print("LOADER_STAGE = (%s)" % ", ".join('"%s"' % s for s in pins["stage_order"]))

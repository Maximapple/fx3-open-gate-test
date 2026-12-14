"""Write this build's loader steps into ../../fx3_run.py (between the two marker lines), from fx3boot_pins.json."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE.parents[1] / "fx3_run.py"
BEGIN, END = "# --- loader steps: begin (helper_fx3/sdboot/update_runner.py writes this block)", "# --- loader steps: end"
pins = json.loads((HERE / "fx3boot_pins.json").read_text(encoding="utf8"))
steps = {k: v for k, v in pins["steps"].items() if k.startswith("W")}

lines = [
    BEGIN,
    '# The start-up loader, build %s ("sdboot": helper_fx3/sdboot/, offline-emulated only; NOT run on hardware).' % pins["build"],
    "# W1..W%d stage its files to RAM (/tmp_wbshd/fx3boot), W50..W60 choose a RAM-run plan, W30 runs from RAM, W42 reads status;" % len(pins["stage_order"]),
    "# W40 installs on flash (/etc/fx3boot and /etc/ld.so.preload), W41 uninstalls, W58/W59 toggle /etc/fx3boot/off.",
    "# Any step in LOADER_FLASH can write flash and requires --writes-flash besides --writes-memory.",
    "LOADER_STEPS = {",
]
for k, v in steps.items():
    lines.append('    "%s": ("sdboot/%s", "%s", %s),' % (k, v["file"], v["sha256"], json.dumps(v["what"])))
lines += [
    "}",
    "LOADER_STAGE = (%s)" % ", ".join('"%s"' % s for s in pins["stage_order"]),
    "LOADER_PLANS = {%s}" % ", ".join(
        '"%s": "%s"' % (p, k)
        for k, v in steps.items()
        for p in pins["plans"]
        if v["what"].startswith("RAM only: choose the helper's plan for W30: %s " % p)
    ),
    'LOADER_FLASH = ("W40", "W41", "W58", "W59")',
    'LOADER_BUILD = "%s"' % pins["build"],
    END,
]

text = RUN.read_bytes().decode("utf8")
nl = "\r\n" if "\r\n" in text else "\n"
block = nl.join(lines)
if BEGIN in text:
    a, b = text.index(BEGIN), text.index(END) + len(END)
    text = text[:a] + block + text[b:]
else:
    anchor = "PINS.update({k: v[:2] for k, v in WRITE_STEPS.items()})"
    assert text.count(anchor) == 1
    text = text.replace(anchor, block + nl + "WRITE_STEPS.update(LOADER_STEPS)" + nl + anchor)
RUN.write_bytes(text.encode("utf8"))
print("fx3_run.py: %d loader steps of build %s written" % (len(steps), pins["build"]))

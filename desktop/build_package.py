"""Optional: package the desktop window as an app with PyInstaller, ON THE SYSTEM IT IS FOR (PyInstaller cannot build for another one).

    Windows:  windows\\.venv\\Scripts\\python.exe -m pip install -r desktop\\requirements-build.txt
              windows\\.venv\\Scripts\\python.exe desktop\\build_package.py      -> desktop\\dist\\<kit> Open Gate\\<kit> Open Gate.exe
    macOS:    macos/.venv/bin/python -m pip install -r desktop/requirements-build.txt
              macos/.venv/bin/python desktop/build_package.py                  -> desktop/dist/<kit> Open Gate.app (unsigned: right-click > Open once)
    Linux:    linux/.venv/bin/python -m pip install -r desktop/requirements-build.txt
              linux/.venv/bin/python desktop/build_package.py                  -> desktop/dist/<kit> Open Gate/<kit> Open Gate

The app is the window plus Python, tkinter, pyusb and pycryptodomex (macOS: libusb-package and keyring too). It stays in this kit's folder: it reads
desktop/kit_options.json and runs the kit's own scripts from windows/tools, as the window run from source does. The kit's scripts are
read at run time, so PyInstaller cannot see what they import: this script lists every module they import that this Python has as a
hidden import. Nothing is downloaded by the app; PyInstaller itself comes from requirements-build.txt.
"""
import ast
import importlib.util
import json
import sys
from pathlib import Path

DESK = Path(__file__).resolve().parent
REPO = DESK.parent


def imported_modules(source):
    names = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module)
    return names


def hidden_imports():
    """Every module the kit's Python files import that is not one of the kit's own files and that this Python can import."""
    own, wanted = {"pmca"}, set()
    for p in (REPO / "windows" / "tools").rglob("*.py"):
        own.add(p.stem)
        wanted |= imported_modules(p.read_text(encoding="utf-8", errors="replace"))
    out = []
    for name in sorted(wanted):
        if name.split(".")[0] in own:
            continue
        try:
            if importlib.util.find_spec(name) is not None:
                out.append(name)
        except (ImportError, ValueError):
            continue
    return out


def main():
    try:
        import PyInstaller.__main__ as pyi
    except ImportError:
        raise SystemExit("PyInstaller is not installed in this Python: pip install -r desktop/requirements-build.txt")
    o = json.loads((DESK / "kit_options.json").read_text(encoding="utf-8"))
    name = "%s Open Gate" % o.get("kit", "Camera")
    args = [str(DESK / "open_gate_window.py"), "--noconfirm", "--onedir", "--windowed", "--name", name,
            "--distpath", str(DESK / "dist"), "--workpath", str(DESK / "build"), "--specpath", str(DESK / "build"),
            "--collect-submodules", "usb", "--collect-submodules", "Cryptodome", "--hidden-import", "run_child", "--paths", str(DESK)]
    if importlib.util.find_spec("libusb_package") is not None:
        args += ["--collect-all", "libusb_package"]
    if importlib.util.find_spec("keyring") is not None:                    # macOS: the window's "remember password" Keychain box
        args += ["--collect-all", "keyring"]
    for m in hidden_imports():
        args += ["--hidden-import", m]
    print("PyInstaller with %d hidden imports from the kit's code" % sum(1 for a in args if a == "--hidden-import"))
    pyi.run(args)
    print("Built: %s" % (DESK / "dist" / (name + (".app" if sys.platform == "darwin" else ""))))
    print("Keep it inside this kit's desktop folder: it finds kit_options.json and the kit's scripts from there.")


if __name__ == "__main__":
    main()

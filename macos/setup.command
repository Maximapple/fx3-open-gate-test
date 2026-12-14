#!/bin/bash
# Creates macos/.venv with the packages the launchers need (pyusb, pycryptodomex, and libusb-package, which brings
# libusb itself, so no Homebrew is needed). Needs Python 3.9 or later.
cd "$(dirname "$0")" || exit 1
close() { echo; read -r -p "Press Return to close. "; exit "$1"; }
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
  echo "Python 3.9 or later not found. Install it from python.org, or the Xcode Command Line Tools"
  echo "(run: xcode-select --install), then run this again."
  close 1
fi
python3 -m venv .venv || close 1
.venv/bin/python -m pip install --upgrade pip || close 1
.venv/bin/python -m pip install -r requirements.txt || close 1
# The desktop window (open_gate_window.command) needs tkinter; the .command launchers do not. python.org's Python and the
# Xcode Command Line Tools' have it. Homebrew's leaves it out and ships it as python-tk@<version>, installed here when missing.
if ! .venv/bin/python -c 'import tkinter' 2>/dev/null; then
  PYVER=$(.venv/bin/python -c 'import sys; print("%d.%d" % sys.version_info[:2])')
  BASE=$(.venv/bin/python -c 'import sys; print(sys.base_prefix)')
  BREW=$(command -v brew)
  if [ -n "$BREW" ] && [ "${BASE#"$("$BREW" --prefix)"/}" != "$BASE" ]; then
    echo
    echo "The desktop window needs tkinter, which Homebrew's Python $PYVER leaves out: installing python-tk@$PYVER with Homebrew."
    "$BREW" install "python-tk@$PYVER" || true
  fi
  if .venv/bin/python -c 'import tkinter' 2>/dev/null; then
    echo "tkinter: installed."
  else
    echo
    echo "Note: this Python has no tkinter, so the desktop window (open_gate_window.command) cannot start."
    echo "The .command launchers work without it. For the window, install Python from python.org, delete macos/.venv"
    echo "and run setup.command again (or, with Homebrew's Python: brew install python-tk@$PYVER)."
  fi
fi
echo
echo "Done. No driver is needed on macOS: the launchers ask for your password instead, see README.md."
close 0

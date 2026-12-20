# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller build recipe for MatchaRemover.exe.

Build (on Windows; PyInstaller cannot cross-compile):

    pip install -r requirements.txt pyinstaller pillow
    pyinstaller matcha_remover.spec --noconfirm --clean

Output: dist/MatchaRemover.exe
  * one file, no console window (--onefile --windowed)
  * asks for administrator rights through UAC (--uac-admin)
  * honest Windows version info (see packaging/version_info.template)
  * icon drawn with Pillow at build time; skipped if Pillow is missing
  * UPX is disabled on purpose: UPX-packed executables trigger far more
    antivirus false positives.
"""
import os
import re
import sys

ROOT = os.path.abspath(SPECPATH)          # SPECPATH is provided by PyInstaller
BUILD = os.path.join(ROOT, "build")
os.makedirs(BUILD, exist_ok=True)

# ---- version: single source of truth is matcha_remover/__init__.py
with open(os.path.join(ROOT, "matcha_remover", "__init__.py"), encoding="utf-8") as fh:
    init_src = fh.read()
VERSION = re.search(r'__version__\s*=\s*"([^"]+)"', init_src).group(1)
REPO_URL = re.search(r'REPO_URL\s*=\s*"([^"]+)"', init_src).group(1)
nums = [int(n) for n in re.findall(r"\d+", VERSION)][:4]
VERSION_TUPLE = tuple(nums + [0] * (4 - len(nums)))

with open(os.path.join(ROOT, "packaging", "version_info.template"), encoding="utf-8") as fh:
    template = fh.read()
VERSION_FILE = os.path.join(BUILD, "version_info.txt")
with open(VERSION_FILE, "w", encoding="utf-8") as fh:
    fh.write(template.replace("{vt}", repr(VERSION_TUPLE)).replace("{v}", VERSION).replace("{url}", REPO_URL))

# ---- icon (optional)
ICON = None
try:
    sys.path.insert(0, os.path.join(ROOT, "packaging"))
    from make_icon import make_icon
    ICON = make_icon(os.path.join(BUILD, "icon.ico"))
except Exception as exc:   # Pillow missing or failed: build without an icon
    print(f"[matcha_remover.spec] no icon: {exc}")

a = Analysis(
    [os.path.join(ROOT, "run_gui.py")],
    pathex=[ROOT],
    binaries=[],
    # gui.py imports the engine lazily (so a broken engine can't crash the
    # window); list it explicitly so PyInstaller always bundles it.
    hiddenimports=["matcha_remover.engine"],
    # icon.ico is also bundled so the window title bar can show it.
    datas=[(ICON, ".")] if ICON else [],
    excludes=["pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="MatchaRemover",
    console=False,          # --windowed
    uac_admin=True,         # --uac-admin
    upx=False,
    debug=False,
    strip=False,
    runtime_tmpdir=None,
    icon=ICON,
    version=VERSION_FILE,
)

"""
Matcha Remover - the scan and removal engine.

This module finds and removes the "Matcha External" malware family (a fake
Roblox cheat loader that installs a password stealer / remote-control agent
and an XMRig crypto miner) and undoes the system changes it makes.

Public API (the contract with the GUI lives at the bottom of models.py):

    is_admin() -> bool
    scan(progress=None) -> ScanReport
    remove(findings, progress=None, block_servers=True) -> list[ActionResult]
    write_log(report, results, path) -> str

None of these functions ever raise. Problems are recorded in
ScanReport.errors or in a failed ActionResult instead.

How we decide something is malware (the safety rules)
------------------------------------------------------
Most people running this tool are kids, so a false positive (deleting a real
Windows file, killing a real program) is worse than useless. Everything below
follows the rules in indicators.py:

* Anything under C:\\Windows, Program Files or ProgramData is NEVER touched,
  not even on a hash match (see _is_protected).
* A FILE is malware only if
    - its SHA-256 is in indicators.KNOWN_HASHES, or
    - its name is one of the malware's names AND it sits directly in one of the
      malware's folders under a user's %LOCALAPPDATA% (and is not a validly
      signed program), or
    - it is an unsigned .exe under %LOCALAPPDATA%\\Microsoft\\ whose version
      info claims to be Microsoft's "taskhostw.exe" (the malware's disguise).
* A whole FOLDER (indicators.MALWARE_DIRS) is deleted only after something
  inside it proves it is the malware's folder (see _confirm_malware_dir).
* A SCHEDULED TASK / RUN VALUE / DEFENDER EXCLUSION is removed only if the
  command or path it holds points into a malware location or at a file with a
  known hash. Names alone ("WindowsUpdateTask") never count.
* A PROCESS is stopped only if its program file is malware by the rules above.
  notepad.exe / RuntimeBroker.exe (which the miner hides inside) are stopped
  only if they talk to a Matcha server or were started by the malware.
* Before a process is killed we check it is still the same process (PID +
  start time), so a recycled PID can never hit an innocent program.
* Deletion re-checks the path (_safe_to_delete) and never follows symlinks or
  junctions, so a planted link cannot redirect us into System32.

Nothing here runs or opens the malware: files are only hashed or read as data
(Windows reads version info and signatures without executing code), and the
engine never connects to the network (signature checks use cached data only).

Testing
-------
Everything that talks to Windows goes through a small module-level helper
(_list_processes, _query_tasks, _read_run_values, _check_signature, ...).
tests/test_engine.py replaces those with fakes on Linux using monkeypatch.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import stat
import struct
import subprocess
import sys
import time
import traceback
import zipfile
from dataclasses import dataclass
from collections import deque
from typing import Callable, Iterator, Optional

from . import indicators as ind
from . import pe as _pe
from .models import ActionResult, Finding, Kind, ProgressCallback, ScanReport, Severity

IS_WINDOWS = sys.platform == "win32"

# Windows-only modules. The engine must still import on Linux so the tests
# can run there; every function that needs these checks IS_WINDOWS first.
if IS_WINDOWS:  # pragma: no cover - exercised on Windows only
    import ctypes
    import winreg
    from ctypes import wintypes
else:
    ctypes = None   # type: ignore[assignment]
    winreg = None   # type: ignore[assignment]
    wintypes = None  # type: ignore[assignment]

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is in requirements.txt
    psutil = None  # type: ignore[assignment]


# ============================================================ constants ===

MAX_HASH_BYTES = 100 * 1024 * 1024       # never hash files bigger than this
MAX_ASAR_BYTES = 1024 * 1024 * 1024      # Exodus app.asar marker search limit
MAX_WALK_DEPTH = 8                       # how deep we walk %LOCALAPPDATA%\Microsoft
MAX_WALK_FILES = 50_000                  # safety stop for huge folders
DOWNLOAD_DEPTH = 4                       # Downloads\loader\loader\usermode\app.exe
MAX_ZIP_SCAN_BYTES = 512 * 1024 * 1024   # look inside zips in Downloads / Desktop up to this size
MAX_NESTED_ZIP_BYTES = 64 * 1024 * 1024  # a zip inside a zip is read into memory up to this size
SWEEP_DEPTH = 8                          # how deep the hash-only sweeps go
SWEEP_FILE_LIMIT = 50_000                # candidate files per sweep root
SWEEP_VISIT_LIMIT = 500_000              # directory entries per sweep root (then: "incomplete")
MAX_PE_SCAN_BYTES = 256 * 1024 * 1024    # read PE headers of files up to this size

CREATE_NO_WINDOW = 0x08000000            # no console window flashes in the GUI exe
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_ATTRIBUTE_REPARSE_POINT = 0x400     # symlinks AND junctions
MOVEFILE_REPLACE_EXISTING = 0x1
MOVEFILE_DELAY_UNTIL_REBOOT = 0x4

# Folders in C:\Users that are not real people.
SKIP_PROFILES = {"default", "default user", "public", "all users",
                 "defaultapppool", "wdagutilityaccount"}

# Extensions of Windows programs (for the signature check).
PE_EXTS = {".exe", ".dll", ".scr", ".com", ".sys"}
# Which files in Downloads / Desktop are worth hashing.
DOWNLOAD_HASH_EXTS = {".exe", ".zip", ".scr", ".com", ".rar", ".7z"}
# Which files the wide sweeps look at (others are never opened).
SWEEP_EXTS = DOWNLOAD_HASH_EXTS | {".dll", ".sys", ".part"}
# Files in suspect folders that we also hash (besides the known names).
SUSPECT_HASH_EXTS = {".exe", ".part", ".scr", ".com"}

# State-file names from indicators.MALWARE_STATE_FILES that are too generic to
# trust outside the malware's own folders (lots of apps write a manifest.json).
GENERIC_STATE_FILES = {"manifest.json", "ap.log"}

# File-name groups, used to pick a kid-friendly title.
MINER_NAMES = {"msedgewebview2.exe", "msedgewebview2.exe.part", "xmupd.exe"}
AGENT_NAMES = {"gamedvr.exe", "gamedvr.upd.exe", "gamedvr.upd.part", "tokenbroker.exe",
               "tokenbroker.exe.part", "taskhostw.exe", "taskhostw.upd.exe", "wuauclt.exe"}

# Processes we never kill, even if they somehow end up in a malware process tree.
NEVER_KILL = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
              "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "fontdrvhost.exe",
              "dwm.exe", "memory compression", "secure system"}

EXODUS_INFECTED_SUFFIX = ".matcha-infected"

# Paths embedded in a command line, e.g. cmd /c start "" "C:\...\GameDVR.exe".
_PATH_IN_CMD_RE = re.compile(
    r'(?:[A-Za-z]:|%[A-Za-z_()]+%)\\[^"<>|*?\r\n]*?\.(?:exe|part|com|scr|bat|cmd|js|vbs|ps1)\b',
    re.IGNORECASE)
_FIRST_EXE_RE = re.compile(r"(.+?\.(?:exe|com|bat|cmd|scr))(?=\s|$)", re.IGNORECASE)


# ============================================================ small data ===

@dataclass
class Profile:
    """One real user folder under C:\\Users."""
    name: str
    home: str
    localappdata: str


@dataclass
class ProcInfo:
    pid: int
    name: str
    exe: Optional[str]          # None when Windows denies access (not admin)
    ppid: Optional[int]
    cmdline: list[str]
    create_time: float


@dataclass
class TaskInfo:
    path: str                   # folder, e.g. "\" or "\Microsoft\Windows\"
    name: str
    actions: list[tuple[str, str]]   # (program, arguments) of each "start a program" action

    @property
    def full_name(self) -> str:
        folder = self.path or "\\"
        if not folder.endswith("\\"):
            folder += "\\"
        return folder + self.name


@dataclass
class RunValue:
    root: str                   # "HKU" or "HKLM"
    subkey: str                 # e.g. "S-1-5-21-...\Software\Microsoft\Windows\CurrentVersion\Run"
    name: str
    data: str
    view: int = 0               # winreg.KEY_WOW64_* flag for HKLM


@dataclass
class Verdict:
    """Why a path counts as malware."""
    reason: str
    severity: Severity
    sha256: Optional[str] = None
    hash_desc: Optional[str] = None
    proof: bool = False         # proven by content (hash / fingerprint), not just by location


class _Ctx:
    """Per-run caches and the error list."""

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.incomplete: list[str] = []          # why the scan is not a full "clean" answer
        self.proven: dict[str, str] = {}         # casefolded path -> why it is Matcha
        self._hash_cache: dict[tuple, Optional[str]] = {}
        self._sig_cache: dict[str, Optional[bool]] = {}
        self._pe_cache: dict[tuple, Optional[dict]] = {}

    def mark_incomplete(self, why: str) -> None:
        if why not in self.incomplete:
            self.incomplete.append(why)

    def pe(self, path: str) -> Optional[dict]:
        """PE header facts (see pe.py), cached; None if not a readable PE file."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (_cf(path), st.st_size, getattr(st, "st_mtime_ns", 0))
        if key not in self._pe_cache:
            info = None
            if st.st_size <= MAX_PE_SCAN_BYTES:
                try:
                    info = _pe.pe_info(path)
                except (OSError, ValueError, struct.error):
                    info = None
            self._pe_cache[key] = info
        return self._pe_cache[key]

    def note(self, msg: str) -> None:
        if msg not in self.errors:
            self.errors.append(msg)

    def sha256(self, path: str) -> Optional[str]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (_cf(path), st.st_size, getattr(st, "st_mtime_ns", 0))
        if key not in self._hash_cache:
            self._hash_cache[key] = _sha256_file(path)
        return self._hash_cache[key]

    def signature(self, path: str) -> Optional[bool]:
        """True = validly signed, False = not signed / bad signature, None = unknown."""
        key = _cf(path)
        if key not in self._sig_cache:
            try:
                self._sig_cache[key] = _check_signature(path)
            except Exception:
                self._sig_cache[key] = None
        return self._sig_cache[key]


class _Progress:
    """Wraps the GUI callback so an exception in it can never break the engine."""

    def __init__(self, cb: Optional[ProgressCallback]) -> None:
        self.cb = cb

    def __call__(self, msg: str, frac: float) -> None:
        if self.cb is None:
            return
        try:
            self.cb(msg, max(0.0, min(1.0, float(frac))))
        except Exception:
            pass


# ======================================================== path helpers ===
# Paths are compared as lists of lower-cased parts, split on both "\" and
# "/", so the same code works on Windows and on the Linux test machine.

def _cf(path: str) -> str:
    return os.path.normpath(path or "").casefold()


def _parts(path: str) -> list[str]:
    text = (path or "").strip().strip('"').strip()
    return [p.casefold() for p in re.split(r"[\\/]+", text) if p and p != "."]


def _rel_parts(rel: str) -> list[str]:
    """Indicator paths ("Microsoft\\GameDVR") as part lists."""
    return _parts(rel)


def _join_rel(base: str, rel: str) -> str:
    return os.path.join(base, *[p for p in re.split(r"[\\/]+", rel) if p])


def _starts_with(seq: list[str], prefix: list[str]) -> bool:
    return len(seq) >= len(prefix) and seq[: len(prefix)] == prefix


def _expand(path: str) -> str:
    """Expand %VARS% (Windows only) and strip quotes."""
    path = (path or "").strip().strip('"').strip()
    if IS_WINDOWS:
        path = os.path.expandvars(path)
    return path


def _protected_roots() -> list[list[str]]:
    """System folders taken from the environment (C:\\Windows, Program Files ...)."""
    roots = []
    for var in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
                "ProgramData", "CommonProgramFiles", "CommonProgramFiles(x86)"):
        value = os.environ.get(var)
        if value:
            roots.append(_parts(value))
    return [r for r in roots if len(r) >= 2]


def _is_protected(path: str) -> bool:
    """True for anything inside Windows / Program Files / ProgramData.

    Deliberately broad: the malware only ever lives in user folders, so being
    over-protective here costs nothing.
    """
    parts = _parts(path)
    if not parts:
        return True
    if any(p in ("program files", "program files (x86)", "programdata") for p in parts):
        return True
    if len(parts) >= 2 and re.fullmatch(r"[a-z]:", parts[0]) and parts[1] == "windows":
        return True
    for a, b in zip(parts, parts[1:]):
        if a == "windows" and b in ("system32", "syswow64", "winsxs", "systemapps", "servicing"):
            return True
    return any(_starts_with(parts, root) for root in _protected_roots())


def _localappdata_rel_parts(parts: list[str]) -> Optional[list[str]]:
    # Search from the end: the innermost "AppData\Local" is the one that counts.
    for i in range(len(parts) - 1, -1, -1):
        p = parts[i]
        if p == "%localappdata%":
            return parts[i + 1:]
        if p in ("%temp%", "%tmp%"):
            return ["temp"] + parts[i + 1:]
        if p == "appdata" and i + 1 < len(parts) and parts[i + 1] == "local":
            return parts[i + 2:]
    return None


def _localappdata_rel(path: str) -> Optional[list[str]]:
    """Parts of `path` after "...\\AppData\\Local\\" (or %LOCALAPPDATA%), else None."""
    return _localappdata_rel_parts(_parts(path))


def _location_reason(path: str, allow_dir_itself: bool = False) -> Optional[str]:
    """String-only check: does `path` point into a malware location?

    Looks at the path text only (no disk access), so it also works for
    commands whose file is already gone.
    """
    if _is_protected(path):
        return None
    rel = _localappdata_rel(path)
    if not rel:
        return None
    for d in ind.MALWARE_DIRS:
        dp = _rel_parts(d)
        if _starts_with(rel, dp) and (len(rel) > len(dp) or allow_dir_itself):
            return f"inside the malware folder %LOCALAPPDATA%\\{d}"
    name, parent = rel[-1], rel[:-1]
    suspect = [_rel_parts(s) for s in ind.SUSPECT_DIRS]
    if parent in suspect:
        names = {n.casefold() for n in ind.MALWARE_FILE_NAMES}
        state = {n.casefold() for n in ind.MALWARE_STATE_FILES} - GENERIC_STATE_FILES
        if name in names or name in state:
            return f"malware file name '{rel[-1]}' in %LOCALAPPDATA%\\{os.sep.join(parent)}"
    return None


def _paths_in_command(cmd: str) -> list[str]:
    """Every file path we can find in a command line (first program + embedded paths)."""
    cmd = (cmd or "").strip()
    if not cmd:
        return []
    found: list[str] = []
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        found.append(cmd[1:end] if end > 0 else cmd[1:])
    else:
        m = _FIRST_EXE_RE.match(cmd)
        found.append(m.group(1) if m else cmd.split()[0])
    found += [m.group(0).strip() for m in _PATH_IN_CMD_RE.finditer(cmd)]
    out, seen = [], set()
    for p in found:
        if p and p.casefold() not in seen:
            seen.add(p.casefold())
            out.append(p)
    return out


def _is_link(entry: os.DirEntry) -> bool:
    """True for symlinks and junctions. We never walk into or follow these."""
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def _path_is_link(path: str) -> bool:
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def _iter_files(root: str, max_depth: int, limit: int = MAX_WALK_FILES,
                want: Optional[Callable[[str], bool]] = None,
                on_truncate: Optional[Callable[[str], None]] = None,
                visit_limit: Optional[int] = None,
                skip_dirs: Optional[set[str]] = None) -> Iterator[str]:
    """Yield files under `root` (depth 0 = direct children), never following links.

    Breadth-first, so shallow folders (Downloads\\loader\\loader) are reached
    before deep asset trees. Only files accepted by `want` count towards
    `limit`; `visit_limit` bounds the total number of entries looked at.
    When either limit is hit, `on_truncate(root)` is called (if given), so the
    caller can report that the folder was only partly checked.
    """
    count = visits = 0
    queue = deque([(root, 0)])
    skip = skip_dirs or set()
    while queue:
        folder, depth = queue.popleft()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for e in entries:
            visits += 1
            if visit_limit is not None and visits > visit_limit:
                if on_truncate:
                    on_truncate(root)
                return
            if _is_link(e):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if depth < max_depth and _cf(e.path) not in skip:
                        queue.append((e.path, depth + 1))
                elif e.is_file(follow_symlinks=False):
                    if want is not None and not want(e.name):
                        continue
                    count += 1
                    if count > limit:
                        if on_truncate:
                            on_truncate(root)
                        return
                    yield e.path
            except OSError:
                continue


def _sha256_file(path: str, limit: int = MAX_HASH_BYTES) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _known_hash(h: Optional[str]) -> Optional[str]:
    if not h:
        return None
    return ind.KNOWN_HASHES.get(h.lower())


def _users_root() -> str:
    """Folder that holds all user profiles (normally C:\\Users)."""
    return os.environ.get("SystemDrive", "C:") + "\\Users"


def _list_profiles(ctx: _Ctx) -> list[Profile]:
    root = _users_root()
    profiles = []
    try:
        entries = list(os.scandir(root))
    except OSError as e:
        ctx.note(f"Could not list user folders in {root}: {e}")
        return profiles
    for e in entries:
        if e.name.casefold() in SKIP_PROFILES or _is_link(e):
            continue
        try:
            if not e.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        lad = os.path.join(e.path, "AppData", "Local")
        if os.path.isdir(lad) or os.path.isfile(os.path.join(e.path, "NTUSER.DAT")):
            profiles.append(Profile(e.name, e.path, lad))
    return profiles


# ===================================================== the core verdict ===

def _path_verdict(ctx: _Ctx, path: str) -> Optional[Verdict]:
    """Is the file at `path` (which may no longer exist) malware?

    Order matters: protected locations are rejected before anything else,
    a hash match is proof, and a validly signed program is never treated as
    malware based on its location alone.
    """
    path = _expand(path)
    if not path or _is_protected(path):
        return None
    is_file = os.path.isfile(path)
    sha = None
    if is_file:
        sha = ctx.sha256(path)
        desc = _known_hash(sha)
        if desc:
            return Verdict(f"SHA-256 matches a known Matcha file: {desc}", Severity.CRITICAL, sha, desc,
                           proof=True)
    proven = ctx.proven.get(_cf(path))
    if proven:
        return Verdict(proven, Severity.HIGH, sha, proof=True)
    if is_file:
        sv = _structural_verdict(ctx, path, sha)
        if sv:
            return sv
    loc = _location_reason(path)
    if loc:
        if is_file and os.path.splitext(path)[1].casefold() in PE_EXTS and ctx.signature(path) is True:
            return None   # a properly signed program in that folder is not this malware
        return Verdict(loc, Severity.HIGH, sha)
    return None


def _structural_verdict(ctx: _Ctx, path: str, sha: Optional[str] = None) -> Optional[Verdict]:
    """A re-packed copy of the second build: same protector layout AND same
    import fingerprint as a known Matcha file, and not validly signed."""
    if os.path.splitext(path)[1].casefold() not in PE_EXTS or _is_protected(path):
        return None
    info = ctx.pe(path)
    if not info or not info.get("protector_like") or info.get("signed_blob"):
        return None
    desc = ind.KNOWN_IMPORT_FINGERPRINTS.get(info.get("imphash") or "")
    if not desc or ctx.signature(path) is True:
        return None
    return Verdict(f"packed exactly like {desc} (same protector layout and import fingerprint "
                   f"{info['imphash']}), and not signed", Severity.HIGH, sha, desc, proof=True)


def _file_title(path: str, hash_desc: Optional[str] = None) -> str:
    name = os.path.basename(_expand(path)).casefold()
    hd = (hash_desc or "").casefold()
    if "second build" in hd:
        if name.endswith(".zip") or ".zip" in hd:
            return "Matcha download (loader.zip)"
        if "map.exe" in hd:
            return "Matcha driver loader (map.exe)"
        if "app.exe" in hd:
            return "Matcha cheat program (app.exe)"
        return "Matcha loader (loader.exe)"
    if "miner" in hd or name in MINER_NAMES:
        return "Hidden crypto miner"
    if "loader" in hd or ".zip" in hd or name == "loader.exe" or name.endswith(".zip"):
        return "Fake Roblox cheat download (Matcha External)"
    if "stealer" in hd or name in AGENT_NAMES:
        return "Password-stealing program"
    return "Leftover file from the malware"


def _file_detail(path: str, v: Verdict) -> str:
    lines = [path, f"Why: {v.reason}"]
    if v.sha256:
        lines.append(f"SHA-256: {v.sha256}")
    return "\n".join(lines)


# ================================================================ scan ===

def is_admin() -> bool:
    """True when running elevated (needed to clean everything)."""
    try:
        if IS_WINDOWS:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def scan(progress: Optional[ProgressCallback] = None) -> ScanReport:
    """Look for every trace of Matcha. Never raises."""
    prog = _Progress(progress)
    ctx = _Ctx()
    findings: list[Finding] = []
    admin = False
    try:
        admin = is_admin()
        if not admin:
            ctx.note("Not running as administrator: some hidden programs and settings "
                     "may not be visible. Run Matcha Remover as administrator for a full scan.")
            ctx.mark_incomplete("Matcha Remover was not run as administrator")
        prog("Looking at user folders...", 0.02)
        profiles = _guard(ctx, "listing user folders", lambda: _list_profiles(ctx), [])

        file_findings: list[Finding] = []
        seen: set[str] = set()
        for i, prof in enumerate(profiles):
            base = 0.05 + 0.55 * i / max(1, len(profiles))
            prog(f"Checking files of user '{prof.name}'...", base)
            file_findings += _guard(ctx, f"checking files of {prof.name}",
                                    lambda p=prof: _scan_profile_files(ctx, p, seen), [])

        prog("Checking other folders and drives...", 0.55)
        file_findings += _guard(ctx, "checking other folders and drives",
                                lambda: _scan_machine_wide(ctx, seen, profiles), [])
        prog("Checking startup folders...", 0.6)
        file_findings += _guard(ctx, "checking startup folders",
                                lambda: _scan_startup_folders(ctx, profiles, seen), [])

        exodus_dirs = [f.extra.get("app_dir") for f in file_findings
                       if f.kind == Kind.EXODUS and f.extra.get("app_dir")]
        prog("Checking running programs...", 0.62)
        findings += _guard(ctx, "checking running programs",
                           lambda: _scan_processes(ctx, exodus_dirs), [])
        prog("Checking scheduled tasks...", 0.70)
        findings += _guard(ctx, "checking scheduled tasks", lambda: _scan_tasks(ctx), [])
        prog("Checking startup entries in the registry...", 0.78)
        findings += _guard(ctx, "checking startup entries", lambda: _scan_run_values(ctx), [])
        prog("Checking services and drivers...", 0.84)
        findings += _guard(ctx, "checking services and drivers", lambda: _scan_services(ctx), [])
        # Programs proven to be Matcha by content that run / start from somewhere
        # the file sweeps did not reach: delete the file too, and look next to it.
        prog("Checking the folders those programs came from...", 0.88)
        file_findings += _guard(ctx, "checking the folders of running malware",
                                lambda: _promote_targets(ctx, findings + file_findings, seen), [])
        prog("Checking Windows Security settings...", 0.92)
        findings += _guard(ctx, "checking Windows Security exclusions",
                           lambda: _scan_defender(ctx, file_findings), [])
        findings += file_findings

        if _guard(ctx, "checking the malware marker", _agent_mutex_exists, False) and \
                not any(f.kind == Kind.PROCESS for f in findings):
            ctx.note("The malware's marker (Local\\TaskHostWindow) is active, but its program "
                     "could not be found. Run as administrator, or restart and scan again.")
    except Exception as e:  # last line of defence: never raise to the GUI
        ctx.note(f"Unexpected error while scanning: {e!r}\n{traceback.format_exc()}")
        ctx.mark_incomplete("the scan stopped because of an unexpected error")
    prog("Scan finished.", 1.0)
    return ScanReport(findings=_dedupe(findings), is_admin=admin, errors=ctx.errors,
                      incomplete=list(ctx.incomplete))


def _guard(ctx: _Ctx, what: str, fn: Callable, default):
    """Run one scan step; on error, note it and carry on with the others."""
    try:
        return fn()
    except Exception as e:
        ctx.note(f"Problem while {what}: {e!r}")
        ctx.mark_incomplete(f"a check failed ({what})")
        return default


def _dedupe(findings: list[Finding]) -> list[Finding]:
    out, seen = [], set()
    for f in findings:
        key = (f.kind, f.target.casefold())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------- files ---

def _scan_profile_files(ctx: _Ctx, prof: Profile, seen: set[str]) -> list[Finding]:
    out: list[Finding] = []

    def add_file(path: str, v: Verdict, kind: Kind = Kind.FILE, title: Optional[str] = None) -> None:
        key = _cf(path)
        if key in seen:
            return
        seen.add(key)
        sev = Severity.CRITICAL if v.hash_desc else v.severity
        out.append(Finding(kind=kind, severity=sev, title=title or _file_title(path, v.hash_desc),
                           detail=_file_detail(path, v), target=path,
                           extra={"user": prof.name, "localappdata": prof.localappdata,
                                  "sha256": v.sha256}))

    lad = prof.localappdata
    if os.path.isdir(lad):
        # 1) The malware's own folders (GameDVR, fake EdgeWebView 133.0.3065.92).
        for rel in ind.MALWARE_DIRS:
            folder = _join_rel(lad, rel)
            if not os.path.isdir(folder) or _path_is_link(folder):
                continue
            proof = _confirm_malware_dir(ctx, folder, rel)
            files = list(_iter_files(folder, MAX_WALK_DEPTH, 5000))
            if proof:
                for f in files:
                    name = os.path.basename(f).casefold()
                    sha = ctx.sha256(f)
                    desc = _known_hash(sha)
                    if desc:
                        add_file(f, Verdict(f"SHA-256 matches: {desc}", Severity.CRITICAL, sha, desc))
                    elif name in _all_malware_names() or os.path.splitext(name)[1] in SUSPECT_HASH_EXTS:
                        add_file(f, Verdict(f"inside the confirmed malware folder ({proof})",
                                            Severity.HIGH, sha))
                key = _cf(folder)
                if key not in seen:
                    seen.add(key)
                    out.append(Finding(
                        kind=Kind.FOLDER, severity=Severity.HIGH, title="Hidden malware folder",
                        detail=f"{folder}\nWhy: {proof}\nContains {len(files)} file(s)",
                        target=folder,
                        extra={"user": prof.name, "localappdata": lad, "rel": rel}))
            else:
                # Not proven to be the malware's folder (e.g. a real per-user
                # WebView2 of the same version): only exact hash matches count.
                for f in files:
                    sha = ctx.sha256(f) if os.path.splitext(f)[1].casefold() in SUSPECT_HASH_EXTS else None
                    desc = _known_hash(sha)
                    if desc:
                        add_file(f, Verdict(f"SHA-256 matches: {desc}", Severity.CRITICAL, sha, desc))

        # 2) Single files with the malware's names dropped in suspect folders.
        for rel in ind.SUSPECT_DIRS:
            folder = _join_rel(lad, rel)
            for f in _iter_files(folder, 0, 20000) if os.path.isdir(folder) else []:
                name = os.path.basename(f).casefold()
                if name in _all_malware_names() or os.path.splitext(name)[1] in SUSPECT_HASH_EXTS:
                    v = _path_verdict(ctx, f)
                    if v:
                        add_file(f, v)

        # 3) Unsigned programs disguised as Microsoft's taskhostw.exe.
        ms = os.path.join(lad, "Microsoft")
        if os.path.isdir(ms):
            for f in _iter_files(ms, MAX_WALK_DEPTH):
                if not f.casefold().endswith(".exe") or _cf(f) in seen or _is_protected(f):
                    continue
                try:
                    if os.path.getsize(f) > MAX_HASH_BYTES:
                        continue
                    orig = _get_original_filename(f)
                except Exception:
                    continue
                if not orig or orig.strip().casefold() != ind.FAKE_ORIGINAL_FILENAME.casefold():
                    continue
                sig = ctx.signature(f)
                if sig is False:
                    sha = ctx.sha256(f)
                    desc = _known_hash(sha)
                    add_file(f, Verdict("unsigned program pretending to be Microsoft's "
                                        "taskhostw.exe (fake version info)",
                                        Severity.CRITICAL if desc else Severity.HIGH, sha, desc),
                             title="Password-stealing program")
                elif sig is None:
                    ctx.note(f"Could not check the signature of {f} (it claims to be "
                             "taskhostw.exe). It was left alone to be safe.")

        # 4) Infected Exodus wallet.
        out += _scan_exodus(ctx, prof, seen)

    # 5) The original download in Downloads / Desktop (and OneDrive copies).
    out += _scan_downloads(ctx, prof, seen)
    # 6) The rest of the profile: Documents, Temp extraction folders, Roaming...
    out += _scan_profile_wide(ctx, prof, seen)
    return out


def _all_malware_names() -> set[str]:
    return {n.casefold() for n in ind.MALWARE_FILE_NAMES} | \
           {n.casefold() for n in ind.MALWARE_STATE_FILES}


def _confirm_malware_dir(ctx: _Ctx, folder: str, rel: str) -> Optional[str]:
    """Return a reason if `folder` provably belongs to the malware, else None."""
    files = list(_iter_files(folder, MAX_WALK_DEPTH, 5000))
    for f in files:
        if os.path.splitext(f)[1].casefold() in SUSPECT_HASH_EXTS:
            desc = _known_hash(ctx.sha256(f))
            if desc:
                return f"contains a known Matcha file ({desc})"

    names = {os.path.basename(f).casefold(): f for f in files}
    is_webview = _rel_parts(rel)[-1:] == [ind.FAKE_WEBVIEW_VERSION.casefold()]
    if is_webview:
        manifest = names.get("manifest.json")
        if manifest:
            try:
                with open(manifest, "rb") as fh:
                    text = fh.read(64 * 1024).decode("utf-8", "replace")
                compact = re.sub(r"\s+", "", text)
                if ind.FAKE_WEBVIEW_MANIFEST_MARKER in compact and '"installed":true' in compact:
                    return "contains the miner's fake manifest.json"
            except OSError:
                pass
        exe = names.get("msedgewebview2.exe")
        if exe and ctx.signature(exe) is False:
            return "msedgewebview2.exe here is not signed by Microsoft (the real one is)"
        return None

    # Any other malware folder (GameDVR): the malware's own file names are proof,
    # unless the only match is a validly signed program.
    for name, f in names.items():
        if name in _all_malware_names():
            if os.path.splitext(name)[1] in PE_EXTS and ctx.signature(f) is True:
                continue
            return f"contains the malware file '{os.path.basename(f)}'"
    return None


def _sweep(ctx: _Ctx, root: str, depth: int, seen: set[str], user: str = "",
           full_hash="", skip_dirs: Optional[set[str]] = None,
           root_is_bundle: bool = False) -> list[Finding]:
    """Hash-only search of one folder tree for Matcha's files. Never removes by name.

    A file is flagged only if (a) its SHA-256 is known, (b) it is a zip that
    contains a known file, or (c) it is a re-packed copy of the second build
    (see _structural_verdict). `full_hash`: True hashes every candidate
    (Downloads / Desktop, where the download normally is); "exe" hashes
    programs and archives but not .dll/.sys (rest of the profile); "" hashes
    only files whose size matches a known file, so whole drives stay fast.
    """
    out: list[Finding] = []
    if not root or not os.path.isdir(root) or _path_is_link(root) or _is_protected(root):
        return out
    want = lambda name: os.path.splitext(name)[1].casefold() in SWEEP_EXTS  # noqa: E731
    truncated = lambda r: ctx.mark_incomplete(  # noqa: E731
        f"{r} has too many files; only part of it was checked")
    found: list[tuple[str, Verdict]] = []
    anchors: list[str] = []          # already-reported proven files, still usable as bundle anchors
    for f in _iter_files(root, depth, SWEEP_FILE_LIMIT, want=want, on_truncate=truncated,
                         visit_limit=SWEEP_VISIT_LIMIT, skip_dirs=skip_dirs):
        if _cf(f) in seen:
            if _cf(f) in ctx.proven:
                anchors.append(f)
            continue
        if _is_protected(f):
            continue
        v = _sweep_verdict(ctx, f, full_hash)
        if v:
            found.append((f, v))

    # Second build: files laid out like the known bundle next to a proven file
    # (Downloads\\loader\\loader\\{loader,app,map}.exe + usermode\\app.exe) are
    # Matcha too, as long as they are packed the same way and not signed.
    proven_dirs = []
    for f in [f for f, _v in found] + anchors:
        name = os.path.basename(f).casefold()
        parent = os.path.dirname(f)
        if os.path.basename(parent).casefold() == "usermode":
            parent = os.path.dirname(parent)
        if name in {os.path.basename(x).casefold() for x in ind.BUNDLE_LAYOUT} and \
                (root_is_bundle or _cf(parent) != _cf(root)):
            proven_dirs.append((parent, f))
    have = {_cf(f) for f, _v in found}
    for folder, anchor in proven_dirs:
        for rel in ind.BUNDLE_LAYOUT:
            cand = os.path.join(folder, *rel.split("\\"))
            if _cf(cand) in have or _cf(cand) in seen or not os.path.isfile(cand) or _is_protected(cand):
                continue
            info = ctx.pe(cand)
            if info and info.get("protector_like") and not info.get("signed_blob") and \
                    ctx.signature(cand) is not True:
                have.add(_cf(cand))
                found.append((cand, Verdict(f"part of the same Matcha folder as {anchor} (same file "
                                            "layout, packed the same way, not signed)",
                                            Severity.HIGH, ctx.sha256(cand), "second build", proof=True)))

    for f, v in found:
        key = _cf(f)
        if key in seen:
            continue
        seen.add(key)
        ctx.proven[key] = v.reason
        is_dl = f.casefold().endswith(".zip") or os.path.basename(f).casefold() in \
            {n.casefold() for n in ind.DOWNLOAD_NAMES}
        out.append(Finding(
            kind=Kind.DOWNLOAD if is_dl else Kind.FILE,
            severity=Severity.CRITICAL if v.severity == Severity.CRITICAL else Severity.HIGH,
            title=_file_title(f, v.hash_desc) if v.hash_desc else "Fake Roblox cheat download (Matcha External)",
            detail=_file_detail(f, v), target=f,
            extra={"user": user, "sha256": v.sha256, "bundle": True, "proof": True}))
    return out


def _sweep_verdict(ctx: _Ctx, f: str, full_hash) -> Optional[Verdict]:
    ext = os.path.splitext(f)[1].casefold()
    size = _size(f)
    if ext == ".zip" and size <= MAX_ZIP_SCAN_BYTES:
        sha = ctx.sha256(f) if (full_hash or size in ind.KNOWN_SIZES) else None
        desc = _known_hash(sha)
        if desc:
            return Verdict(f"SHA-256 matches a known Matcha file: {desc}", Severity.CRITICAL, sha, desc, proof=True)
        why = _zip_contains_known(f)
        return Verdict(why, Severity.CRITICAL, sha, "zip", proof=True) if why else None
    sha = None
    if size in ind.KNOWN_SIZES:
        sha = ctx.sha256(f) if size <= MAX_HASH_BYTES else _sha256_file(f, size)
    elif size <= MAX_HASH_BYTES and (full_hash is True or (full_hash == "exe" and ext in DOWNLOAD_HASH_EXTS)):
        sha = ctx.sha256(f)
    desc = _known_hash(sha)
    if desc:
        return Verdict(f"SHA-256 matches a known Matcha file: {desc}", Severity.CRITICAL, sha, desc, proof=True)
    if ext in PE_EXTS:
        return _structural_verdict(ctx, f, sha)
    return None


def _download_roots(prof: Profile) -> list[str]:
    """Downloads / Desktop of a profile, including every OneDrive folder's copies."""
    roots = [os.path.join(prof.home, "Downloads"), os.path.join(prof.home, "Desktop")]
    try:
        for e in os.scandir(prof.home):
            if e.name.casefold().startswith("onedrive") and e.is_dir(follow_symlinks=False):
                roots.append(e.path)   # OneDrive, "OneDrive - Contoso", localized Desktop inside
    except OSError:
        pass
    return roots


def _scan_downloads(ctx: _Ctx, prof: Profile, seen: set[str]) -> list[Finding]:
    """Where the download normally is: hash every candidate, deep."""
    out: list[Finding] = []
    for folder in _download_roots(prof):
        out += _sweep(ctx, folder, SWEEP_DEPTH, seen, prof.name, full_hash=True)
    return out


def _scan_profile_wide(ctx: _Ctx, prof: Profile, seen: set[str]) -> list[Finding]:
    """Everything else in the profile (Documents, Videos, the profile root, Temp
    extraction folders like Temp1_loader.zip / Rar$EX / 7zO, Roaming). Only
    same-size files are hashed; packed PE headers are fingerprinted."""
    skip = {_cf(r) for r in _download_roots(prof)} | {_cf(os.path.join(prof.home, "AppData"))}
    out = _sweep(ctx, prof.home, SWEEP_DEPTH, seen, prof.name, full_hash="exe", skip_dirs=skip)
    appdata = os.path.join(prof.home, "AppData")
    out += _sweep(ctx, os.path.join(prof.localappdata, "Temp"), 6, seen, prof.name, full_hash="exe")
    out += _sweep(ctx, os.path.join(appdata, "Roaming"), 6, seen, prof.name, full_hash="exe")
    return out


def _scan_machine_wide(ctx: _Ctx, seen: set[str], profiles: list[Profile]) -> list[Finding]:
    """Places outside the user profiles: C:\\ProgramData, C:\\Windows\\Temp, folders
    in the drive root (C:\\Games...), other fixed drives, and Downloads/Desktop
    folders that were moved elsewhere (User Shell Folders)."""
    out: list[Finding] = []
    homes = {_cf(p.home) for p in profiles}
    for root, depth, full in _machine_roots() + [(r, SWEEP_DEPTH, True) for r in _shell_folder_roots()]:
        if any(_cf(root).startswith(h + "\\") or _cf(root).startswith(h + "/") or _cf(root) == h
               for h in homes):
            continue   # already covered by the profile sweeps
        out += _sweep(ctx, root, depth, seen, full_hash=full,
                      skip_dirs={_cf(x) for x in _machine_skip_dirs()})
    return out


def _machine_skip_dirs() -> list[str]:
    sd = os.environ.get("SystemDrive", "C:") + "\\"
    names = ["Windows", "Program Files", "Program Files (x86)", "ProgramData", "Users",
             "$Recycle.Bin", "System Volume Information", "Recovery", "$WinREAgent", "PerfLogs"]
    return [sd + n for n in names]


def _machine_roots() -> list[tuple[str, int, object]]:
    """(folder, depth, hash-everything) for the machine-wide sweep. Windows only."""
    if not IS_WINDOWS:
        return []
    sd = os.environ.get("SystemDrive", "C:") + "\\"
    roots = [(os.environ.get("ProgramData", sd + "ProgramData"), 6, ""),
             (os.path.join(os.environ.get("SystemRoot", sd + "Windows"), "Temp"), 4, "exe"),
             (sd, 6, "")]
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if mask & (1 << i):
                d = f"{chr(65 + i)}:\\"
                if d.casefold() != sd.casefold() and ctypes.windll.kernel32.GetDriveTypeW(d) == 3:
                    roots.append((d, 5, ""))   # DRIVE_FIXED only, never network / USB
    except Exception:
        pass
    return roots


def _shell_folder_roots() -> list[str]:
    """Downloads / Desktop / Documents of every loaded user, as Windows really has
    them (they can be moved to D:\\ through the folder's Location tab)."""
    if not IS_WINDOWS:
        return []
    names = {"Desktop", "Personal", "{374DE290-123F-4565-9164-39C4925E467B}"}
    out = []
    for rv in _enum_hku_values("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders"):
        if rv.name in names and rv.data and os.path.isdir(rv.data):
            out.append(rv.data)
    return sorted(set(out), key=str.casefold)


def _enum_hku_values(subkey: str) -> list[RunValue]:
    out: list[RunValue] = []
    if not IS_WINDOWS:
        return out
    i = 0
    while True:
        try:
            sid = winreg.EnumKey(winreg.HKEY_USERS, i)
        except OSError:
            break
        i += 1
        if not sid.casefold().endswith("_classes"):
            out += _enum_values("HKU", winreg.HKEY_USERS, sid + "\\" + subkey, 0)
    return out


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 1 << 62


def _zip_contains_known(path: str, _data: Optional[bytes] = None, _nested: bool = False) -> Optional[str]:
    """Look inside a zip WITHOUT extracting it to disk: hash its members (any
    name), look one level into zips inside it, and for password-protected zips
    compare the stored names and sizes with the known files."""
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(_data) if _data is not None else path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                base = name.rsplit("/", 1)[-1].casefold()
                ext = os.path.splitext(base)[1]
                if info.flag_bits & 0x1:   # encrypted: names and sizes are still readable
                    if ind.KNOWN_SIZES.get(info.file_size, "").casefold() == base:
                        return (f"the password-protected zip contains '{info.filename}' with exactly the "
                                f"size of a known Matcha file ({info.file_size} bytes)")
                    continue
                if ext == ".zip" and not _nested and info.file_size <= MAX_NESTED_ZIP_BYTES:
                    try:
                        inner = _zip_contains_known(path, zf.read(info), _nested=True)
                    except (RuntimeError, zipfile.BadZipFile, OSError, NotImplementedError, ValueError):
                        inner = None
                    if inner:
                        return f"it contains '{info.filename}', and {inner}"
                    continue
                if info.file_size > MAX_HASH_BYTES and info.file_size not in ind.KNOWN_SIZES:
                    continue
                if ext not in SWEEP_EXTS and info.file_size not in ind.KNOWN_SIZES:
                    continue
                h = hashlib.sha256()
                try:
                    with zf.open(info) as fh:
                        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                            h.update(chunk)
                except (RuntimeError, zipfile.BadZipFile, OSError, NotImplementedError):
                    continue   # unsupported compression (e.g. Deflate64)
                desc = _known_hash(h.hexdigest())
                if desc:
                    return f"the zip contains '{info.filename}', a known Matcha file ({desc})"
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return None
    return None


def _scan_exodus(ctx: _Ctx, prof: Profile, seen: set[str]) -> list[Finding]:
    out: list[Finding] = []
    root = os.path.join(prof.localappdata, ind.EXODUS_DIR)
    try:
        entries = list(os.scandir(root)) if os.path.isdir(root) else []
    except OSError:
        entries = []
    for e in entries:
        if not e.name.casefold().startswith("app-") or _is_link(e) or not e.is_dir():
            continue
        asar = os.path.join(e.path, "resources", "app.asar")
        if not os.path.isfile(asar) or _cf(asar) in seen:
            continue
        markers = _find_markers(asar, ind.EXODUS_PATCH_MARKERS)
        if markers:
            seen.add(_cf(asar))
            shown = ", ".join(m.decode("ascii", "replace") for m in markers)
            out.append(Finding(
                kind=Kind.EXODUS, severity=Severity.CRITICAL, title="Infected Exodus wallet app",
                detail=f"{asar}\nWhy: the wallet app was modified by Matcha (found: {shown}). "
                       "Your wallet data is NOT deleted; only the infected app file is disabled.",
                target=asar, extra={"user": prof.name, "app_dir": e.path}))
    return out


def _find_markers(path: str, markers: list[bytes]) -> list[bytes]:
    """Stream a (possibly large) file and return which byte markers it contains."""
    found: set[bytes] = set()
    overlap = max((len(m) for m in markers), default=1)
    tail = b""
    read = 0
    try:
        with open(path, "rb") as fh:
            while len(found) < len(markers) and read < MAX_ASAR_BYTES:
                chunk = fh.read(4 * 1024 * 1024)
                if not chunk:
                    break
                read += len(chunk)
                window = tail + chunk
                for m in markers:
                    if m not in found and m in window:
                        found.add(m)
                tail = window[-overlap:]
    except OSError:
        return []
    return [m for m in markers if m in found]


# ------------------------------------------------------------ processes ---

def _scan_processes(ctx: _Ctx, exodus_app_dirs: Optional[list[str]] = None) -> list[Finding]:
    procs = _list_processes()
    try:
        conns = _net_connections()
    except Exception as e:
        conns = {}
        ctx.note(f"Could not read network connections: {e!r}")
    bad_ips = set(ind.C2_IPS) | set(ind.MINING_POOL_IPS)
    exodus_parts = [_parts(d) for d in (exodus_app_dirs or [])]
    hollow = {n.casefold() for n in ind.HOLLOW_TARGETS}
    by_pid = {p.pid: p for p in procs}
    flagged: dict[int, tuple[ProcInfo, str, str, Severity]] = {}
    proof_pids: set[int] = set()     # flagged because the program FILE is proven Matcha
    denied = 0

    # Pass 1: processes whose program file is malware.
    for p in procs:
        if p.pid in (0, 4) or p.name.casefold() in NEVER_KILL:
            continue
        if not p.exe:
            denied += 1
            continue
        v = _path_verdict(ctx, p.exe)
        if v:
            base = _file_title(p.exe, v.hash_desc)
            flagged[p.pid] = (p, f"{base} (running)", v.reason, Severity.CRITICAL)
            if v.proof:
                proof_pids.add(p.pid)
        elif any(_starts_with(_parts(p.exe), d) for d in exodus_parts):
            flagged[p.pid] = (p, "Infected Exodus wallet app (running)",
                              "running from the infected Exodus folder", Severity.HIGH)

    # Pass 2: hijacked notepad.exe / RuntimeBroker.exe. Never by name alone.
    for p in procs:
        if p.pid in flagged or p.name.casefold() not in hollow:
            continue
        reasons = []
        talk = conns.get(p.pid, set()) & bad_ips
        if talk:
            reasons.append(f"connected to Matcha server {', '.join(sorted(talk))}")
        parent = by_pid.get(p.ppid) if p.ppid else None
        if parent and parent.pid in flagged and parent.create_time <= p.create_time:
            reasons.append(f"started by the malware (parent PID {parent.pid}: {parent.exe})")
        for arg in _paths_in_command(" ".join(p.cmdline or [])):
            loc = _location_reason(_expand(arg))
            if loc:
                reasons.append(f"its command line points at {arg} ({loc})")
                break
        if reasons:
            flagged[p.pid] = (p, "Hijacked Windows program (secretly mining)", "; ".join(reasons),
                              Severity.CRITICAL)

    # Pass 3: an unsigned program started by a PROVEN Matcha program, from a
    # user-writable place (e.g. a rebuilt app.exe that loader.exe launched).
    for p in procs:
        if p.pid in flagged or not p.exe or p.pid in (0, 4) or p.name.casefold() in NEVER_KILL:
            continue
        parent = by_pid.get(p.ppid) if p.ppid else None
        if not parent or parent.pid not in proof_pids or parent.create_time > p.create_time:
            continue
        if _is_protected(p.exe) or not os.path.isfile(p.exe) or ctx.signature(p.exe) is not False:
            continue
        why = f"unsigned program started by the Matcha program (parent PID {parent.pid}: {parent.exe})"
        ctx.proven.setdefault(_cf(p.exe), why)
        flagged[p.pid] = (p, "Program started by Matcha (running)", why, Severity.CRITICAL)
        proof_pids.add(p.pid)

    # Anything else talking to a Matcha server is reported but NOT touched.
    for pid, ips in conns.items():
        hit = ips & bad_ips
        if hit and pid not in flagged:
            p = by_pid.get(pid)
            ctx.note(f"Program {p.name if p else '?'} (PID {pid}, {p.exe if p else '?'}) is talking "
                     f"to a Matcha server ({', '.join(sorted(hit))}) but could not be proven to be "
                     "the malware, so it was not stopped automatically.")
    if denied and not is_admin():
        ctx.note(f"{denied} running program(s) could not be checked without administrator rights.")

    out = []
    for pid, (p, title, why, sev) in flagged.items():
        out.append(Finding(
            kind=Kind.PROCESS, severity=sev, title=title,
            detail=f"PID {pid}: {p.name}\nProgram: {p.exe or '?'}\nWhy: {why}",
            target=str(pid),
            extra={"pid": pid, "create_time": p.create_time, "exe": p.exe, "name": p.name,
                   "target_path": p.exe, "proof": pid in proof_pids}))
    return out


# -------------------------------------------------------- scheduled tasks ---

def _scan_tasks(ctx: _Ctx) -> list[Finding]:
    out = []
    for t in _query_tasks():
        for program, args in t.actions:
            v = None
            for cand in _paths_in_command(program) + _paths_in_command(args):
                v = _path_verdict(ctx, cand)
                if v:
                    break
            if v:
                out.append(Finding(
                    kind=Kind.TASK, severity=Severity.HIGH,
                    title="Auto-start entry for the malware",
                    detail=f"Scheduled task: {t.full_name}\nRuns: {program} {args}".rstrip()
                           + f"\nWhy: {v.reason}",
                    target=t.full_name, extra={"task": t.full_name, "target_path": cand,
                                               "proof": v.proof}))
                break
    return out


# ------------------------------------------------------------ Run values ---

def _scan_run_values(ctx: _Ctx) -> list[Finding]:
    out = []
    for rv in _read_run_values():
        for cand in _paths_in_command(rv.data):
            v = _path_verdict(ctx, cand)
            if v:
                out.append(Finding(
                    kind=Kind.RUN_VALUE, severity=Severity.HIGH,
                    title="Auto-start entry for the malware",
                    detail=f"Registry: {rv.root}\\{rv.subkey}\nValue: {rv.name} = {rv.data}\nWhy: {v.reason}",
                    target=rv.name,
                    extra={"root": rv.root, "subkey": rv.subkey, "value": rv.name, "view": rv.view,
                           "target_path": cand, "proof": v.proof}))
                break
    return out


# ---------------------------------------------------- Defender exclusions ---

def _exclusion_is_malware(value: str) -> Optional[str]:
    path = _expand(value)
    if _is_protected(path):
        return None
    rel = _localappdata_rel(path)
    if rel:
        for d in list(ind.MALWARE_DIRS) + list(ind.MALWARE_PARENT_DIRS_IF_EMPTY):
            if _starts_with(rel, _rel_parts(d)):
                return f"points at the malware folder %LOCALAPPDATA%\\{d}"
    return _location_reason(path, allow_dir_itself=True)


# Extensions that no real program needs Windows Security to ignore everywhere.
RISKY_EXCLUSION_EXTS = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".js",
                        ".vbs", ".msi"}


def _too_broad_to_auto_flag(path: str) -> bool:
    """Drive roots, C:\\Users, a profile, or a profile's main folders: never
    auto-removed as "made by Matcha" (people exclude these on purpose too)."""
    parts = _parts(path)
    if len(parts) <= 1:
        return True
    users = _parts(_users_root())
    if parts == users:
        return True
    if _starts_with(parts, users) and len(parts) <= len(users) + 2:
        return True   # C:\\Users\\x or C:\\Users\\x\\Downloads / Desktop / AppData
    return False


def _scan_defender(ctx: _Ctx, file_findings: Optional[list[Finding]] = None) -> list[Finding]:
    result = _query_defender_exclusions()
    if result is None:
        return []
    paths, processes = result[0], result[1]
    extensions = result[2] if len(result) > 2 else []
    confirmed = [f.target for f in (file_findings or [])
                 if f.kind in (Kind.FILE, Kind.DOWNLOAD, Kind.FOLDER)]
    confirmed_parts = [_parts(t) for t in confirmed]
    confirmed_names = {os.path.basename(t).casefold() for t in confirmed}
    out = []

    def add(kind: str, value: str, why: str, sev: Severity = Severity.HIGH, selected: bool = True,
            title: str = "Antivirus blind spot made by the malware") -> None:
        out.append(Finding(
            kind=Kind.DEFENDER_EXCLUSION, severity=sev, title=title,
            detail=f"Windows Defender exclusion ({kind}): {value}\nWhy: {why}",
            target=value, selected=selected, extra={"exclusion_kind": kind, "value": value}))

    for kind, values in (("path", paths), ("process", processes)):
        for value in values:
            why = _exclusion_is_malware(value)
            path = _expand(value)
            if not why and ("\\" in value or "/" in value):
                v = _path_verdict(ctx, path)
                if v and v.proof:
                    why = f"it excludes a Matcha file ({v.reason})"
                elif not _too_broad_to_auto_flag(path):
                    ep = _parts(path)
                    for t, tp in zip(confirmed, confirmed_parts):
                        # the exclusion is the file itself or a folder that holds it
                        if _starts_with(tp, ep) and len(tp) - len(ep) <= 3:
                            why = f"it hides the Matcha file {t} from Windows Security"
                            break
            if why:
                add(kind, value, why)
                continue
            if kind == "process" and "\\" not in value and value.casefold() in confirmed_names:
                add(kind, value, "same name as a Matcha program found on this PC. Untick it if you "
                                 "added this exclusion yourself.", selected=False)
            elif kind == "path" and _too_broad_to_auto_flag(path) and \
                    (_starts_with(_parts(path), _parts(_users_root())) or len(_parts(path)) <= 1):
                add(kind, value, "Windows Security does not check this whole folder. Malware often "
                                 "adds exclusions like this; if you didn't, remove it.",
                    sev=Severity.INFO, selected=False, title="Very broad antivirus exclusion")
    for ext in extensions:
        e = "." + ext.strip().lstrip("*").lstrip(".").casefold()
        if e in RISKY_EXCLUSION_EXTS:
            add("extension", ext, f"Windows Security ignores every {e} file on this PC. No normal "
                                  "program needs this.")
    return out


# --------------------------------------------- files behind proven programs ---

def _promote_targets(ctx: _Ctx, findings: list[Finding], seen: set[str]) -> list[Finding]:
    """A running program / task / Run value / service whose FILE is proven Matcha
    (hash or fingerprint): delete that file too, and sweep its folder for the
    rest of the bundle (loader.exe, map.exe, the zip...)."""
    out: list[Finding] = []
    folders: list[str] = []
    for f in findings:
        path = f.extra.get("target_path")
        if not path or not f.extra.get("proof"):
            continue
        path = _expand(path)
        if not os.path.isfile(path) or _is_protected(path):
            continue
        key = _cf(path)
        if key not in seen:
            seen.add(key)
            v = _path_verdict(ctx, path)
            reason = v.reason if v else ctx.proven.get(key, "used by a proven Matcha program")
            ctx.proven.setdefault(key, reason)
            out.append(Finding(
                kind=Kind.FILE, severity=Severity.CRITICAL if (v and v.hash_desc and
                                                               v.severity == Severity.CRITICAL)
                else Severity.HIGH,
                title=_file_title(path, v.hash_desc if v else None),
                detail=f"{path}\nWhy: {reason}" + (f"\nSHA-256: {v.sha256}" if v and v.sha256 else ""),
                target=path, extra={"sha256": v.sha256 if v else None, "proof": True}))
        folder = os.path.dirname(path)
        if os.path.basename(folder).casefold() == "usermode":
            folder = os.path.dirname(folder)
        if not _too_broad_to_auto_flag(folder) and _cf(folder) not in {_cf(x) for x in folders}:
            folders.append(folder)
    for folder in folders:
        out += _sweep(ctx, folder, 2, seen, full_hash=True, root_is_bundle=True)
        parent = os.path.dirname(folder)
        if parent and not _too_broad_to_auto_flag(parent):
            out += _sweep(ctx, parent, 1, seen, full_hash=True)   # the zip next to the folder
    return out


# --------------------------------------------------------- startup folders ---

STARTUP_REL = os.path.join("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs",
                           "Startup")


def _startup_dirs(profiles: list[Profile]) -> list[tuple[str, str]]:
    out = [(os.path.join(p.home, STARTUP_REL), p.name) for p in profiles]
    pd = os.environ.get("ProgramData")
    if pd:
        out.append((os.path.join(pd, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"), ""))
    return out


def _scan_startup_folders(ctx: _Ctx, profiles: list[Profile], seen: set[str]) -> list[Finding]:
    """Files and shortcuts in Startup folders that are, or point at, Matcha."""
    out: list[Finding] = []
    for folder, user in _startup_dirs(profiles):
        if not os.path.isdir(folder) or _path_is_link(folder):
            continue
        for f in _iter_files(folder, 1, 2000):
            key = _cf(f)
            if key in seen:
                continue
            target, args = (None, "")
            if f.casefold().endswith(".lnk"):
                try:
                    target, args = _lnk_target(f)
                except Exception:
                    target = None
                cands = ([target] if target else []) + _paths_in_command(args)
            else:
                cands = [f]
            for cand in cands:
                v = _path_verdict(ctx, cand)
                if not v:
                    continue
                seen.add(key)
                out.append(Finding(
                    kind=Kind.FILE, severity=Severity.HIGH, title="Auto-start entry for the malware",
                    detail=f"Startup folder: {f}" + (f"\nStarts: {cand}" if cand != f else "")
                           + f"\nWhy: {v.reason}",
                    target=f, extra={"user": user, "target_path": cand, "proof": v.proof}))
                break
    return out


def _lnk_target(path: str) -> tuple[Optional[str], str]:
    """(target path, arguments) of a Windows .lnk shortcut, read without COM."""
    with open(path, "rb") as fh:
        data = fh.read(1024 * 1024)
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        return None, ""
    flags = struct.unpack_from("<I", data, 0x14)[0]
    pos = 0x4C
    if flags & 0x01:                       # HasLinkTargetIDList
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    target = None
    if flags & 0x02:                       # HasLinkInfo
        li = pos
        size, hdr, li_flags, _vol, base_off, _net, suffix_off = struct.unpack_from("<IIIIIII", data, li)
        if li_flags & 0x1:
            if hdr >= 0x24:
                uoff = struct.unpack_from("<I", data, li + 0x1C)[0]
                end = li + uoff
                while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
                    end += 2
                target = data[li + uoff:end].decode("utf-16-le", "replace")
            else:
                target = data[li + base_off:data.index(b"\0", li + base_off)].decode("mbcs" if IS_WINDOWS else "latin-1", "replace")
            suffix = data[li + suffix_off:data.index(b"\0", li + suffix_off)].decode("latin-1", "replace")
            target = (target or "") + suffix
        pos += size
    unicode = bool(flags & 0x80)
    strings = {}
    for bit, name in ((0x04, "name"), (0x08, "rel"), (0x10, "workdir"), (0x20, "args"), (0x40, "icon")):
        if flags & bit and pos + 2 <= len(data):
            n = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            raw = data[pos:pos + (n * 2 if unicode else n)]
            pos += len(raw)
            strings[name] = raw.decode("utf-16-le" if unicode else "latin-1", "replace")
    if not target and strings.get("rel") and strings.get("workdir"):
        target = os.path.join(strings["workdir"], strings["rel"])
    return target, strings.get("args", "")


# ------------------------------------------------------ services / drivers ---

@dataclass
class ServiceInfo:
    name: str
    image_path: str             # as stored, e.g. \??\C:\Users\x\AppData\Local\Temp\abc.sys
    type: int                   # 1 = kernel driver, 2 = file-system driver, 16/32 = own process
    start: int


def _service_image(raw: str) -> Optional[str]:
    """Turn a service ImagePath into a real file path."""
    p = (raw or "").strip()
    if not p:
        return None
    if p.startswith('"'):
        p = p[1:].split('"', 1)[0]
    else:
        m = _FIRST_EXE_RE.match(p) or re.match(r"(.+?\.sys)(?=\s|$)", p, re.IGNORECASE)
        p = m.group(1) if m else p
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    sysroot = os.environ.get("SystemRoot", "C:\\Windows")
    if p.casefold().startswith("\\systemroot\\"):
        p = sysroot + p[len("\\SystemRoot"):]
    elif p.casefold().startswith("system32\\"):
        p = os.path.join(sysroot, p)
    return _expand(p)


def _user_writable(path: str) -> bool:
    parts = _parts(path)
    return (_starts_with(parts, _parts(_users_root())) or "temp" in parts or
            _starts_with(parts, _parts(os.environ.get("ProgramData", "C:\\ProgramData"))))


def _scan_services(ctx: _Ctx) -> list[Finding]:
    """Services / drivers whose program is Matcha (map.exe can load a kernel
    driver). Unknown drivers in user folders are only reported, never removed."""
    out: list[Finding] = []
    for svc in _query_services():
        path = _service_image(svc.image_path)
        if not path:
            continue
        v = _path_verdict(ctx, path)
        driver = svc.type in (1, 2)
        if v:
            out.append(Finding(
                kind=Kind.SERVICE, severity=Severity.HIGH,
                title="Matcha driver" if driver else "Auto-start service for the malware",
                detail=f"Service: {svc.name}\nProgram: {svc.image_path}\nWhy: {v.reason}",
                target=svc.name, extra={"service": svc.name, "target_path": path, "proof": v.proof}))
        elif driver and _user_writable(path):
            exists = os.path.isfile(path)
            out.append(Finding(
                kind=Kind.SERVICE, severity=Severity.INFO, selected=False,
                title="Unusual driver in a user folder (please check)",
                detail=f"Driver service: {svc.name}\nFile: {path}"
                       + ("" if exists else " (file already deleted)")
                       + "\nWhy: real drivers live in C:\\Windows. Tools that load hidden kernel "
                         "drivers (like Matcha's map.exe) use folders like this. Not removed "
                         "automatically because it is not proven to be Matcha.",
                target=svc.name, extra={"service": svc.name, "target_path": path}))
    return out


def _query_services() -> list[ServiceInfo]:
    if not IS_WINDOWS:
        return []
    out = []
    base = "SYSTEM\\CurrentControlSet\\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, name) as k:
                        img = winreg.QueryValueEx(k, "ImagePath")[0]
                        typ = int(winreg.QueryValueEx(k, "Type")[0])
                        try:
                            start = int(winreg.QueryValueEx(k, "Start")[0])
                        except OSError:
                            start = -1
                    if isinstance(img, str):
                        out.append(ServiceInfo(name, img, typ, start))
                except (OSError, ValueError, TypeError):
                    continue
    except OSError:
        pass
    return out


def _delete_service(name: str) -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "only supported on Windows"
    sc = _sys32("sc.exe")
    _run([sc, "stop", name])
    rc, out, err = _run([sc, "delete", name])
    text = (err or out).strip()
    # 1072 = already marked for deletion (gone after restart); 1060 = does not exist
    return (rc == 0 or "1072" in text or "1060" in text), text


# ============================================================== remove ===

def remove(findings: list[Finding], progress: Optional[ProgressCallback] = None,
           block_servers: bool = True) -> list[ActionResult]:
    """Remove the given findings in a safe order. Never raises.

    Order: stop processes -> delete scheduled tasks -> delete Run values ->
    remove Defender exclusions -> stop anything that came back -> delete
    files, then folders -> disable infected Exodus -> final respawn check ->
    (optional) firewall block. Every finding gets exactly one ActionResult.
    """
    prog = _Progress(progress)
    ctx = _Ctx()
    results: list[ActionResult] = []
    done: set[int] = set()
    admin = is_admin()

    def record(f: Finding, ok: bool, msg: str, reboot: bool = False, err: str = "") -> None:
        if err:
            f.extra["error"] = err
        results.append(ActionResult(finding=f, ok=ok, message=msg, needs_reboot=reboot))
        done.add(id(f))

    def fail_msg(base: str, err: str) -> str:
        return base + (" (try again as administrator)" if not admin else "")

    try:
        findings = list(findings or [])
        todo = []
        for f in findings:
            if f.selected:
                todo.append(f)
            else:
                record(f, False, "Skipped (you unticked it)")
        of = lambda *kinds: [f for f in todo if f.kind in kinds]  # noqa: E731
        killed: set[tuple[int, float]] = set()

        # 1) Stop processes first, so the watcher cannot bring anything back.
        prog("Stopping malware programs...", 0.05)
        _stop_processes(of(Kind.PROCESS), killed, record, fail_msg)

        # 2) Scheduled tasks.
        prog("Removing scheduled tasks...", 0.2)
        for f in of(Kind.TASK):
            ok, err = _safe_call(_delete_task, f.extra.get("task", f.target))
            record(f, ok, "Removed from auto-start" if ok else fail_msg("Could not remove", err), err=err)

        # 3) Registry Run values.
        prog("Removing startup entries...", 0.3)
        for f in of(Kind.RUN_VALUE):
            ok, err = _safe_call(_delete_run_value, f.extra.get("root", "HKU"),
                                 f.extra.get("subkey", ""), f.extra.get("value", f.target),
                                 f.extra.get("view", 0))
            record(f, ok, "Removed from auto-start" if ok else fail_msg("Could not remove", err), err=err)

        # 3b) Services / drivers proven to be Matcha.
        prog("Removing malware services...", 0.35)
        for f in of(Kind.SERVICE):
            ok, err = _safe_call(_delete_service, f.extra.get("service", f.target))
            record(f, ok, "Service removed (fully gone after you restart your PC)" if ok
                   else fail_msg("Could not remove the service", err), ok, err=err)

        # 4) Defender exclusions.
        prog("Fixing Windows Security settings...", 0.4)
        for f in of(Kind.DEFENDER_EXCLUSION):
            ok, err = _safe_call(_remove_defender_exclusion, f.extra.get("exclusion_kind", "path"),
                                 f.extra.get("value", f.target))
            record(f, ok, "Windows Security checks this place again" if ok
                   else fail_msg("Could not fix", err), err=err)

        # 5) Persistence is gone: anything that respawned in the meantime is stopped now.
        prog("Making sure nothing restarted...", 0.5)
        exodus_dirs = [f.extra.get("app_dir") for f in of(Kind.EXODUS) if f.extra.get("app_dir")]
        _stop_respawned(ctx, exodus_dirs, killed, results, fail_msg)

        # 6) Files first, then the folders that held them.
        prog("Deleting malware files...", 0.6)
        for f in of(Kind.FILE, Kind.DOWNLOAD) + of(Kind.FOLDER):
            proven = f.kind != Kind.FOLDER and bool(f.extra.get("proof"))
            ok, reboot, err = _safe_call3(_delete_path, f.target, proven)
            if ok and reboot:
                msg = "Will be deleted when you restart your PC"
            elif ok:
                msg = "Deleted"
            else:
                msg = fail_msg("Could not delete", err)
            record(f, ok, msg, reboot, err)
        for f in of(Kind.FOLDER):
            _remove_empty_parents(f.extra.get("localappdata"))

        # 7) Exodus: disable the trojaned app, keep the wallet data.
        prog("Disabling the infected Exodus app...", 0.8)
        for f in of(Kind.EXODUS):
            ok, reboot, err = _safe_call3(_quarantine_exodus, f.target)
            if ok:
                msg = ("Infected Exodus app disabled" + (" after you restart your PC" if reboot else "")
                       + ". Reinstall Exodus from exodus.com, then move your crypto to a NEW wallet "
                         "(new recovery phrase) - the old one may be stolen.")
            else:
                msg = fail_msg("Could not disable the infected Exodus app. Close Exodus and try "
                               "again, then reinstall it from exodus.com and move your crypto to "
                               "a NEW wallet", err)
            record(f, ok, msg, reboot, err)

        # 8) Final check: did anything start again while we were deleting?
        prog("Final check...", 0.9)
        _stop_respawned(ctx, exodus_dirs, killed, results, fail_msg)

        # 9) Optional protective firewall rule (not a finding from the scan).
        if block_servers:
            prog("Blocking Matcha's servers...", 0.95)
            fw = Finding(kind=Kind.FIREWALL, severity=Severity.INFO,
                         title="Block Matcha's servers (firewall rule)",
                         detail=f"Outbound firewall rule '{ind.FIREWALL_RULE_NAME}' for "
                                f"{', '.join(ind.C2_IPS + ind.MINING_POOL_IPS)}",
                         target=ind.FIREWALL_RULE_NAME)
            ok, err = _safe_call(_apply_firewall_block)
            record(fw, ok, "Matcha's servers are now blocked" if ok
                   else fail_msg("Could not add the firewall rule", err), err=err)

        for f in findings:
            if id(f) not in done:
                record(f, False, "Not handled by this version of Matcha Remover")
    except Exception as e:
        err = f"{e!r}\n{traceback.format_exc()}"
        for f in list(findings or []):
            if id(f) not in done:
                record(f, False, "Could not remove (unexpected error, see log)", err=err)
    prog("Done.", 1.0)
    return results


def _safe_call(fn: Callable, *args) -> tuple[bool, str]:
    """Run an action helper returning (ok, error_text); exceptions become failures."""
    try:
        ok, err = fn(*args)
        return bool(ok), err or ""
    except Exception as e:
        return False, repr(e)


def _safe_call3(fn: Callable, *args) -> tuple[bool, bool, str]:
    try:
        ok, reboot, err = fn(*args)
        return bool(ok), bool(reboot), err or ""
    except Exception as e:
        return False, False, repr(e)


def _stop_processes(fs: list[Finding], killed: set, record: Callable, fail_msg: Callable) -> None:
    # Freeze all of them first so the agent and its watcher cannot restart
    # each other between two kills, then kill each tree.
    for f in fs:
        _safe_call(_suspend_process, f.extra.get("pid", -1), f.extra.get("create_time", 0.0))
    for f in fs:
        pid, ct = f.extra.get("pid", -1), f.extra.get("create_time", 0.0)
        ok, err = _safe_call(_kill_process_tree, pid, ct)
        killed.add((pid, ct))
        record(f, ok, "Stopped" if ok else fail_msg("Could not stop it", err), err=err)


def _stop_respawned(ctx: _Ctx, exodus_dirs: list[str], killed: set,
                    results: list[ActionResult], fail_msg: Callable) -> None:
    try:
        again = _scan_processes(ctx, exodus_dirs)
    except Exception:
        return
    fresh = [f for f in again
             if (f.extra.get("pid"), f.extra.get("create_time")) not in killed]
    for f in fresh:
        f.title = f.title.replace(" (running)", "") + " (started again)"

    def record(f: Finding, ok: bool, msg: str, reboot: bool = False, err: str = "") -> None:
        if err:
            f.extra["error"] = err
        results.append(ActionResult(finding=f, ok=ok, message=msg, needs_reboot=reboot))

    _stop_processes(fresh, killed, record, fail_msg)


def _remove_empty_parents(localappdata: Optional[str]) -> None:
    """Remove MALWARE_PARENT_DIRS_IF_EMPTY, but only when they are now empty."""
    if not localappdata:
        return
    for rel in ind.MALWARE_PARENT_DIRS_IF_EMPTY:   # listed deepest first
        d = _join_rel(localappdata, rel)
        try:
            if os.path.isdir(d) and not _path_is_link(d) and _safe_to_delete(d) and not os.listdir(d):
                os.rmdir(d)
        except OSError:
            pass


# ================================================ Windows helper layer ===
# Everything below talks to Windows. Each helper is tiny, never raises
# (unless noted) and is replaced by a fake in the tests.

def _sys32(exe: str) -> str:
    """Full path to a System32 tool, so a planted copy on PATH is never used."""
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    folder = "System32"
    # A 32-bit build on 64-bit Windows would be redirected to SysWOW64.
    if struct.calcsize("P") == 4 and os.environ.get("PROCESSOR_ARCHITEW6432"):
        folder = "Sysnative"
    return os.path.join(windir, folder, exe)


def _decode(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "oem" if IS_WINDOWS else "latin-1"):
        try:
            return data.decode(enc).lstrip("\ufeff")
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", "replace")


def _run(args, timeout: int = 60) -> tuple[int, str, str]:
    """Run a command without a console window. Returns (exit code, stdout, stderr)."""
    kwargs = dict(capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if IS_WINDOWS:
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        cp = subprocess.run(args, **kwargs)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        return -1, "", repr(e)
    return cp.returncode, _decode(cp.stdout), _decode(cp.stderr)


def _powershell(script: str, timeout: int = 120) -> tuple[int, str, str]:
    """Run a PowerShell script passed as -EncodedCommand (no quoting problems)."""
    if not IS_WINDOWS:
        return -1, "", "not Windows"
    full = ("$ProgressPreference='SilentlyContinue';"
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" + script)
    encoded = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    ps = _sys32(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe"))
    return _run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", encoded], timeout)


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _json_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ------------------------------------------------------------ processes ---

def _list_processes() -> list[ProcInfo]:
    if psutil is None:
        return []
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "ppid", "cmdline", "create_time"]):
        info = p.info
        out.append(ProcInfo(pid=info.get("pid") or 0, name=info.get("name") or "",
                            exe=info.get("exe") or None, ppid=info.get("ppid"),
                            cmdline=list(info.get("cmdline") or []),
                            create_time=info.get("create_time") or 0.0))
    return out


def _net_connections() -> dict[int, set[str]]:
    """PID -> set of remote IP addresses it is connected to."""
    if psutil is None:
        return {}
    out: dict[int, set[str]] = {}
    for c in psutil.net_connections(kind="inet"):
        if c.pid and c.raddr:
            out.setdefault(c.pid, set()).add(c.raddr.ip)
    return out


def _protected_pids() -> set[int]:
    """Our own process and its parents: never kill these."""
    pids = {0, 4, os.getpid()}
    try:
        p = psutil.Process(os.getpid())
        for parent in p.parents():
            pids.add(parent.pid)
    except Exception:
        pass
    return pids


def _get_same_process(pid: int, create_time: float):
    """psutil.Process for pid, or None if it exited or the PID was reused."""
    try:
        p = psutil.Process(pid)
        if create_time and abs(p.create_time() - create_time) > 0.5:
            return None
        return p
    except Exception:
        return None


def _suspend_process(pid: int, create_time: float) -> tuple[bool, str]:
    if not IS_WINDOWS or psutil is None:
        return False, "only supported on Windows"
    p = _get_same_process(pid, create_time)
    if p is None or pid in _protected_pids():
        return True, ""
    try:
        p.suspend()
        return True, ""
    except Exception as e:
        return False, repr(e)


def _kill_process_tree(pid: int, create_time: float) -> tuple[bool, str]:
    """Kill a process and all its children, retrying. (ok, error)."""
    if not IS_WINDOWS or psutil is None:
        return False, "only supported on Windows"
    root = _get_same_process(pid, create_time)
    if root is None:
        return True, ""          # already gone
    protected = _protected_pids()
    last_err = ""
    for _attempt in range(3):
        try:
            tree = root.children(recursive=True) + [root]
        except psutil.NoSuchProcess:
            return True, ""
        except Exception as e:
            tree, last_err = [root], repr(e)
        victims = []
        for p in tree:
            try:
                if p.pid in protected or p.name().casefold() in NEVER_KILL:
                    continue
                p.kill()
                victims.append(p)
            except psutil.NoSuchProcess:
                pass
            except Exception as e:
                last_err = repr(e)
        _gone, alive = psutil.wait_procs(victims, timeout=5)
        if not alive and not root.is_running():
            return True, ""
        time.sleep(0.5)
    return (not root.is_running()), last_err or "process is still running"


# -------------------------------------------------------- scheduled tasks ---

_TASKS_PS = r"""
$ErrorActionPreference = 'Stop'
$r = foreach ($t in Get-ScheduledTask) {
  [pscustomobject]@{
    P = [string]$t.TaskPath; N = [string]$t.TaskName;
    A = @($t.Actions | ForEach-Object { [pscustomobject]@{ E = [string]$_.Execute; G = [string]$_.Arguments } })
  }
}
ConvertTo-Json -InputObject @($r) -Depth 5 -Compress
"""


def _query_tasks() -> list[TaskInfo]:
    """All scheduled tasks (every folder) with their program actions.

    Uses Get-ScheduledTask; falls back to parsing `schtasks /query /xml ONE`.
    """
    if not IS_WINDOWS:
        return []
    rc, out, err = _powershell(_TASKS_PS)
    if rc == 0 and out.strip():
        try:
            tasks = []
            for t in _json_list(json.loads(out)):
                actions = [(a.get("E") or "", a.get("G") or "") for a in _json_list(t.get("A"))
                           if isinstance(a, dict) and a.get("E")]
                tasks.append(TaskInfo(t.get("P") or "\\", t.get("N") or "", actions))
            return tasks
        except (ValueError, AttributeError):
            pass
    return _query_tasks_schtasks()


def _query_tasks_schtasks() -> list[TaskInfo]:
    rc, out, err = _run([_sys32("schtasks.exe"), "/query", "/xml", "ONE"], 120)
    if rc != 0:
        raise RuntimeError(f"schtasks failed: {err.strip() or out.strip()[:200]}")
    return _parse_schtasks_xml(out)


def _parse_schtasks_xml(text: str) -> list[TaskInfo]:
    """Parse `schtasks /query /xml ONE`: each <Task> is preceded by <!-- \\path\\name -->."""
    import html
    tasks = []
    pieces = re.split(r"<!--\s*(\\[^\r\n]*?)\s*-->", text)
    # pieces = [prefix, name1, body1, name2, body2, ...]
    for i in range(1, len(pieces) - 1, 2):
        full, body = pieces[i].strip(), pieces[i + 1]
        folder, _, name = full.rpartition("\\")
        actions = []
        for m in re.finditer(r"<Exec>(.*?)</Exec>", body, re.S | re.I):
            cmd = re.search(r"<Command>(.*?)</Command>", m.group(1), re.S | re.I)
            arg = re.search(r"<Arguments>(.*?)</Arguments>", m.group(1), re.S | re.I)
            if cmd:
                actions.append((html.unescape(cmd.group(1).strip()),
                                html.unescape(arg.group(1).strip()) if arg else ""))
        tasks.append(TaskInfo(folder + "\\", name, actions))
    return tasks


def _delete_task(full_name: str) -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "only supported on Windows"
    schtasks = _sys32("schtasks.exe")
    rc, out, err = _run([schtasks, "/delete", "/tn", full_name, "/f"])
    still = _run([schtasks, "/query", "/tn", full_name])[0] == 0
    if not still:
        return True, ""
    return False, (err or out).strip() or f"schtasks exit code {rc}"


# ------------------------------------------------------------- registry ---

def _read_run_values() -> list[RunValue]:
    """Run / RunOnce values of every loaded user hive (HKU\\<SID>) and of HKLM."""
    if not IS_WINDOWS:
        return []
    subkeys = [ind.RUN_KEY_PATH, ind.RUN_KEY_PATH + "Once"]
    out: list[RunValue] = []
    sids = []
    i = 0
    while True:
        try:
            sids.append(winreg.EnumKey(winreg.HKEY_USERS, i))
        except OSError:
            break
        i += 1
    for sid in sids:
        if sid.casefold().endswith("_classes"):
            continue
        for sk in subkeys:
            out += _enum_values("HKU", winreg.HKEY_USERS, sid + "\\" + sk, 0)
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        for sk in subkeys:
            out += _enum_values("HKLM", winreg.HKEY_LOCAL_MACHINE, sk, view)
    seen, unique = set(), []
    for rv in out:
        key = (rv.root, rv.subkey.casefold(), rv.name.casefold(), rv.data)
        if key not in seen:
            seen.add(key)
            unique.append(rv)
    return unique


def _enum_values(root: str, hkey, subkey: str, view: int) -> list[RunValue]:
    out = []
    try:
        with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_READ | view) as k:
            i = 0
            while True:
                try:
                    name, data, typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if isinstance(data, str):
                    out.append(RunValue(root, subkey, name, data, view))
    except OSError:
        pass
    return out


def _delete_run_value(root: str, subkey: str, name: str, view: int = 0) -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "only supported on Windows"
    hkey = {"HKU": winreg.HKEY_USERS, "HKLM": winreg.HKEY_LOCAL_MACHINE}.get(root)
    if hkey is None:
        return False, f"unknown registry root {root}"
    try:
        with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_SET_VALUE | view) as k:
            winreg.DeleteValue(k, name)
        return True, ""
    except FileNotFoundError:
        return True, ""          # already gone
    except OSError as e:
        return False, repr(e)


# ------------------------------------------------------------- Defender ---

def _query_defender_exclusions() -> Optional[tuple]:
    """(ExclusionPath, ExclusionProcess, ExclusionExtension) from Get-MpPreference,
    or None if unavailable."""
    if not IS_WINDOWS:
        return None
    rc, out, err = _powershell(
        "$p = Get-MpPreference -ErrorAction Stop;"
        "ConvertTo-Json -Compress -InputObject ([pscustomobject]@{"
        "P = @($p.ExclusionPath); X = @($p.ExclusionProcess); E = @($p.ExclusionExtension)})")
    if rc != 0 or not out.strip():
        return None   # Defender missing / replaced by another antivirus
    data = json.loads(out)

    def clean(v) -> list[str]:
        # Without admin rights Windows returns "N/A: Must be an administrator ..."
        return [s for s in _json_list(v) if isinstance(s, str) and s and not s.startswith("N/A")]
    return clean(data.get("P")), clean(data.get("X")), clean(data.get("E"))


def _remove_defender_exclusion(kind: str, value: str) -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "only supported on Windows"
    param = {"process": "-ExclusionProcess", "extension": "-ExclusionExtension"}.get(kind, "-ExclusionPath")
    rc, out, err = _powershell(f"Remove-MpPreference {param} {_ps_quote(value)} -ErrorAction Stop")
    return (rc == 0), (err or out).strip()


# ------------------------------------------------------------- firewall ---

def _apply_firewall_block() -> tuple[bool, str]:
    """Add (or replace) one outbound block rule for all Matcha server IPs."""
    if not IS_WINDOWS:
        return False, "only supported on Windows"
    netsh = _sys32("netsh.exe")
    name = ind.FIREWALL_RULE_NAME.replace('"', "")
    ips = ",".join(sorted(set(ind.C2_IPS) | set(ind.MINING_POOL_IPS)))
    # A string (not a list) so netsh gets name="..." exactly as written.
    _run(f'"{netsh}" advfirewall firewall delete rule name="{name}"')
    rc, out, err = _run(f'"{netsh}" advfirewall firewall add rule name="{name}" dir=out '
                        f'action=block remoteip={ips} enable=yes profile=any')
    return (rc == 0), (err or out).strip()


# ------------------------------------------------------- files on disk ---

def _safe_to_delete(path: str) -> bool:
    """Last safety net before anything is deleted or renamed: the path must be
    inside a real user profile and never in a protected system location."""
    if not path or _is_protected(path):
        return False
    root = _parts(_users_root())
    p = _parts(os.path.abspath(path))
    return (len(p) >= len(root) + 2 and p[: len(root)] == root
            and p[len(root)] not in SKIP_PROFILES)


def _clear_attributes(path: str) -> None:
    """Remove Hidden / System / Read-only so the file can be deleted."""
    try:
        if IS_WINDOWS:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_NORMAL)
        else:
            mode = os.lstat(path).st_mode
            os.chmod(path, mode | stat.S_IWRITE | stat.S_IREAD | (stat.S_IXUSR if stat.S_ISDIR(mode) else 0))
    except Exception:
        pass


def _schedule_delete_on_reboot(path: str, new_path: Optional[str] = None) -> bool:
    """MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT): delete (or rename) at next boot. Needs admin."""
    if not IS_WINDOWS:
        return False
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        k32.MoveFileExW.restype = wintypes.BOOL
        return bool(k32.MoveFileExW(path, new_path, MOVEFILE_DELAY_UNTIL_REBOOT))
    except Exception:
        return False


def _delete_one(path: str, is_dir: bool) -> tuple[bool, bool, str]:
    """Delete one file / empty folder / link. (ok, needs_reboot, error)."""
    last = ""
    link = _path_is_link(path)
    for attempt in range(3):
        if not link:   # never change attributes through a link (that would hit its target)
            _clear_attributes(path)
        try:
            if is_dir:
                os.rmdir(path)
            else:
                try:
                    os.unlink(path)
                except OSError:
                    if not link:
                        raise
                    os.rmdir(path)   # Windows directory symlink / junction: removes only the link
            return True, False, ""
        except FileNotFoundError:
            return True, False, ""
        except OSError as e:
            last = repr(e)
            time.sleep(0.3 * (attempt + 1))
    if _schedule_delete_on_reboot(path):
        return True, True, last
    return False, False, last


def _delete_path(path: str, proven_file: bool = False) -> tuple[bool, bool, str]:
    """Delete a file or a whole folder. (ok, needs_reboot, error).

    Normally only inside a user profile. `proven_file`: a single FILE proven to
    be Matcha by its content (hash / fingerprint) may also be deleted elsewhere
    (D:\\, C:\\Games, ProgramData), but never a folder and never a protected path."""
    if proven_file and path and not _is_protected(path) and os.path.isfile(path) \
            and not _path_is_link(path) and len(_parts(path)) >= 2:
        return _delete_one(path, is_dir=False)
    if not _safe_to_delete(path):
        return False, False, f"refused: {path} is not inside a user folder or is protected"
    if not os.path.lexists(path):
        return True, False, ""
    # A link / junction is removed itself and NEVER followed.
    if _path_is_link(path) or not os.path.isdir(path):
        return _delete_one(path, is_dir=False)
    return _remove_tree(path)


def _remove_tree(root: str) -> tuple[bool, bool, str]:
    """Bottom-up delete that does not follow links; locked items are scheduled for reboot."""
    ok_all, reboot, errors = True, False, []

    def walk(folder: str) -> None:
        nonlocal ok_all, reboot
        try:
            entries = list(os.scandir(folder))
        except OSError as e:
            errors.append(repr(e))
            entries = []
        for e in entries:
            link = _is_link(e)
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir and not link:
                walk(e.path)
            ok, rb, err = _delete_one(e.path, is_dir=is_dir and not link)
            ok_all &= ok
            reboot |= rb
            if err and not ok:
                errors.append(err)
        ok, rb, err = _delete_one(folder, is_dir=True)
        ok_all &= ok
        reboot |= rb
        if err and not ok:
            errors.append(err)

    walk(root)
    return ok_all, reboot, "; ".join(errors[:3])


def _quarantine_exodus(asar: str) -> tuple[bool, bool, str]:
    """Rename the trojaned app.asar so Exodus can't run it. Wallet data is untouched."""
    if not _safe_to_delete(asar):
        return False, False, f"refused: {asar} is not inside a user folder"
    if not os.path.isfile(asar):
        return True, False, ""
    target = asar + EXODUS_INFECTED_SUFFIX
    n = 1
    while os.path.lexists(target):
        target = f"{asar}{EXODUS_INFECTED_SUFFIX}.{n}"
        n += 1
    last = ""
    for attempt in range(3):
        _clear_attributes(asar)
        try:
            os.rename(asar, target)
            return True, False, ""
        except OSError as e:
            last = repr(e)
            time.sleep(0.5 * (attempt + 1))
    if _schedule_delete_on_reboot(asar, target):
        return True, True, last
    return False, False, last


# ------------------------------------------------- signatures / version ---

def _check_signature(path: str) -> Optional[bool]:
    """Authenticode check with WinVerifyTrust.

    True = valid signature, False = unsigned or invalid, None = could not check.
    Uses no network (no revocation check, cache-only URL retrieval).
    """
    if not IS_WINDOWS:
        return None

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    action = GUID(0x00AAC56B, 0xCD44, 0x11D0,
                  (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    WTD_UI_NONE, WTD_REVOKE_NONE, WTD_CHOICE_FILE = 2, 0, 1
    WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE = 1, 2
    WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000

    try:
        wt = ctypes.WinDLL("wintrust")
        wt.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
        wt.WinVerifyTrust.restype = ctypes.c_long
        finfo = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), None, None)
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        data.dwUIChoice = WTD_UI_NONE
        data.fdwRevocationChecks = WTD_REVOKE_NONE
        data.dwUnionChoice = WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(finfo)
        data.dwStateAction = WTD_STATEACTION_VERIFY
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
        rc = wt.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
        data.dwStateAction = WTD_STATEACTION_CLOSE
        wt.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
    except Exception:
        return None
    if rc == 0:
        return True
    rc &= 0xFFFFFFFF
    # Errors that mean "we could not read the file" -> unknown, not "unsigned".
    # (file not found / path not found / access denied / file in use / CRYPT_E_FILE_ERROR)
    if rc in (0x80070002, 0x80070003, 0x80070005, 0x80070020, 0x80092003):
        return None
    return False


def _get_original_filename(path: str) -> Optional[str]:
    """OriginalFilename from the version info. Windows loads the resource as
    data only (no code runs)."""
    if not IS_WINDOWS:
        return None
    ver = ctypes.WinDLL("version")
    ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    ver.GetFileVersionInfoW.restype = wintypes.BOOL
    ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                   ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
    ver.VerQueryValueW.restype = wintypes.BOOL

    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return None
    ptr, length = ctypes.c_void_p(), wintypes.UINT()
    codes = []
    if ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)) \
            and ptr.value and length.value >= 4:
        words = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_ushort * (length.value // 2))).contents
        codes += [f"{words[i]:04x}{words[i + 1]:04x}" for i in range(0, len(words) - 1, 2)]
    codes += ["040904b0", "040904e4", "000004b0"]
    for code in codes:
        if ver.VerQueryValueW(buf, f"\\StringFileInfo\\{code}\\OriginalFilename",
                              ctypes.byref(ptr), ctypes.byref(length)) and ptr.value and length.value:
            return ctypes.wstring_at(ptr.value, length.value).rstrip("\x00").strip()
    return None


def _agent_mutex_exists() -> bool:
    """True if the agent's mutex (Local\\TaskHostWindow) exists in this session."""
    if not IS_WINDOWS:
        return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenMutexW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    SYNCHRONIZE = 0x00100000
    h = k32.OpenMutexW(SYNCHRONIZE, False, ind.AGENT_MUTEX)
    if h:
        k32.CloseHandle(h)
        return True
    return ctypes.get_last_error() == 5   # ERROR_ACCESS_DENIED: it exists, we just can't open it


# ============================================================ write_log ===

def write_log(report: ScanReport, results: Optional[list[ActionResult]], path: str) -> str:
    """Write a plain-text log of the scan (and removal, if any). Returns the path written."""
    lines: list[str] = []
    try:
        now = _dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
        lines += ["Matcha Remover log", "=" * 60,
                  f"Time:            {now}",
                  f"System:          {platform.platform()}",
                  f"Administrator:   {'yes' if report and report.is_admin else 'NO'}",
                  f"Infected:        {'YES' if report and report.infected else 'no'}", ""]
        findings = list(report.findings) if report else []
        lines.append(f"Findings ({len(findings)}):")
        if not findings:
            lines.append("  (nothing found)")
        for i, f in enumerate(findings, 1):
            lines.append(f"  {i}. [{_enum_value(f.severity).upper()}] {f.title}  "
                         f"({_enum_value(f.kind)}){'' if f.selected else '  [unticked]'}")
            for line in str(f.detail).splitlines():
                lines.append(f"       {line}")
        lines.append("")
        if results is not None:
            lines.append(f"Removal results ({len(results)}):")
            for r in results:
                status = "OK" if r.ok else "FAILED"
                lines.append(f"  [{status}] {r.finding.title}: {r.message}"
                             + ("  (restart needed)" if r.needs_reboot else ""))
                lines.append(f"       target: {r.finding.target}")
                err = (r.finding.extra or {}).get("error")
                if err:
                    for line in str(err).splitlines():
                        lines.append(f"       error: {line}")
            if any(r.needs_reboot for r in results):
                lines.append("  -> Restart your PC to finish the cleanup.")
            lines.append("")
        errors = list(report.errors) if report else []
        lines.append(f"Notes and errors ({len(errors)}):")
        for e in errors:
            first, *rest = str(e).splitlines() or [""]
            lines.append(f"  - {first}")
            lines += [f"    {r}" for r in rest]
    except Exception as e:
        lines.append(f"(error while building the log: {e!r})")

    text = "\r\n".join(lines) + "\r\n" if IS_WINDOWS else "\n".join(lines) + "\n"
    for candidate in (path, os.path.join(os.environ.get("TEMP") or os.environ.get("TMPDIR") or ".",
                                         "matcha-remover-log.txt")):
        try:
            folder = os.path.dirname(os.path.abspath(candidate))
            os.makedirs(folder, exist_ok=True)
            with open(candidate, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            return candidate
        except Exception:
            continue
    return path


def _enum_value(v) -> str:
    return getattr(v, "value", str(v))

"""
Shared data model between the scan/removal engine and the GUI.
Do not change these signatures without updating both sides.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional


class Kind(str, Enum):
    PROCESS = "process"            # running agent / miner / hijacked notepad
    TASK = "scheduled_task"
    RUN_VALUE = "run_value"        # registry autostart
    FILE = "file"
    FOLDER = "folder"
    DOWNLOAD = "download"          # Matcha External.zip / loader.exe in Downloads/Desktop
    EXODUS = "exodus_patch"        # infected Exodus wallet app
    DEFENDER_EXCLUSION = "defender_exclusion"
    SERVICE = "service"            # Windows service / kernel driver entry
    FIREWALL = "firewall_block"    # not malware: our optional protective rule


class Severity(str, Enum):
    CRITICAL = "critical"   # proof of infection (hash match, running agent, etc.)
    HIGH = "high"           # strong match (right name in the right place, points at malware)
    INFO = "info"           # protective action, not an infection


@dataclass
class Finding:
    kind: Kind
    severity: Severity
    title: str               # short, kid-friendly: "Hidden crypto miner"
    detail: str              # technical: full path / task name / PID / hash
    target: str              # what the engine acts on: path, task name, PID, value name ...
    extra: dict = field(default_factory=dict)   # engine-private data (e.g. hive, pid, user)
    selected: bool = True    # GUI may let advanced users untick items


@dataclass
class ActionResult:
    finding: Finding
    ok: bool
    message: str             # kid-friendly outcome: "Deleted", "Stopped", "Needs restart"
    needs_reboot: bool = False


@dataclass
class ScanReport:
    findings: list[Finding]
    is_admin: bool
    errors: list[str] = field(default_factory=list)   # non-fatal problems while scanning
    # Why the scan could not check everything (not admin, a step failed, a
    # folder was too big...). Empty = the scan finished every check.
    incomplete: list[str] = field(default_factory=list)

    @property
    def infected(self) -> bool:
        return any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings)

    @property
    def complete(self) -> bool:
        return not self.incomplete

    @property
    def download_only(self) -> bool:
        """Only the download / unpacked client was found, nothing it installed."""
        bad = [f for f in self.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        # "bundle" marks files of the unpacked download found by the file sweeps.
        return bool(bad) and all(f.kind == Kind.DOWNLOAD or f.extra.get("bundle") for f in bad)


# progress(message, fraction_0_to_1)
ProgressCallback = Callable[[str, float], None]


# The engine module (matcha_remover/engine.py) must expose exactly:
#
#   def is_admin() -> bool
#   def scan(progress: Optional[ProgressCallback] = None) -> ScanReport
#   def remove(findings: list[Finding], progress: Optional[ProgressCallback] = None,
#              block_servers: bool = True) -> list[ActionResult]
#   def write_log(report: ScanReport, results: list[ActionResult] | None, path: str) -> str
#
# All functions must never raise to the caller; they record errors instead.
_ = Optional

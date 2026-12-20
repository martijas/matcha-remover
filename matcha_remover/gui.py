"""
Matcha Remover - the window people actually see.

Design rules for this file (the audience is mostly kids and teens):
  * No command line, no jargon on the main path. Technical details exist,
    but only behind the "Advanced: show details" switch.
  * The window must never freeze: scanning and removing run in a worker
    thread, and the worker talks to the UI only through a queue that the
    UI polls with root.after().
  * The user must never see a Python traceback. Every engine call is wrapped,
    errors become a friendly dialog plus an offer to save a report.
  * After a removal, the "protect your accounts" screen is mandatory:
    removing the malware does not un-steal passwords.

Only the Python standard library (tkinter/ttk) is used, so the PyInstaller
build stays small and there is nothing extra to trust.

The engine is used strictly through the contract documented at the bottom
of matcha_remover/models.py: is_admin(), scan(), remove(), write_log().
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from types import ModuleType
from typing import Any, Callable, Optional

import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox, ttk

from matcha_remover import APP_NAME, REPO_URL, __version__
from matcha_remover.indicators import STOLEN_DATA_TARGETS
from matcha_remover.models import ActionResult, Finding, Kind, ScanReport, Severity

IS_WINDOWS = sys.platform == "win32"

# ------------------------------------------------------------------ look ---
# A small, high-contrast palette. Text on the coloured banners is white and
# every pair passes WCAG AA contrast for large text.
BG = "#ffffff"
TEXT = "#1f2328"
MUTED = "#57606a"
GREEN = "#1a7f37"
GREEN_DARK = "#116329"
RED = "#c62828"
RED_DARK = "#8e1c1c"
BLUE = "#0b5cad"
BLUE_DARK = "#08427d"
ORANGE = "#b35900"
WARN_BG = "#fff4ce"     # yellow "heads up" box
WARN_FG = "#5c4400"
LINK = "#0b5cad"

# One plain-language sentence per kind of finding, shown under its title.
PLAIN_KIND_TEXT = {
    Kind.PROCESS: "A Matcha program that is running on your PC right now.",
    Kind.TASK: "Makes Matcha start again by itself, even after a restart.",
    Kind.RUN_VALUE: "Makes Matcha start every time you log in to Windows.",
    Kind.FILE: "A file that belongs to Matcha.",
    Kind.FOLDER: "A hidden folder Matcha made to keep its files in.",
    Kind.DOWNLOAD: "The infected cheat download that started all this.",
    Kind.EXODUS: "Your Exodus wallet app was changed so it can steal your crypto.",
    Kind.DEFENDER_EXCLUSION: "Matcha told Windows Security to stop checking it.",
    Kind.FIREWALL: "A safety rule that blocks Matcha's servers.",
    Kind.SERVICE: "A Windows service or driver that starts Matcha.",
}

SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.INFO: 2}


# --------------------------------------------------------------- helpers ---
def _enable_high_dpi() -> None:
    """Make text sharp on high-DPI Windows screens (must run before Tk())."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # per-monitor aware (Win 8.1+)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()      # older fallback
    except Exception:
        pass


def desktop_dir() -> str:
    """The user's real Desktop folder (handles OneDrive-redirected desktops)."""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes
            buf = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
            CSIDL_DESKTOPDIRECTORY = 0x0010
            if ctypes.windll.shell32.SHGetFolderPathW(None, CSIDL_DESKTOPDIRECTORY, None, 0, buf) == 0:
                if buf.value and os.path.isdir(buf.value):
                    return buf.value
        except Exception:
            pass
    guess = os.path.join(os.path.expanduser("~"), "Desktop")
    return guess if os.path.isdir(guess) else os.path.expanduser("~")


def open_file(path: str) -> None:
    """Open a file with its default app (Notepad for .txt). Never raises."""
    try:
        if IS_WINDOWS:
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception:
        pass


def resource_path(name: str) -> str:
    """Path of a file bundled by PyInstaller (or next to the sources)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, name)


def relaunch_as_admin() -> bool:
    """Ask Windows (UAC) to start this program again with admin rights."""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, ""
        else:
            exe, params = sys.executable, "-m matcha_remover"
        # ShellExecuteW returns a value > 32 on success.
        return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32
    except Exception:
        return False


class WrapLabel(ttk.Label):
    """A label whose text re-wraps whenever the window is resized."""

    def __init__(self, master: tk.Misc, **kw: Any) -> None:
        super().__init__(master, **kw)
        self.bind("<Configure>", lambda e: self.configure(wraplength=max(80, e.width - 4)))


class ScrollFrame(ttk.Frame):
    """A vertically scrollable area. Put children in `self.inner`."""

    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master)
        self.canvas = tk.Canvas(self, background=BG, highlightthickness=0, borderwidth=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self._window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._window, width=e.width))
        # Mouse wheel only scrolls this area while the pointer is over it.
        self.bind("<Enter>", self._bind_wheel)
        self.bind("<Leave>", self._unbind_wheel)

    def _bind_wheel(self, _e: Any = None) -> None:
        self.bind_all("<MouseWheel>", self._on_wheel)
        self.bind_all("<Button-4>", lambda e: self.canvas.yview_scroll(-1, "units"))
        self.bind_all("<Button-5>", lambda e: self.canvas.yview_scroll(1, "units"))

    def _unbind_wheel(self, _e: Any = None) -> None:
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.unbind_all(seq)

    def _on_wheel(self, e: Any) -> None:
        # Don't scroll if all content already fits.
        if self.canvas.yview() != (0.0, 1.0):
            self.canvas.yview_scroll(int(-e.delta / 120) or (-1 if e.delta > 0 else 1), "units")


# ----------------------------------------------------------------- app ---
class App:
    """One window, several screens. Each show_* method draws one screen."""

    POLL_MS = 100

    def __init__(self, root: tk.Tk, engine: Optional[ModuleType], engine_error: Optional[str] = None) -> None:
        self.root = root
        self.engine = engine
        self.engine_error = engine_error   # set if the engine could not even be imported

        self.report: Optional[ScanReport] = None
        self.results: Optional[list[ActionResult]] = None
        self.error_log: list[str] = []     # tracebacks, only ever written into the report file
        self.busy = False                  # a worker thread is running
        self.removal_done = False
        self.protect_seen = False
        self.advanced = tk.BooleanVar(value=False)
        self.block_servers = tk.BooleanVar(value=True)
        self._check_vars: list[tuple[Finding, tk.BooleanVar]] = []
        self._remove_button: Optional[tk.Button] = None

        self.admin = self._safe(lambda: bool(engine.is_admin()), False) if engine else False

        self._setup_window()
        self.show_welcome()

    # ----------------------------------------------------------- window ---
    def _setup_window(self) -> None:
        root = self.root
        root.title(f"{APP_NAME} {__version__}")
        root.geometry("760x560")
        root.minsize(600, 440)
        root.configure(background=BG)
        try:
            icon = resource_path("icon.ico")
            if IS_WINDOWS and os.path.isfile(icon):
                root.iconbitmap(icon)
        except Exception:
            pass

        # Fonts: Segoe UI is the native Windows font; elsewhere use Tk's default.
        family = "Segoe UI" if IS_WINDOWS else tkfont.nametofont("TkDefaultFont").actual("family")
        self.f_title = tkfont.Font(family=family, size=20, weight="bold")
        self.f_head = tkfont.Font(family=family, size=14, weight="bold")
        self.f_body = tkfont.Font(family=family, size=12)
        self.f_bold = tkfont.Font(family=family, size=12, weight="bold")
        self.f_small = tkfont.Font(family=family, size=10)
        self.f_button = tkfont.Font(family=family, size=14, weight="bold")
        mono = "Consolas" if IS_WINDOWS else tkfont.nametofont("TkFixedFont").actual("family")
        self.f_mono = tkfont.Font(family=mono, size=9)

        style = ttk.Style(root)
        if IS_WINDOWS and "vista" in style.theme_names():
            style.theme_use("vista")      # native Windows look
        elif "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=TEXT, font=self.f_body)
        style.configure("Muted.TLabel", foreground=MUTED, font=self.f_small)
        style.configure("Bold.TLabel", font=self.f_bold)
        style.configure("Head.TLabel", font=self.f_head)
        style.configure("Mono.TLabel", foreground=MUTED, font=self.f_mono)
        style.configure("Link.TLabel", foreground=LINK, font=self.f_small)
        style.configure("Warn.TFrame", background=WARN_BG)
        style.configure("Warn.TLabel", background=WARN_BG, foreground=WARN_FG, font=self.f_body)
        style.configure("TCheckbutton", background=BG, foreground=TEXT, font=self.f_body)
        style.configure("TButton", font=self.f_body, padding=(12, 6))
        style.configure("Big.Horizontal.TProgressbar", thickness=22)

        # Any exception inside a Tk callback becomes a friendly dialog.
        root.report_callback_exception = self._on_tk_exception
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.container = ttk.Frame(root)
        self.container.pack(fill="both", expand=True)

    def _clear(self) -> None:
        self._check_vars = []
        self._remove_button = None
        for child in self.container.winfo_children():
            child.destroy()

    # -------------------------------------------------- building blocks ---
    def _banner(self, title: str, subtitle: str = "", color: str = BLUE) -> None:
        """Coloured strip at the top of every screen."""
        bar = tk.Frame(self.container, background=color, padx=24, pady=16)
        bar.pack(fill="x")
        tk.Label(bar, text=title, font=self.f_title, fg="white", bg=color, anchor="w",
                 justify="left").pack(fill="x")
        if subtitle:
            sub = tk.Label(bar, text=subtitle, font=self.f_body, fg="white", bg=color, anchor="w",
                           justify="left")
            sub.pack(fill="x", pady=(4, 0))
            sub.bind("<Configure>", lambda e: sub.configure(wraplength=max(80, e.width - 4)))

    def _warning(self, parent: tk.Misc, text: str, button: Optional[tuple[str, Callable[[], None]]] = None) -> None:
        """Yellow 'heads up' box, optionally with a button on the right."""
        box = ttk.Frame(parent, style="Warn.TFrame", padding=(14, 10))
        box.pack(fill="x", pady=(0, 10))
        if button:
            ttk.Button(box, text=button[0], command=button[1]).pack(side="right", padx=(10, 0))
        WrapLabel(box, text="\u26a0  " + text, style="Warn.TLabel").pack(side="left", fill="x", expand=True)

    def _big_button(self, parent: tk.Misc, text: str, command: Callable[[], None],
                    color: str = GREEN, active: str = GREEN_DARK) -> tk.Button:
        """The one obvious thing to click on a screen."""
        b = tk.Button(parent, text=text, command=command, font=self.f_button, fg="white", bg=color,
                      activeforeground="white", activebackground=active, disabledforeground="#e0e0e0",
                      relief="flat", borderwidth=0, padx=28, pady=12, cursor="hand2")
        return b

    def _body(self, scroll: bool = False) -> ttk.Frame:
        """Main content area between the banner and the button bar."""
        if scroll:
            sf = ScrollFrame(self.container)
            sf.pack(fill="both", expand=True, padx=(24, 4), pady=(16, 0))
            sf.inner.configure(padding=(0, 0, 16, 0))
            return sf.inner
        body = ttk.Frame(self.container, padding=(24, 16, 24, 0))
        body.pack(fill="both", expand=True)
        return body

    def _button_bar(self) -> ttk.Frame:
        bar = ttk.Frame(self.container, padding=(24, 12, 24, 18))
        bar.pack(fill="x", side="bottom")
        ttk.Separator(self.container, orient="horizontal").pack(fill="x", side="bottom")
        return bar

    def _bullets(self, parent: tk.Misc, items: list[str], bullet: str = "\u2022") -> None:
        for item in items:
            row = ttk.Frame(parent)
            row.pack(fill="x", pady=1)
            ttk.Label(row, text=bullet, width=3).pack(side="left", anchor="n")
            WrapLabel(row, text=item).pack(side="left", fill="x", expand=True)

    def _admin_warning(self, parent: tk.Misc, text: str) -> None:
        button = ("Restart as administrator", self._relaunch_admin) if IS_WINDOWS else None
        self._warning(parent, text, button)

    # ========================================================= screens ====
    # a. Welcome ------------------------------------------------------------
    def show_welcome(self) -> None:
        self._clear()
        self._banner(APP_NAME, "Finds and removes the fake \u201cMatcha External\u201d Roblox cheat.", GREEN)
        bar = self._button_bar()
        body = self._body()

        if self.engine is None:
            self._warning(body, "Matcha Remover could not start its scanner. Please download it again "
                                "from the official page, or save a report and send it to us.",
                          ("Save report", self.save_report))
        elif not self.admin:
            self._admin_warning(body, "Matcha Remover is not running as administrator, so it might not be "
                                      "able to remove everything. Close it and open it again, then click "
                                      "\u201cYes\u201d when Windows asks.")

        WrapLabel(body, text="\u201cMatcha External\u201d is a Roblox cheat, and a download of it carries malware. If you ran it, it "
                             "secretly installed a program that steals your logins (Roblox, Discord, saved "
                             "browser passwords) and a hidden crypto miner that makes your PC slow and hot.",
                  ).pack(fill="x", pady=(0, 12))
        WrapLabel(body, text="The scan only looks. Nothing is deleted until you say so.",
                  style="Muted.TLabel").pack(fill="x")

        scan = self._big_button(body, "Scan my PC", self.start_scan)
        scan.pack(pady=28)
        if self.engine is None:
            scan.configure(state="disabled", cursor="")

        ttk.Label(bar, text="This tool is free and open source.", style="Muted.TLabel").pack(side="left")
        link = ttk.Label(bar, text=REPO_URL, style="Link.TLabel", cursor="hand2")
        link.pack(side="left", padx=(6, 0))
        link.bind("<Button-1>", lambda e: webbrowser.open(REPO_URL))

    # b. Scanning -----------------------------------------------------------
    def start_scan(self) -> None:
        if self.busy or self.engine is None:
            return
        self._show_progress_screen("Scanning your PC\u2026",
                                   "This usually takes less than a minute. You can keep using your PC.")
        engine = self.engine
        self._run_worker(lambda progress: engine.scan(progress=progress),
                         on_done=self._scan_finished, what="scanning your PC")

    def _show_progress_screen(self, title: str, note: str, color: str = BLUE) -> None:
        self._clear()
        self._banner(title, note, color)
        body = self._body()
        self.progress_text = tk.StringVar(value="Starting\u2026")
        self.progress_value = tk.DoubleVar(value=0.0)
        ttk.Progressbar(body, variable=self.progress_value, maximum=1.0, mode="determinate",
                        style="Big.Horizontal.TProgressbar").pack(fill="x", pady=(30, 12))
        WrapLabel(body, textvariable=self.progress_text).pack(fill="x")
        WrapLabel(body, text="Please don't close this window.", style="Muted.TLabel").pack(fill="x", pady=(24, 0))

    def _scan_finished(self, report: Any) -> None:
        if not isinstance(report, ScanReport):
            self._handle_error("scanning your PC", f"engine.scan() returned {type(report).__name__}, "
                                                   "expected ScanReport")
            self.show_welcome()
            return
        self.report = report
        # The engine knows best whether we really are admin.
        self.admin = bool(report.is_admin)
        self.show_results()

    # c. Results ------------------------------------------------------------
    def show_results(self) -> None:
        report = self.report
        assert report is not None
        if report.infected:
            self._show_infected(report)
        elif not report.complete:
            self._show_incomplete(report)
        else:
            self._show_clean(report)

    def _show_incomplete(self, report: ScanReport) -> None:
        """Nothing found, but the scan could not check everything: never say "clean"."""
        self._clear()
        self._banner("Scan not finished",
                     "Nothing was found in the places we could check, but some places could not be "
                     "checked. This does NOT mean your PC is clean.", ORANGE)
        bar = self._button_bar()
        body = self._body(scroll=True)
        if not report.is_admin:
            self._admin_warning(body, "Run Matcha Remover as administrator. Without it, hidden programs, "
                                      "services and Windows Security settings can't be checked.")
        WrapLabel(body, text="What couldn't be checked", style="Head.TLabel").pack(fill="x", pady=(0, 4))
        self._bullets(body, report.incomplete)
        self._info_findings(body, report)
        WrapLabel(body, text="Fix the problem above and scan again. If you ran “Matcha External”, "
                             "protect your accounts now anyway.").pack(fill="x", pady=(12, 0))
        self._big_button(body, "Protect your accounts", self.show_protect, BLUE, BLUE_DARK).pack(pady=20)
        ttk.Button(bar, text="Close", command=self._on_close).pack(side="right")
        ttk.Button(bar, text="Save report", command=self.save_report).pack(side="right", padx=8)
        ttk.Button(bar, text="Scan again", command=self.start_scan).pack(side="left")

    def _info_findings(self, parent: tk.Misc, report: ScanReport) -> None:
        """Things that are not proof of Matcha but worth a look (unticked by default)."""
        info = [f for f in report.findings if f.severity == Severity.INFO]
        if not info:
            return
        WrapLabel(parent, text="Worth checking", style="Head.TLabel").pack(fill="x", pady=(14, 4))
        for f in info:
            WrapLabel(parent, text=f.title, style="Bold.TLabel").pack(fill="x")
            WrapLabel(parent, text=f.detail, style="Muted.TLabel").pack(fill="x", pady=(0, 6))

    def _show_clean(self, report: ScanReport) -> None:
        self._clear()
        self._banner("\u2714  No Matcha found", "We didn't find any sign of Matcha on this PC.", GREEN)
        bar = self._button_bar()
        body = self._body(scroll=True)

        if not report.is_admin:
            self._admin_warning(body, "Matcha Remover wasn't running as administrator, so a few places "
                                      "couldn't be checked. To be sure, run it again as administrator.")
        if report.errors:
            self._warning(body, "Some checks couldn't finish. Save the report to see which ones.")

        WrapLabel(body, text="Good news! Your PC looks clean.", style="Head.TLabel").pack(fill="x", pady=(0, 8))
        self._info_findings(body, report)
        WrapLabel(body, text="But if you ever ran \u201cMatcha External\u201d (or another cheat), your "
                             "logins could already have been stolen before it was removed. Please read the "
                             "tips on how to protect your accounts.").pack(fill="x")

        self._big_button(body, "Protect your accounts", self.show_protect, BLUE, BLUE_DARK).pack(pady=24)

        ttk.Button(bar, text="Close", command=self._on_close).pack(side="right")
        ttk.Button(bar, text="Save report", command=self.save_report).pack(side="right", padx=8)
        ttk.Button(bar, text="Scan again", command=self.start_scan).pack(side="left")

    def _show_infected(self, report: ScanReport) -> None:
        self._clear()
        findings = sorted(report.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        n = len(findings)
        self._banner("Matcha was found on your PC",
                     f"We found {n} thing{'s' if n != 1 else ''} that belong to Matcha. "
                     "Click \u201cRemove everything\u201d to clean your PC.", RED)

        # Bottom bar: firewall option + the big button.
        bar = self._button_bar()
        ttk.Checkbutton(bar, text="Block Matcha's servers in Windows Firewall (recommended)",
                        variable=self.block_servers, command=self._update_remove_button).pack(anchor="w")
        row = ttk.Frame(bar)
        row.pack(fill="x", pady=(10, 0))
        ttk.Checkbutton(row, text="Advanced: show details", variable=self.advanced,
                        command=lambda: self._fill_findings(list_area, findings)).pack(side="left")
        self._remove_button = self._big_button(row, "Remove everything", self.start_remove, RED, RED_DARK)
        self._remove_button.pack(side="right")

        top = ttk.Frame(self.container, padding=(24, 12, 24, 0))
        top.pack(fill="x")
        if not report.is_admin:
            self._admin_warning(top, "Matcha Remover is not running as administrator, so some things may "
                                     "not be removed. Restart it as administrator first.")
        if report.download_only:
            self._warning(top, "We found the Matcha download, but none of the parts it installs. If you "
                               "ran it, some parts may be hidden in ways we can't detect yet: protect your "
                               "accounts and consider reinstalling Windows after removing it.")
        if report.errors or not report.complete:
            WrapLabel(top, text="Note: some checks couldn't finish. The report has the details.",
                      style="Muted.TLabel").pack(fill="x")

        list_area = self._body(scroll=True)
        self._fill_findings(list_area, findings)

    def _fill_findings(self, parent: ttk.Frame, findings: list[Finding]) -> None:
        """(Re)draw the list of findings; checkboxes only in advanced mode."""
        for child in parent.winfo_children():
            child.destroy()
        self._check_vars = []
        advanced = self.advanced.get()

        for f in findings:
            item = ttk.Frame(parent, padding=(0, 6))
            item.pack(fill="x")
            text_col = ttk.Frame(item)
            if advanced:
                var = tk.BooleanVar(value=f.selected)
                var.trace_add("write", lambda *_a, f=f, v=var: self._on_toggle(f, v))
                self._check_vars.append((f, var))
                ttk.Checkbutton(item, variable=var).pack(side="left", anchor="n", padx=(0, 6))
            else:
                mark = "\u25cf" if f.severity != Severity.INFO else "\u25cb"
                color = RED if f.severity == Severity.CRITICAL else ORANGE if f.severity == Severity.HIGH else MUTED
                tk.Label(item, text=mark, fg=color, bg=BG, font=self.f_body).pack(side="left", anchor="n",
                                                                                 padx=(0, 8))
            text_col.pack(side="left", fill="x", expand=True)

            title = f.title if (f.selected or advanced) else f"{f.title}  (skipped)"
            WrapLabel(text_col, text=title, style="Bold.TLabel").pack(fill="x")
            WrapLabel(text_col, text=PLAIN_KIND_TEXT.get(f.kind, ""), style="Muted.TLabel").pack(fill="x")
            if advanced:
                WrapLabel(text_col, text=f"[{f.severity.value} / {f.kind.value}]  {f.detail}",
                          style="Mono.TLabel").pack(fill="x", pady=(2, 0))
            ttk.Separator(parent, orient="horizontal").pack(fill="x")
        self._update_remove_button()

    def _on_toggle(self, finding: Finding, var: tk.BooleanVar) -> None:
        finding.selected = bool(var.get())
        self._update_remove_button()

    def _selected_findings(self) -> list[Finding]:
        return [f for f in (self.report.findings if self.report else []) if f.selected]

    def _update_remove_button(self) -> None:
        b = self._remove_button
        if b is None or not b.winfo_exists():
            return
        total = len(self.report.findings) if self.report else 0
        chosen = len(self._selected_findings())
        b.configure(text="Remove everything" if chosen == total else f"Remove {chosen} selected")
        if chosen == 0 and not self.block_servers.get():
            b.configure(state="disabled", cursor="")
        else:
            b.configure(state="normal", cursor="hand2")

    # d. Removing -----------------------------------------------------------
    def start_remove(self) -> None:
        if self.busy or self.engine is None or self.report is None:
            return
        findings = self._selected_findings()
        block = bool(self.block_servers.get())
        self._show_progress_screen("Removing Matcha\u2026",
                                   "Please wait. Don't turn off your PC.", RED)
        engine = self.engine
        self._run_worker(lambda progress: engine.remove(findings, progress=progress, block_servers=block),
                         on_done=self._remove_finished, on_error=self._remove_crashed,
                         what="removing Matcha")

    def _remove_finished(self, results: Any) -> None:
        if not isinstance(results, list):
            self._handle_error("removing Matcha", f"engine.remove() returned {type(results).__name__}, "
                                                  "expected list[ActionResult]")
            results = None
        self.results = results
        self.removal_done = True
        self.show_done()

    def _remove_crashed(self) -> None:
        self.results = None
        self.removal_done = True
        self.show_done()

    # e. Done ---------------------------------------------------------------
    def show_done(self) -> None:
        self._clear()
        results = self.results or []
        ok = [r for r in results if r.ok]
        failed = [r for r in results if not r.ok]
        reboot = any(r.needs_reboot for r in results)
        crashed = self.results is None

        download_only = bool(self.report and self.report.download_only)
        if crashed or failed:
            self._banner("Almost done", "Matcha Remover couldn't clean everything. See below.", ORANGE)
        elif download_only:
            self._banner("Download removed",
                         "Your PC may still be infected if you ran it. Please read below.", ORANGE)
        else:
            self._banner("\u2714  Matcha has been removed", "Nice work. One more important step is left.", GREEN)

        bar = self._button_bar()
        self._big_button(bar, "Next: protect your accounts  \u2192", self.show_protect,
                         BLUE, BLUE_DARK).pack(side="right")
        ttk.Button(bar, text="Save report", command=self.save_report).pack(side="left")

        body = self._body(scroll=True)
        if reboot:
            self._warning(body, "Restart your PC to finish. Some parts of Matcha can only be removed "
                                "while Windows starts up. You can restart after the next screen.")
        if download_only and not crashed:
            WrapLabel(body, text="We removed the Matcha files we found, but none of the programs it installs "
                                 "were found. Newer Matcha builds can load a hidden driver (map.exe), which "
                                 "nothing can fully check from inside Windows. If you ran it: protect your "
                                 "accounts from another device, and reinstall Windows to be sure.",
                      ).pack(fill="x", pady=(0, 10))
        if crashed:
            WrapLabel(body, text="The removal stopped because of an error. Restart your PC and run Matcha "
                                 "Remover again. If it keeps happening, save the report and ask an adult "
                                 "for help.").pack(fill="x", pady=(0, 10))

        if ok:
            WrapLabel(body, text=f"Removed ({len(ok)})", style="Head.TLabel").pack(fill="x", pady=(0, 4))
            for r in ok:
                self._result_row(body, r, "\u2714", GREEN)
        if failed:
            WrapLabel(body, text=f"Couldn't remove ({len(failed)})", style="Head.TLabel").pack(fill="x",
                                                                                            pady=(14, 4))
            for r in failed:
                self._result_row(body, r, "\u2716", RED)
            WrapLabel(body, text="What to do: restart your PC and run Matcha Remover again. If something "
                                 "still can't be removed, ask an adult to help you reinstall Windows.",
                      ).pack(fill="x", pady=(10, 0))
        if not results and not crashed:
            WrapLabel(body, text="Nothing needed to be changed.").pack(fill="x")

    def _result_row(self, parent: tk.Misc, r: ActionResult, mark: str, color: str) -> None:
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=2)
        tk.Label(row, text=mark, fg=color, bg=BG, font=self.f_bold).pack(side="left", anchor="n", padx=(0, 8))
        col = ttk.Frame(row)
        col.pack(side="left", fill="x", expand=True)
        WrapLabel(col, text=r.finding.title, style="Bold.TLabel").pack(fill="x")
        msg = r.message + ("  (finishes after a restart)" if r.needs_reboot else "")
        WrapLabel(col, text=msg, style="Muted.TLabel").pack(fill="x")

    # Protect your accounts (mandatory after a removal) ---------------------
    def show_protect(self) -> None:
        self.protect_seen = True
        self._clear()
        self._banner("Next: protect your accounts",
                     "Removing Matcha stops it from stealing more. It does NOT un-steal what it already took.",
                     BLUE)
        # Offer a restart if a result asked for one, or if the removal crashed midway.
        reboot = any(r.needs_reboot for r in (self.results or [])) or (self.removal_done and self.results is None)

        bar = self._button_bar()
        ttk.Button(bar, text="Close", command=self._on_close).pack(side="right")
        if reboot:
            self._big_button(bar, "Restart now", self.restart_pc, GREEN, GREEN_DARK).pack(side="right", padx=8)
        ttk.Button(bar, text="Save report", command=self.save_report).pack(side="left")
        back = self.show_done if self.removal_done else (self.show_results if self.report else self.show_welcome)
        ttk.Button(bar, text="\u2190 Back", command=back).pack(side="left", padx=8)

        body = self._body(scroll=True)
        if reboot:
            self._warning(body, "Your PC still needs a restart to finish removing Matcha. Read these steps "
                                "first, then click \u201cRestart now\u201d.")

        WrapLabel(body, text="What Matcha could have taken", style="Head.TLabel").pack(fill="x", pady=(0, 4))
        self._bullets(body, list(STOLEN_DATA_TARGETS))

        WrapLabel(body, text="Do these steps on a DIFFERENT device first", style="Head.TLabel").pack(
            fill="x", pady=(16, 2))
        WrapLabel(body, text="Use your phone or a family member's computer, not this PC. If anything bad was "
                             "left behind, it could steal your new passwords too.").pack(fill="x", pady=(0, 6))
        steps = [
            "Email: change your email password first (it can reset all your other accounts), and turn on "
            "two-step verification (2FA).",
            "Roblox: go to Settings \u2192 Security \u2192 \u201cLog out of all other sessions\u201d. "
            "Then change your password.",
            "Discord: change your password (this kicks out the stolen login token). Then go to "
            "User Settings \u2192 Devices and log out of all other devices.",
            "Browser passwords: change every password you had saved in Chrome, Edge, Brave, Opera or "
            "Firefox. Start with the important ones.",
            "Credit cards: if a card was saved in your browser, tell a parent right away so they can "
            "block it or watch for strange payments. You won't be in trouble for telling.",
            "Crypto: if you had a crypto wallet on this PC, make a NEW wallet on a clean device and move "
            "everything to it. The old one is not safe anymore.",
            "Riot Games (Valorant / League): change your password.",
            "Turn on 2FA everywhere you can (Roblox, Discord, Riot, email).",
        ]
        self._bullets(body, [f"{i}.  {s}" for i, s in enumerate(steps, 1)], bullet="")

        WrapLabel(body, text="For 100% safety, reinstall Windows", style="Head.TLabel").pack(fill="x",
                                                                                            pady=(16, 2))
        WrapLabel(body, text="Matcha included a remote-control program: the attacker could run any command "
                             "on this PC. Matcha Remover removes everything we know about, but nobody can "
                             "promise nothing else was added. The only way to be 100% sure is to back up your "
                             "files (photos, schoolwork, not programs) and reinstall Windows. Ask an adult "
                             "to help.").pack(fill="x")

        WrapLabel(body, text="Next time", style="Head.TLabel").pack(fill="x", pady=(16, 2))
        WrapLabel(body, text="Cheats and \u201cexternals\u201d from Discord, YouTube or file-sharing links "
                             "are one of the most common ways kids get hacked. If a download asks you to turn "
                             "off your antivirus, it's a trap.").pack(fill="x", pady=(0, 8))

    # =========================================================== actions ==
    def save_report(self) -> None:
        """Write the log to the Desktop and open it in Notepad."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = os.path.join(desktop_dir(), f"MatchaRemover-report-{stamp}.txt")
        written: Optional[str] = None
        if self.engine is not None and self.report is not None:
            try:
                written = self.engine.write_log(self.report, self.results, path)
            except Exception:
                self.error_log.append(traceback.format_exc())
        if not written or not os.path.isfile(written):
            written = path if os.path.isfile(path) else None
        try:
            if written is None:
                # Engine unavailable or failed: write a minimal report ourselves.
                written = path
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(self._fallback_report())
            elif self.error_log:
                with open(written, "a", encoding="utf-8") as fh:
                    fh.write("\n\n==== Errors seen by the window (GUI) ====\n")
                    fh.write("\n".join(self.error_log))
        except Exception:
            messagebox.showerror(APP_NAME, "Sorry, the report couldn't be saved to your Desktop.",
                                 parent=self.root)
            return
        open_file(written)
        messagebox.showinfo(APP_NAME, f"The report was saved on your Desktop:\n\n{os.path.basename(written)}",
                            parent=self.root)

    def _fallback_report(self) -> str:
        lines = [f"{APP_NAME} {__version__} report", time.strftime("%Y-%m-%d %H:%M:%S"),
                 f"Python {sys.version.split()[0]} on {sys.platform}", ""]
        if self.engine_error:
            lines += ["Engine could not be loaded:", self.engine_error, ""]
        if self.report is not None:
            lines.append(f"Admin: {self.report.is_admin}  Findings: {len(self.report.findings)}")
            for f in self.report.findings:
                lines.append(f"  [{f.severity.value}] {f.kind.value}: {f.title} | {f.detail}")
            lines += [f"  scan error: {e}" for e in self.report.errors]
        for r in self.results or []:
            lines.append(f"  {'OK ' if r.ok else 'FAIL'} {r.finding.title}: {r.message}"
                         f"{' (reboot)' if r.needs_reboot else ''}")
        if self.error_log:
            lines += ["", "Errors:"] + self.error_log
        return "\n".join(lines) + "\n"

    def restart_pc(self) -> None:
        if not messagebox.askyesno(APP_NAME, "Restart your PC now?\n\nSave anything you're working on "
                                             "first. Your PC will restart in 5 seconds.", parent=self.root):
            return
        try:
            flags = 0x08000000 if IS_WINDOWS else 0   # CREATE_NO_WINDOW: no black console flash
            subprocess.run(["shutdown", "/r", "/t", "5"], check=True, creationflags=flags)
        except Exception:
            self.error_log.append(traceback.format_exc())
            messagebox.showwarning(APP_NAME, "Your PC couldn't be restarted automatically. Please restart "
                                             "it from the Start menu: Power \u2192 Restart.", parent=self.root)
            return
        self.root.destroy()

    def _relaunch_admin(self) -> None:
        if self.busy:
            return
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showinfo(APP_NAME, "To run as administrator: close Matcha Remover, open it again "
                                          "and click \u201cYes\u201d when Windows asks.", parent=self.root)

    def _on_close(self) -> None:
        if self.busy:
            if not messagebox.askyesno(APP_NAME, "Matcha Remover is still working. If you close it now, "
                                                 "Matcha might be only half removed.\n\nClose anyway?",
                                       icon="warning", parent=self.root):
                return
        elif self.removal_done and not self.protect_seen:
            # The account-protection steps are not optional: show them once.
            self.show_protect()
            messagebox.showinfo(APP_NAME, "Before you go: please read these steps. Removing Matcha does "
                                          "not change the passwords it already stole.", parent=self.root)
            return
        self.root.destroy()

    # ==================================================== worker thread ===
    def _run_worker(self, job: Callable[[Callable[[str, float], None]], Any],
                    on_done: Callable[[Any], None], what: str,
                    on_error: Optional[Callable[[], None]] = None) -> None:
        """Run job(progress) in a thread; deliver progress/result via a queue."""
        q: "queue.Queue[tuple]" = queue.Queue()

        def progress(message: str, fraction: float) -> None:
            q.put(("progress", message, fraction))

        def target() -> None:
            try:
                q.put(("done", job(progress)))
            except BaseException:   # noqa: BLE001 - must never escape the thread
                q.put(("error", traceback.format_exc()))

        def poll() -> None:
            try:
                while True:
                    msg = q.get_nowait()
                    if msg[0] == "progress":
                        self._set_progress(msg[1], msg[2])
                    elif msg[0] == "done":
                        self.busy = False
                        on_done(msg[1])
                        return
                    else:
                        self.busy = False
                        self._handle_error(what, msg[1])
                        (on_error or self.show_welcome)()
                        return
            except queue.Empty:
                pass
            self.root.after(self.POLL_MS, poll)

        self.busy = True
        threading.Thread(target=target, name="matcha-worker", daemon=True).start()
        self.root.after(self.POLL_MS, poll)

    def _set_progress(self, message: Any, fraction: Any) -> None:
        try:
            value = min(1.0, max(0.0, float(fraction)))
        except (TypeError, ValueError):
            value = self.progress_value.get()
        try:
            self.progress_value.set(value)
            self.progress_text.set(str(message))
        except (tk.TclError, AttributeError):
            pass    # progress screen already gone

    # ==================================================== error handling ==
    def _safe(self, fn: Callable[[], Any], default: Any) -> Any:
        try:
            return fn()
        except Exception:
            self.error_log.append(traceback.format_exc())
            return default

    def _handle_error(self, what: str, details: str) -> None:
        """Friendly message instead of a traceback; offer to save the report."""
        self.error_log.append(f"While {what}:\n{details}")
        if messagebox.askyesno(APP_NAME, f"Sorry, something went wrong while {what}. It's not your fault."
                                         "\n\nDo you want to save a report on your Desktop? You can send "
                                         "it to the Matcha Remover developers so they can fix it.",
                               icon="error", parent=self.root):
            self.save_report()

    def _on_tk_exception(self, exc: type, value: BaseException, tb: Any) -> None:
        self._handle_error("doing that", "".join(traceback.format_exception(exc, value, tb)))


# ------------------------------------------------------------------ main ---
def main(engine: Optional[ModuleType] = None) -> None:
    """Start the app. `engine` can be injected for testing."""
    engine_error = None
    if engine is None:
        try:
            from matcha_remover import engine as real_engine
            engine = real_engine
        except Exception:
            engine_error = traceback.format_exc()
    _enable_high_dpi()
    root = tk.Tk()
    App(root, engine, engine_error)
    root.mainloop()


if __name__ == "__main__":
    main()

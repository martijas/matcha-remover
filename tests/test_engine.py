"""
Tests for matcha_remover.engine.

They build a fake C:\\Users tree inside pytest's tmp_path and replace every
helper that talks to Windows (processes, scheduled tasks, registry, Defender,
signatures, version info, firewall) with fakes, so they run on Linux and on
Windows CI without touching the real machine. No real malware is used: the
"malware" files are a few harmless bytes whose hashes we add to KNOWN_HASHES.
"""
from __future__ import annotations

import hashlib
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from matcha_remover import engine, indicators  # noqa: E402
from matcha_remover.models import Kind, ScanReport, Severity  # noqa: E402

LOADER_BYTES = b"MZ harmless test stand-in for loader.exe"
MINER_BYTES = b"MZ harmless test stand-in for the miner"
AGENT_BYTES = b"MZ harmless test stand-in for GameDVR.exe"
MANIFEST = '{"name":"Microsoft Edge WebView2 Runtime","version":"133.0.3065.92","installed":true}'


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path, data=b"x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


class Fake:
    """The fake Windows: a profile tree on disk plus fake processes / tasks / registry."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.users = tmp / "Users"
        self.lad = self.users / "kid" / "AppData" / "Local"
        ms = self.lad / "Microsoft"

        # --- malware ---
        self.gamedvr_dir = ms / "GameDVR"
        self.agent = write(self.gamedvr_dir / "GameDVR.exe", AGENT_BYTES)
        self.bootstrap = write(self.gamedvr_dir / ".bootstrap.log", "log")
        self.miner_dir = ms / "EdgeWebView" / "Application" / "133.0.3065.92"
        self.miner = write(self.miner_dir / "msedgewebview2.exe", MINER_BYTES)
        write(self.miner_dir / "manifest.json", MANIFEST)
        self.zip = self.users / "kid" / "Downloads" / "Matcha External.zip"
        self.zip.parent.mkdir(parents=True)
        with zipfile.ZipFile(self.zip, "w") as zf:
            zf.writestr("Matcha External/loader.exe", LOADER_BYTES)
            zf.writestr("Matcha External/readme.txt", "totally legit cheat")
        self.disguised = write(ms / "OneDrive" / "updater.exe", b"MZ disguised")
        self.exodus_asar = write(self.lad / "exodus" / "app-24.41.3" / "resources" / "app.asar",
                                 b"asar....require('./dvr-config.js')....")
        self.exodus_other = write(self.lad / "exodus" / "app-24.41.3" / "Exodus.exe", b"MZ exodus")

        # --- legit look-alikes that must NOT be flagged ---
        self.legit_webview = write(ms / "EdgeWebView" / "Application" / "120.0.2210.91" /
                                   "msedgewebview2.exe", b"MZ real signed webview")
        self.signed_taskhostw_lookalike = write(ms / "Teams" / "helper.exe", b"MZ signed")
        self.other_app_same_name = write(self.lad / "SomeGame" / "GameDVR.exe", b"MZ game")
        self.download_same_name = write(self.users / "kid" / "Downloads" / "GameDVR.exe", b"MZ other")
        self.sys_taskhostw = write(tmp / "Windows" / "System32" / "taskhostw.exe", b"MZ windows")
        self.sys_notepad = write(tmp / "Windows" / "System32" / "notepad.exe", b"MZ notepad")
        self.sys_wuauclt = write(tmp / "Windows" / "System32" / "wuauclt.exe", b"MZ wu")
        # Even an exact hash match inside Program Files must never be touched.
        self.real_webview = write(tmp / "Program Files (x86)" / "Microsoft" / "EdgeWebView" /
                                  "Application" / "133.0.3065.92" / "msedgewebview2.exe", MINER_BYTES)
        self.clean_exodus = write(self.users / "mom" / "AppData" / "Local" / "exodus" / "app-24.41.3" /
                                  "resources" / "app.asar", b"asar clean wallet app")
        # Default profile is skipped entirely.
        write(self.users / "Default" / "AppData" / "Local" / "Microsoft" / "GameDVR" / "GameDVR.exe",
              AGENT_BYTES)

        # --- fake processes ---
        P = engine.ProcInfo
        self.procs = [
            P(100, "notepad.exe", str(self.sys_notepad), 1, ["notepad.exe"], 10.0),
            P(101, "notepad.exe", str(self.sys_notepad), 1, ["notepad.exe"], 11.0),
            P(200, "GameDVR.exe", str(self.agent), 1, [str(self.agent), "--from-watcher"], 12.0),
            P(201, "RuntimeBroker.exe", str(self.sys_notepad.parent / "RuntimeBroker.exe"), 200, [], 13.0),
            P(300, "RuntimeBroker.exe", str(self.sys_notepad.parent / "RuntimeBroker.exe"), 1, [], 14.0),
            P(400, "msedgewebview2.exe", str(self.real_webview), 1, [], 15.0),
            P(500, "chrome.exe", str(tmp / "Program Files" / "Google" / "chrome.exe"), 1, [], 16.0),
        ]
        self.conns = {101: {indicators.MINING_POOL_IPS[0]}, 500: {indicators.C2_IPS[0]},
                      100: {"142.250.1.1"}}

        # --- fake scheduled tasks ---
        T = engine.TaskInfo
        self.tasks = [
            T("\\", "WindowsUpdateTask", [(str(self.sys_wuauclt), "")]),
            T("\\Microsoft\\Windows\\Fake\\", "WindowsUpdateTask", [(str(self.miner), "")]),
            T("\\", "Host Process for Windows Tasks", [(f'"{self.agent}"', "")]),
            T("\\", "SneakyCmd", [("cmd.exe", '/c start "" "%LOCALAPPDATA%\\Microsoft\\GameDVR\\GameDVR.exe"')]),
            T("\\", "MicrosoftEdgeWebViewUpdate", [(str(self.real_webview), "--update")]),
            T("\\", "COMHandlerOnly", []),
        ]

        # --- fake registry Run values ---
        R = engine.RunValue
        run = "S-1-5-21-1-1001\\" + indicators.RUN_KEY_PATH
        self.run_values = [
            R("HKU", run, "MicrosoftEdgeWebView", f'"{self.miner}"'),
            R("HKU", run, "OneDrive", f'"{self.lad / "Microsoft" / "OneDrive" / "OneDrive.exe"}" /background'),
            R("HKU", run, "Host Process for Windows Tasks", str(self.sys_taskhostw)),
        ]

        self.exclusions = ([str(self.gamedvr_dir), r"C:\Program Files\SomeGame", str(self.lad / "Temp")],
                           [str(self.miner), "steam.exe"])
        self.calls: list[tuple[str, str]] = []

    # signature: only the two "real Microsoft" look-alikes are validly signed
    def check_signature(self, path):
        p = os.path.normcase(str(path))
        if p in (os.path.normcase(str(self.legit_webview)), os.path.normcase(str(self.signed_taskhostw_lookalike))):
            return True
        return False

    def original_filename(self, path):
        p = os.path.normcase(str(path))
        if p in (os.path.normcase(str(self.disguised)), os.path.normcase(str(self.signed_taskhostw_lookalike))):
            return "taskhostw.exe"
        return None


@pytest.fixture
def fake(tmp_path, monkeypatch):
    f = Fake(tmp_path)
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(LOADER_BYTES), "Matcha loader.exe (test)")
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(MINER_BYTES), "msedgewebview2.exe (fake WebView, XMRig crypto miner) test")
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(AGENT_BYTES), "GameDVR.exe (stealer / remote-control agent) test")

    m = monkeypatch.setattr
    m(engine, "_users_root", lambda: str(f.users))
    m(engine, "is_admin", lambda: True)
    m(engine, "_list_processes", lambda: list(f.procs))
    m(engine, "_net_connections", lambda: dict(f.conns))
    m(engine, "_query_tasks", lambda: list(f.tasks))
    m(engine, "_read_run_values", lambda: list(f.run_values))
    m(engine, "_query_defender_exclusions", lambda: f.exclusions)
    m(engine, "_check_signature", f.check_signature)
    m(engine, "_get_original_filename", f.original_filename)
    m(engine, "_agent_mutex_exists", lambda: False)
    # Machine-wide parts of the scan: never sweep the real drive, registry or services.
    m(engine, "_machine_roots", lambda: [])
    m(engine, "_shell_folder_roots", lambda: [])
    m(engine, "_enum_hku_values", lambda subkey: [])
    m(engine, "_query_services", lambda: [])

    # Action helpers: record the call, never touch the real machine.
    def kill(pid, ct):
        f.calls.append(("process", str(pid)))
        f.procs = [p for p in f.procs if p.pid != pid]
        return True, ""

    def recorder(name):
        def _fn(*args):
            f.calls.append((name, str(args[0]) if args else ""))
            return True, ""
        return _fn

    real_delete = engine._delete_path

    def delete_path(path, proven_file=False):
        f.calls.append(("file", str(path)))
        return real_delete(path, proven_file)

    m(engine, "_suspend_process", lambda pid, ct: (True, ""))
    m(engine, "_kill_process_tree", kill)
    m(engine, "_delete_task", recorder("task"))
    m(engine, "_delete_run_value", recorder("run"))
    m(engine, "_delete_service", recorder("service"))
    m(engine, "_remove_defender_exclusion", recorder("defender"))
    m(engine, "_delete_path", delete_path)
    m(engine, "_apply_firewall_block", recorder("firewall"))
    m(engine, "_schedule_delete_on_reboot", lambda *a: False)
    return f


def targets(report, kind):
    return {os.path.normcase(x.target) for x in report.findings if x.kind == kind}


def nc(p):
    return os.path.normcase(str(p))


# ------------------------------------------------------------------ scan ---

def test_scan_finds_malware_files(fake):
    report = engine.scan()
    assert isinstance(report, ScanReport) and report.infected and report.is_admin
    files = targets(report, Kind.FILE)
    assert nc(fake.agent) in files
    assert nc(fake.miner) in files
    assert nc(fake.bootstrap) in files
    assert nc(fake.disguised) in files              # unsigned fake taskhostw.exe
    disguised = next(x for x in report.findings if nc(x.target) == nc(fake.disguised))
    assert disguised.title == "Password-stealing program"
    folders = targets(report, Kind.FOLDER)
    assert {nc(fake.gamedvr_dir), nc(fake.miner_dir)} <= folders
    assert targets(report, Kind.DOWNLOAD) == {nc(fake.zip)}   # loader.exe found inside the zip
    miner = next(x for x in report.findings if x.kind == Kind.FILE and nc(x.target) == nc(fake.miner))
    assert miner.title == "Hidden crypto miner" and miner.severity == Severity.CRITICAL
    agent = next(x for x in report.findings if x.kind == Kind.FILE and nc(x.target) == nc(fake.agent))
    assert agent.title == "Password-stealing program"


def test_scan_finds_second_build_nested_in_downloads(fake, monkeypatch):
    """loader.zip extracted to Downloads\\loader\\loader\\ (incl. usermode\\app.exe), zip not named Matcha."""
    app_bytes, user_bytes = b"MZ stand-in app.exe", b"MZ stand-in usermode app.exe"
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(app_bytes), "Matcha app.exe (test)")
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(user_bytes), "Matcha usermode app.exe (test)")
    dl = fake.users / "kid" / "Downloads"
    base = dl / "loader" / "loader"
    app = write(base / "app.exe", app_bytes)
    user_app = write(base / "usermode" / "app.exe", user_bytes)
    harmless = write(base / "readme.exe", b"MZ unrelated")
    z = dl / "loader.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("loader/loader/app.exe", app_bytes)
    other_zip = dl / "photos.zip"
    with zipfile.ZipFile(other_zip, "w") as zf:
        zf.writestr("a.exe", b"MZ nothing")

    report = engine.scan()
    found = targets(report, Kind.DOWNLOAD) | targets(report, Kind.FILE)
    assert {nc(app), nc(user_app), nc(z)} <= found
    assert nc(harmless) not in found and nc(other_zip) not in found


def test_real_second_build_hashes_are_known():
    for h in ("3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b",
              "fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf",
              "41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520",
              "87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11",
              "2fb299f6d50146d09d403045481e5244668b18fee6f13f477a817bcad33c9aae"):
        assert h in indicators.KNOWN_HASHES


def test_scan_ignores_legit_lookalikes(fake):
    report = engine.scan()
    everything = {os.path.normcase(x.target) for x in report.findings}
    for legit in (fake.legit_webview, fake.signed_taskhostw_lookalike, fake.other_app_same_name,
                  fake.download_same_name, fake.sys_taskhostw, fake.real_webview, fake.clean_exodus):
        assert nc(legit) not in everything, legit
    assert not any("default" in x.target.casefold().split(os.sep) for x in report.findings)


def test_real_per_user_webview_of_same_version_is_not_flagged(fake, monkeypatch):
    # A genuine, signed per-user WebView2 133.0.3065.92 (no fake manifest) must survive.
    (fake.miner_dir / "manifest.json").unlink()
    fake.miner.write_bytes(b"MZ genuine signed Microsoft WebView2")
    write(fake.miner_dir / "resources.pak", b"pak")
    monkeypatch.setattr(engine, "_check_signature",
                        lambda p: True if nc(p) == nc(fake.miner) else fake.check_signature(p))
    fake.tasks = []
    fake.run_values = []
    fake.exclusions = ([], [])
    report = engine.scan()
    everything = {os.path.normcase(x.target) for x in report.findings}
    assert nc(fake.miner_dir) not in everything
    assert not any(t.startswith(nc(fake.miner_dir)) for t in everything)


def test_protected_locations_never_match_even_with_known_hash(fake):
    ctx = engine._Ctx()
    assert engine._path_verdict(ctx, str(fake.real_webview)) is None      # Program Files (x86)
    assert engine._path_verdict(ctx, str(fake.sys_taskhostw)) is None     # Windows\System32
    assert engine._path_verdict(ctx, r"C:\Windows\System32\taskhostw.exe") is None
    assert engine._path_verdict(ctx, r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application"
                                     r"\133.0.3065.92\msedgewebview2.exe") is None
    assert engine._safe_to_delete(str(fake.real_webview)) is False
    ok, _reboot, err = engine._delete_path(str(fake.sys_taskhostw))
    assert not ok and "refused" in err and fake.sys_taskhostw.exists()


def test_location_rules_on_windows_style_paths():
    lad = r"C:\Users\kid\AppData\Local"
    assert engine._location_reason(lad + r"\Microsoft\GameDVR\GameDVR.exe")
    assert engine._location_reason(r"%LOCALAPPDATA%\Microsoft\EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe")
    assert engine._location_reason(lad + r"\Microsoft\TokenBroker.exe")          # direct child of Microsoft
    assert engine._location_reason(lad + r"\Microsoft\WindowsApps\wuauclt.exe")
    assert not engine._location_reason(lad + r"\Microsoft\OneDrive\TokenBroker.exe")  # not a suspect dir
    assert not engine._location_reason(lad + r"\Temp\manifest.json")              # generic name outside malware dirs
    assert not engine._location_reason(r"C:\Windows\System32\wuauclt.exe")
    assert not engine._location_reason(r"C:\Program Files\WindowsApps\Microsoft\wuauclt.exe")


def test_tasks_matched_by_action_path_not_name(fake):
    report = engine.scan()
    tasks = {x.target for x in report.findings if x.kind == Kind.TASK}
    assert "\\WindowsUpdateTask" not in tasks                       # points at System32
    assert "\\Microsoft\\Windows\\Fake\\WindowsUpdateTask" in tasks   # points at the fake WebView
    assert "\\Host Process for Windows Tasks" in tasks
    assert "\\SneakyCmd" in tasks                                    # malware path inside cmd arguments
    assert "\\MicrosoftEdgeWebViewUpdate" not in tasks               # real WebView in Program Files
    assert all(x.title == "Auto-start entry for the malware"
               for x in report.findings if x.kind == Kind.TASK)


def test_run_values_and_defender(fake):
    report = engine.scan()
    assert targets(report, Kind.RUN_VALUE) == {nc("MicrosoftEdgeWebView")}
    excl = {x.target for x in report.findings if x.kind == Kind.DEFENDER_EXCLUSION}
    assert excl == {str(fake.gamedvr_dir), str(fake.miner)}


def test_processes_strict_rules(fake):
    report = engine.scan()
    pids = {x.extra["pid"] for x in report.findings if x.kind == Kind.PROCESS}
    assert 100 not in pids          # notepad without bad connections
    assert 101 in pids              # notepad talking to the mining pool
    assert 200 in pids              # the agent itself
    assert 201 in pids              # RuntimeBroker started by the agent
    assert 300 not in pids          # normal RuntimeBroker
    assert 400 not in pids          # real WebView in Program Files
    assert 500 not in pids          # unknown program talking to C2: reported, not killed
    assert any("PID 500" in e for e in report.errors)


def test_exodus_flagged(fake):
    report = engine.scan()
    assert targets(report, Kind.EXODUS) == {nc(fake.exodus_asar)}
    ex = next(x for x in report.findings if x.kind == Kind.EXODUS)
    assert ex.title == "Infected Exodus wallet app" and ex.severity == Severity.CRITICAL


def test_scan_never_raises(fake, monkeypatch):
    def boom():
        raise RuntimeError("schtasks exploded")
    monkeypatch.setattr(engine, "_query_tasks", boom)
    monkeypatch.setattr(engine, "_list_processes", boom)
    report = engine.scan(progress=lambda m, f: 1 / 0)      # even a broken progress callback
    assert any("schtasks exploded" in e for e in report.errors)
    assert nc(fake.agent) in targets(report, Kind.FILE)


def test_not_admin_still_scans(fake, monkeypatch):
    monkeypatch.setattr(engine, "is_admin", lambda: False)
    report = engine.scan()
    assert report.is_admin is False and report.infected
    assert any("administrator" in e for e in report.errors)


# ---------------------------------------------------------------- remove ---

def test_remove_order_and_effects(fake):
    report = engine.scan()
    results = engine.remove(report.findings, block_servers=True)

    kinds = [k for k, _ in fake.calls]
    first = {k: kinds.index(k) for k in ("process", "task", "run", "defender", "file", "firewall")}
    assert first["process"] < first["task"] < first["run"] < first["defender"] < first["file"] < first["firewall"]
    last_process = max(i for i, k in enumerate(kinds) if k == "process")
    assert last_process < first["task"]          # nothing respawned, all kills happened first

    # every finding got exactly one result, plus the firewall result
    assert len(results) == len(report.findings) + 1
    assert all(r.ok for r in results), [(r.finding.title, r.message, r.finding.extra.get("error"))
                                        for r in results if not r.ok]

    # malware gone
    assert not fake.gamedvr_dir.exists()
    assert not fake.miner_dir.exists()
    assert not fake.zip.exists()
    assert not fake.disguised.exists()
    # parent kept because the legit WebView is still in it
    assert fake.legit_webview.exists()
    # legit look-alikes untouched
    for legit in (fake.sys_taskhostw, fake.real_webview, fake.other_app_same_name,
                  fake.download_same_name, fake.signed_taskhostw_lookalike, fake.clean_exodus):
        assert legit.exists(), legit

    # Exodus renamed, not deleted; the rest of the wallet app folder is untouched
    assert not fake.exodus_asar.exists()
    assert (fake.exodus_asar.parent / ("app.asar" + engine.EXODUS_INFECTED_SUFFIX)).exists()
    assert fake.exodus_other.exists()
    ex = next(r for r in results if r.finding.kind == Kind.EXODUS)
    assert "exodus.com" in ex.message and "NEW wallet" in ex.message


def test_remove_cleans_empty_parent_dirs(fake):
    import shutil
    shutil.rmtree(fake.legit_webview.parent)
    report = engine.scan()
    engine.remove(report.findings, block_servers=False)
    assert not (fake.lad / "Microsoft" / "EdgeWebView").exists()
    assert (fake.lad / "Microsoft").exists()
    assert "firewall" not in [k for k, _ in fake.calls]


def test_remove_skips_unticked_and_never_raises(fake, monkeypatch):
    report = engine.scan()
    for f in report.findings:
        f.selected = f.kind != Kind.FILE
    monkeypatch.setattr(engine, "_delete_task", lambda *_: (_ for _ in ()).throw(OSError("denied")))
    results = engine.remove(report.findings, block_servers=False)
    assert len(results) == len(report.findings)
    skipped = [r for r in results if r.finding.kind == Kind.FILE]
    assert skipped and all(not r.ok and "Skipped" in r.message for r in skipped)
    failed_tasks = [r for r in results if r.finding.kind == Kind.TASK]
    assert failed_tasks and all(not r.ok for r in failed_tasks)


def test_respawned_process_is_stopped(fake, monkeypatch):
    report = engine.scan()
    respawn = engine.ProcInfo(900, "GameDVR.exe", str(fake.agent), 1, [], 99.0)
    fake_kill = engine._kill_process_tree      # the fixture's recording fake
    state = {"spawned": False}

    def kill(pid, ct):
        res = fake_kill(pid, ct)
        if not state["spawned"]:               # the watcher restarts the agent once
            state["spawned"] = True
            fake.procs.append(respawn)
        return res

    monkeypatch.setattr(engine, "_kill_process_tree", kill)
    results = engine.remove(report.findings, block_servers=False)
    again = [r for r in results if r.finding.kind == Kind.PROCESS and r.finding.extra["pid"] == 900]
    assert len(again) == 1 and again[0].ok and "started again" in again[0].finding.title


def test_delete_path_does_not_follow_links(fake, tmp_path):
    if not hasattr(os, "symlink"):
        pytest.skip("no symlinks")
    precious = write(tmp_path / "precious" / "keep.txt", "keep me")
    link = fake.gamedvr_dir / "link-to-precious"
    try:
        os.symlink(precious.parent, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    ok, _reboot, _err = engine._delete_path(str(fake.gamedvr_dir))
    assert ok and not fake.gamedvr_dir.exists()
    assert precious.exists()


# ------------------------------------------------------------- write_log ---

def test_write_log(fake, tmp_path):
    report = engine.scan()
    results = engine.remove(report.findings)
    out = engine.write_log(report, results, str(tmp_path / "logs" / "matcha.log"))
    text = open(out, encoding="utf-8").read()
    assert "Administrator:   yes" in text
    assert "Hidden crypto miner" in text and "[OK]" in text
    assert str(fake.agent) in text
    # also works with no removal results
    out2 = engine.write_log(report, None, str(tmp_path / "scan-only.log"))
    assert "Removal results" not in open(out2, encoding="utf-8").read()


def test_paths_in_command():
    assert engine._paths_in_command(r'"C:\Users\a b\x.exe" --flag') == [r"C:\Users\a b\x.exe"]
    assert engine._paths_in_command(r"C:\Program Files\App\app.exe /s")[0] == r"C:\Program Files\App\app.exe"
    got = engine._paths_in_command(r'cmd.exe /c start "" "%LOCALAPPDATA%\Microsoft\GameDVR\GameDVR.exe"')
    assert r"%LOCALAPPDATA%\Microsoft\GameDVR\GameDVR.exe" in got


def test_parse_schtasks_xml():
    xml = """<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \\Folder\\Host Process for Windows Tasks -->
  <Task version="1.2"><Actions Context="Author"><Exec>
    <Command>C:\\Users\\kid\\AppData\\Local\\Microsoft\\GameDVR\\GameDVR.exe</Command>
  </Exec></Actions></Task>
  <!-- \\Other -->
  <Task><Actions><Exec><Command>a&amp;b.exe</Command><Arguments>-x</Arguments></Exec></Actions></Task>
</Tasks>"""
    tasks = engine._parse_schtasks_xml(xml)
    assert [t.full_name for t in tasks] == ["\\Folder\\Host Process for Windows Tasks", "\\Other"]
    assert tasks[0].actions[0][0].endswith("GameDVR.exe")
    assert tasks[1].actions == [("a&b.exe", "-x")]

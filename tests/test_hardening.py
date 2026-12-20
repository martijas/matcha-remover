"""
Regression tests for the scenarios found by simulating how the second Matcha
build (loader.zip -> loader\\loader\\{loader,app,map}.exe + usermode\\app.exe)
can be installed or hidden. Same fake-Windows harness as test_engine.py.
Every "malware" file here is harmless bytes (or a tiny synthetic PE header that
is never run); their hashes / fingerprints are registered per test.
"""
from __future__ import annotations

import os
import struct
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from matcha_remover import engine, indicators, pe  # noqa: E402
from matcha_remover.models import Kind, Severity  # noqa: E402
from test_engine import nc, sha, targets, write  # noqa: E402

STAND_IN = b"MZ harmless stand-in for the second build's app.exe"


def found(report) -> set[str]:
    return targets(report, Kind.FILE) | targets(report, Kind.DOWNLOAD)


@pytest.fixture
def known(fake, monkeypatch):
    """`fake` plus the stand-in registered as a known file (hash AND size)."""
    monkeypatch.setitem(indicators.KNOWN_HASHES, sha(STAND_IN), "Matcha app.exe (second build) test")
    monkeypatch.setitem(indicators.KNOWN_SIZES, len(STAND_IN), "app.exe")
    return fake


# ------------------------------------------------- synthetic packed PE ---

def packed_pe(seed: int = 1, dlls: int = 10, sign: bool = False, standard_layout: bool = False) -> bytes:
    """A minimal PE32+ header laid out like the protector Matcha uses: empty
    .text/.rdata/.data/.pdata, random section names, one import per DLL, entry
    point in a high-entropy section. Not a runnable program."""
    import random
    rnd = random.Random(seed)
    names = [(f"dll{i}.dll", f"Func{i}") for i in range(dlls)]
    # import data, placed at the start of the last section (rva 0x6000)
    base = 0x6000
    desc_size = 20 * (len(names) + 1)
    blob = bytearray(desc_size)
    descs = []
    for dll, fn in names:
        ilt_rva = base + len(blob)
        blob += b"\0" * 16                            # ILT: one entry + terminator
        name_rva = base + len(blob)
        blob += dll.encode() + b"\0"
        hint_rva = base + len(blob)
        blob += b"\0\0" + fn.encode() + b"\0"
        struct.pack_into("<Q", blob, ilt_rva - base, hint_rva)
        descs.append((ilt_rva, name_rva))
    for i, (ilt, nm) in enumerate(descs):
        struct.pack_into("<IIIII", blob, 20 * i, ilt, 0, 0, nm, ilt)
    payload = bytes(blob) + bytes(rnd.getrandbits(8) for _ in range(0x10000))
    raw_last = (len(payload) + 0x1FF) & ~0x1FF
    payload = payload.ljust(raw_last, b"\0")

    secs = [(b".text", 0x1000, 0x1000, 0), (b".rdata", 0x1000, 0x2000, 0),
            (b".data", 0x1000, 0x3000, 0), (b".pdata", 0x1000, 0x4000, 0)]
    if standard_layout:
        secs = [(b".text", 0x1000, 0x1000, 0x200), (b".rdata", 0x1000, 0x2000, 0x200),
                (b".data", 0x1000, 0x3000, 0x200), (b".pdata", 0x1000, 0x4000, 0x200)]
    secs += [(b".Ml9", 0x200, 0x5000, 0x200), (b".;gX", raw_last, base, raw_last)]
    opt_size = 240
    hdr_end = 0x40 + 4 + 20 + opt_size + 40 * len(secs)
    raw_ptr = (hdr_end + 0x1FF) & ~0x1FF
    out = bytearray(raw_ptr)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x40)
    out[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", out, 0x44, 0x8664, len(secs), 0, 0, 0, opt_size, 0x22)
    opt = 0x58
    struct.pack_into("<H", out, opt, 0x20B)
    struct.pack_into("<I", out, opt + 16, base + 0x800)               # entry point
    struct.pack_into("<I", out, opt + 108, 16)                        # NumberOfRvaAndSizes
    struct.pack_into("<II", out, opt + 112 + 8, base, desc_size)      # import directory
    if sign:
        struct.pack_into("<II", out, opt + 112 + 32, 0x9000, 0x100)   # security directory
    so = opt + opt_size
    data = bytearray()
    for i, (name, vs, va, rs) in enumerate(secs):
        rp = raw_ptr + len(data) if rs else 0
        struct.pack_into("<8sIIII", out, so + 40 * i, name, vs, va, rs, rp)
        if rs:
            data += payload if va == base else b"\0" * rs
    return bytes(out + data)


def register_fingerprint(monkeypatch, blob: bytes, tmp_path) -> str:
    p = tmp_path / "probe.exe"
    p.write_bytes(blob)
    info = pe.pe_info(str(p))
    assert info and info["protector_like"], info
    monkeypatch.setitem(indicators.KNOWN_IMPORT_FINGERPRINTS, info["imphash"],
                        "Matcha app.exe (second build, re-packed copy) test")
    p.unlink()
    return info["imphash"]


def test_synthetic_packed_pe_matches_protector_rules(tmp_path):
    p = write(tmp_path / "a.exe", packed_pe())
    assert pe.pe_info(str(p))["protector_like"]
    assert not pe.pe_info(str(write(tmp_path / "b.exe", packed_pe(standard_layout=True))))["protector_like"]
    assert not pe.pe_info(str(write(tmp_path / "c.exe", packed_pe(sign=True))))["protector_like"]
    assert not pe.pe_info(str(write(tmp_path / "d.exe", packed_pe(dlls=3))))["protector_like"]
    assert pe.pe_info(str(write(tmp_path / "e.txt", b"not a program"))) is None


# --------------------------------------------------------- locations ---

@pytest.mark.parametrize("rel", [
    "Downloads/Roblox/cheats/matcha/loader/loader/usermode/app.exe",   # 7 deep
    "Documents/loader/loader/app.exe",
    "Videos/app.exe",
    "loader/loader/app.exe",                                           # profile root
    "AppData/Local/Temp/Temp1_loader.zip/loader/loader/app.exe",       # opened from the zip
    "AppData/Local/Temp/Rar$EXa1.2/loader/loader/app.exe",
    "AppData/Local/Temp/7zO8A1B2C3D/app.exe",
    "OneDrive - Contoso/Bureau/loader/loader/app.exe",
    "OneDrive/Escritorio/loader/app.exe",
])
def test_build_found_anywhere_in_the_profile(known, rel):
    f = write(known.users / "kid" / rel, STAND_IN)
    assert nc(f) in found(engine.scan())


def test_machine_wide_roots_use_known_sizes(known, monkeypatch, tmp_path):
    games = tmp_path / "Games"
    hit = write(games / "loader" / "loader" / "app.exe", STAND_IN)
    other = write(games / "Steam" / "game.exe", b"MZ some game, different size")
    monkeypatch.setattr(engine, "_machine_roots", lambda: [(str(games), 6, "")])
    report = engine.scan()
    assert nc(hit) in found(report) and nc(other) not in found(report)
    engine.remove(report.findings)
    assert not hit.exists() and other.exists()      # proven file deleted even outside C:\Users


def test_moved_downloads_folder_is_swept(known, monkeypatch, tmp_path):
    moved = tmp_path / "D" / "Downloads"
    hit = write(moved / "loader" / "loader" / "app.exe", STAND_IN)
    monkeypatch.setattr(engine, "_shell_folder_roots", lambda: [str(moved)])
    assert nc(hit) in found(engine.scan())


def test_big_sibling_folder_does_not_starve_the_walk(known, monkeypatch):
    dl = known.users / "kid" / "Downloads"
    hit = write(dl / "loader" / "loader" / "app.exe", STAND_IN)
    big = dl / "zzgame" / "assets"
    big.mkdir(parents=True)
    for i in range(3000):
        (big / f"f{i}.dat").write_bytes(b"")
    monkeypatch.setattr(engine, "SWEEP_FILE_LIMIT", 100)   # .dat files don't count
    report = engine.scan()
    assert nc(hit) in found(report)
    assert report.complete


def test_truncated_walk_makes_the_scan_incomplete(known, monkeypatch):
    dl = known.users / "kid" / "Downloads"
    for i in range(50):
        write(dl / f"setup{i}.exe", b"MZ" + bytes([i]))
    monkeypatch.setattr(engine, "SWEEP_FILE_LIMIT", 10)
    report = engine.scan()
    assert not report.complete
    assert any("Downloads" in r for r in report.incomplete)


# ----------------------------------------------------------- rebuilds ---

def test_rebuilt_copy_found_by_fingerprint(fake, monkeypatch, tmp_path):
    register_fingerprint(monkeypatch, packed_pe(seed=1), tmp_path)
    rebuilt = write(fake.users / "kid" / "Downloads" / "loader" / "loader" / "app.exe", packed_pe(seed=2))
    report = engine.scan()
    assert nc(rebuilt) in found(report)
    f = next(x for x in report.findings if nc(x.target) == nc(rebuilt))
    assert f.severity == Severity.HIGH and "import fingerprint" in f.detail


def test_fingerprint_needs_unsigned_and_protector_layout(fake, monkeypatch, tmp_path):
    register_fingerprint(monkeypatch, packed_pe(seed=1), tmp_path)
    dl = fake.users / "kid" / "Downloads"
    signed = write(dl / "signed" / "app.exe", packed_pe(seed=3))
    plain = write(dl / "plain" / "app.exe", packed_pe(seed=4, standard_layout=True))
    real_sig = engine._check_signature
    monkeypatch.setattr(engine, "_check_signature",
                        lambda p: True if "signed" in str(p) else real_sig(p))
    report = engine.scan()
    assert nc(signed) not in found(report) and nc(plain) not in found(report)


def test_bundle_siblings_next_to_a_proven_file(known, monkeypatch):
    folder = known.users / "kid" / "Desktop" / "matcha" / "loader"
    anchor = write(folder / "loader.exe", STAND_IN)
    sib_map = write(folder / "map.exe", packed_pe(seed=7))            # re-packed, unknown fingerprint
    sib_user = write(folder / "usermode" / "app.exe", packed_pe(seed=8))
    unrelated = write(folder / "other_cheat.exe", packed_pe(seed=9))   # not part of the layout
    plain_app = write(folder / "app.exe", b"MZ not packed")            # layout name but not packed
    report = engine.scan()
    got = found(report)
    assert {nc(anchor), nc(sib_map), nc(sib_user)} <= got
    assert nc(unrelated) not in got and nc(plain_app) not in got


def test_bundle_rule_not_applied_in_downloads_root(known):
    dl = known.users / "kid" / "Downloads"
    write(dl / "loader.exe", STAND_IN)
    loose = write(dl / "map.exe", packed_pe(seed=5))
    assert nc(loose) not in found(engine.scan())


# --------------------------------------------------------- archives ---

def test_nested_zip_and_any_member_name(known):
    import io
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("loader/loader/payload.bin", STAND_IN)
    outer = known.users / "kid" / "Downloads" / "pack.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("loader.zip", inner.getvalue())
    assert nc(outer) in targets(engine.scan(), Kind.DOWNLOAD)


def test_password_protected_zip_matched_by_name_and_size(known, monkeypatch):
    monkeypatch.setitem(indicators.KNOWN_SIZES, 4321, "map.exe")
    z = known.users / "kid" / "Downloads" / "loader.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("loader/loader/map.exe", b"x" * 4321)
    data = bytearray(z.read_bytes())
    # mark the member as encrypted in both the local and the central header
    lh = data.index(b"PK\x03\x04")
    data[lh + 6] |= 1
    ch = data.index(b"PK\x01\x02")
    data[ch + 8] |= 1
    z.write_bytes(bytes(data))
    assert nc(z) in targets(engine.scan(), Kind.DOWNLOAD)


# --------------------------------------------- programs, tasks, startup ---

def test_running_known_program_outside_sweeps_is_deleted_with_its_bundle(known, monkeypatch, tmp_path):
    folder = tmp_path / "Elsewhere" / "loader" / "loader"
    app = write(folder / "app.exe", STAND_IN)
    sib = write(folder / "map.exe", packed_pe(seed=11))
    known.procs.append(engine.ProcInfo(900, "app.exe", str(app), 1, [str(app)], 50.0))
    report = engine.scan()
    assert str(900) in targets(report, Kind.PROCESS)
    assert {nc(app), nc(sib)} <= found(report)
    engine.remove(report.findings)
    assert not app.exists() and not sib.exists()


def test_unsigned_child_of_proven_program_is_stopped(known, monkeypatch):
    dl = known.users / "kid" / "Downloads" / "x"
    parent_exe = write(dl / "loader.exe", STAND_IN)
    child_exe = write(known.users / "kid" / "AppData" / "Local" / "Temp" / "rnd" / "svc.exe", b"MZ child")
    signed_child = write(known.users / "kid" / "AppData" / "Local" / "Temp" / "rnd" / "ok.exe", b"MZ ok")
    real_sig = engine._check_signature
    monkeypatch.setattr(engine, "_check_signature",
                        lambda p: True if p.endswith("ok.exe") else real_sig(p))
    P = engine.ProcInfo
    known.procs += [P(700, "loader.exe", str(parent_exe), 1, [], 40.0),
                    P(701, "svc.exe", str(child_exe), 700, [], 41.0),
                    P(702, "ok.exe", str(signed_child), 700, [], 42.0),
                    P(703, "svc.exe", str(child_exe), 700, [], 39.0)]   # older than parent: PID reuse
    procs = targets(engine.scan(), Kind.PROCESS)
    assert "701" in procs and "702" not in procs and "703" not in procs


def test_task_pointing_at_rebuilt_copy(fake, monkeypatch, tmp_path):
    register_fingerprint(monkeypatch, packed_pe(seed=1), tmp_path)
    exe = write(fake.users / "kid" / "AppData" / "Roaming" / "Updater" / "upd.exe", packed_pe(seed=12))
    fake.tasks.append(engine.TaskInfo("\\", "BrandNewName", [(str(exe), "")]))
    report = engine.scan()
    assert nc("\\BrandNewName") in targets(report, Kind.TASK)
    assert nc(exe) in found(report)


def lnk_bytes(target: str, args: str = "") -> bytes:
    """Minimal .lnk: header + LinkInfo with a local base path + arguments."""
    flags = 0x02 | 0x80 | (0x20 if args else 0)
    head = bytearray(0x4C)
    struct.pack_into("<I", head, 0, 0x4C)
    struct.pack_into("<I", head, 0x14, flags)
    base = target.encode("latin-1") + b"\0"
    li_hdr = 0x1C
    li = bytearray(li_hdr)
    struct.pack_into("<IIIIIII", li, 0, li_hdr + len(base) + 1, li_hdr, 1, 0, li_hdr, 0,
                     li_hdr + len(base))
    li += base + b"\0"
    tail = b""
    if args:
        tail = struct.pack("<H", len(args)) + args.encode("utf-16-le")
    return bytes(head + li + tail)


def test_lnk_parser_reads_target_and_args(tmp_path):
    p = write(tmp_path / "x.lnk", lnk_bytes(r"C:\Users\kid\Downloads\loader\app.exe", "--silent"))
    assert engine._lnk_target(str(p)) == (r"C:\Users\kid\Downloads\loader\app.exe", "--silent")


def test_startup_folder_copy_and_shortcut(known):
    startup = known.users / "kid" / engine.STARTUP_REL
    copy = write(startup / "WindowsHelper.exe", STAND_IN)
    target = write(known.users / "kid" / "AppData" / "Local" / "Packages" / "x" / "app.exe", STAND_IN)
    link = write(startup / "Helper.lnk", lnk_bytes(str(target)))
    harmless = write(startup / "Discord.lnk", lnk_bytes(str(known.tmp / "Discord.exe")))
    got = found(engine.scan())
    assert {nc(copy), nc(link), nc(target)} <= got and nc(harmless) not in got


# ---------------------------------------------------- services / drivers ---

# On Windows the pytest temp folder is itself inside a user profile (AppData\Local\Temp),
# so a "legitimate" driver must point at the real Windows folder there.
GOOD_DRIVER = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "drivers", "good.sys")


def test_services_and_driver_leftovers(known, monkeypatch):
    drv_known = write(known.users / "kid" / "AppData" / "Local" / "Temp" / "abc.sys", STAND_IN)
    S = engine.ServiceInfo
    services = [S("abcdrv", "\\??\\" + str(drv_known), 1, 3),
                S("oddrv", str(known.users / "kid" / "AppData" / "Local" / "Temp" / "gone.sys"), 1, 3),
                S("good", GOOD_DRIVER if engine.IS_WINDOWS
                  else str(known.tmp / "Windows" / "System32" / "drivers" / "good.sys"), 1, 0)]
    monkeypatch.setattr(engine, "_query_services", lambda: services)
    removed = []
    monkeypatch.setattr(engine, "_delete_service", lambda n: (removed.append(n) or (True, "")))
    report = engine.scan()
    svc = {f.target: f for f in report.findings if f.kind == Kind.SERVICE}
    assert svc["abcdrv"].severity == Severity.HIGH and svc["abcdrv"].selected
    assert svc["oddrv"].severity == Severity.INFO and not svc["oddrv"].selected
    assert "good" not in svc
    engine.remove(report.findings)
    assert removed == ["abcdrv"]


def test_service_image_paths():
    assert engine._service_image('"C:\\x\\a b.exe" -k') == "C:\\x\\a b.exe"
    assert engine._service_image("\\??\\C:\\Temp\\d.sys") == "C:\\Temp\\d.sys"
    assert engine._service_image("C:\\x\\svc.exe -run").endswith("svc.exe")


# ------------------------------------------------------------ Defender ---

def test_defender_rules(known, monkeypatch):
    folder = known.users / "kid" / "Downloads" / "loader" / "loader"
    app = write(folder / "app.exe", STAND_IN)
    dl = str(known.users / "kid" / "Downloads")
    monkeypatch.setattr(engine, "_query_defender_exclusions", lambda: (
        [str(folder), dl, "D:\\SteamLibrary"],
        [str(app), "app.exe", "steam.exe"],
        ["exe", ".log"]))
    ex = {(f.extra["exclusion_kind"], f.target): f for f in engine.scan().findings
          if f.kind == Kind.DEFENDER_EXCLUSION}
    assert ex[("path", str(folder))].selected and ex[("path", str(folder))].severity == Severity.HIGH
    assert ex[("process", str(app))].selected
    assert ex[("extension", "exe")].selected
    assert not ex[("process", "app.exe")].selected                       # bare name: report only
    assert ex[("path", dl)].severity == Severity.INFO and not ex[("path", dl)].selected
    assert ("path", "D:\\SteamLibrary") not in ex and ("process", "steam.exe") not in ex
    assert ("extension", ".log") not in ex


# -------------------------------------------------------- report logic ---

def test_not_admin_or_failed_step_is_never_clean(fake, monkeypatch):
    monkeypatch.setattr(engine, "is_admin", lambda: False)
    report = engine.scan()
    assert not report.complete and any("administrator" in r for r in report.incomplete)

    monkeypatch.setattr(engine, "is_admin", lambda: True)

    def boom():
        raise RuntimeError("tasks broke")
    monkeypatch.setattr(engine, "_query_tasks", boom)
    report = engine.scan()
    assert not report.complete and any("scheduled tasks" in r for r in report.incomplete)


def test_list_profiles_crash_does_not_skip_other_checks(fake, monkeypatch):
    monkeypatch.setattr(engine, "_list_profiles", lambda ctx: 1 / 0)
    report = engine.scan()
    assert targets(report, Kind.TASK)                  # tasks still checked
    assert not report.complete


def test_download_only_flag(known, monkeypatch):
    for attr in ("procs", "tasks", "run_values"):
        setattr(known, attr, [])
    monkeypatch.setattr(engine, "_query_defender_exclusions", lambda: ([], []))
    import shutil
    shutil.rmtree(known.lad)
    known.lad.mkdir(parents=True)          # an empty profile still counts as a profile
    known.zip.unlink()
    write(known.users / "kid" / "Downloads" / "loader" / "loader" / "app.exe", STAND_IN)
    report = engine.scan()
    assert report.infected and report.download_only

"""
Every indicator Matcha Remover looks for, in one place.

All values come from the public analysis of the "Matcha External" loader.exe
(SHA-256 208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596)
and the infected PC it came from. See ../REPORT.md for where each one was found.

SAFETY RULE: nothing in this file is ever deleted *by name alone*.
Every file must sit in a malware location (see SUSPECT_DIRS) and every
scheduled task / Run value must point at such a location, before the engine
is allowed to touch it. Generic names like "WindowsUpdateTask" are also used
by real software.
"""

# ---------------------------------------------------------------- hashes ---
# SHA-256 (lowercase) of known Matcha files. A hash match is proof on its own.
KNOWN_HASHES = {
    "208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596": "Matcha loader.exe (dropper + stealer agent)",
    "ec53baa8000c1867c5f567c286a550a2833f6aeccd41f9cb98650d72eba049d7": "Matcha External.zip (download that contains loader.exe)",
    "a3daa065e9bf9b24d89a4bcf6d56b128c9e0b7f64f03edd3b5216d85b573fcb9": "GameDVR.exe (stealer / remote-control agent)",
    "e2fb7715cbd0eb7f1980f6ff62ed8e33e025c5481f432cf3f2990912ace69fef": "msedgewebview2.exe (fake WebView, XMRig crypto miner)",
    # Second build, shipped as loader.zip -> loader\loader\ (all four files heavily packed).
    "2fb299f6d50146d09d403045481e5244668b18fee6f13f477a817bcad33c9aae": "Matcha loader.zip (second build: loader.exe, app.exe, map.exe, usermode\\app.exe)",
    "3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b": "Matcha loader.exe (second build)",
    "fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf": "Matcha app.exe (second build)",
    "41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520": "Matcha usermode\\app.exe (second build)",
    "87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11": "Matcha map.exe (second build, needs admin)",
}

# Byte sizes of known files (same order as above, where known). Used to hash
# only same-size files when sweeping big folders (Documents, other drives...).
KNOWN_SIZES = {
    7496704: "loader.exe",                      # first build
    116496287: "loader.zip",                    # second build
    14841344: "loader.exe",
    54162432: "app.exe",
    53396480: "app.exe",                        # usermode\\app.exe
    12617216: "map.exe",
}

# Second build: every file is re-packed with a VMProtect-style protector, so its
# SHA-256 can change per download. Import fingerprints (pe.pe_info()["imphash"])
# of the known files. A file is only treated as Matcha when it is ALSO packed
# the same way (pe.protector_like) and not validly signed.
KNOWN_IMPORT_FINGERPRINTS = {
    "db06c467dce77a6c99fdd8865db066bf": "Matcha loader.exe (second build, re-packed copy)",
    "d74936154e42598b5df7366d09a38d99": "Matcha app.exe (second build, re-packed copy)",
    "6a45b0d1ff89b82dde02e7a56603d1fe": "Matcha map.exe (second build, re-packed copy)",
}

# How the second build is laid out after unzipping (relative to its folder).
# Used only next to a file that is already proven to be Matcha.
BUNDLE_LAYOUT = ["loader.exe", "app.exe", "map.exe", "usermode\\app.exe"]

# ------------------------------------------------------------ locations ---
# Paths are relative to a user's %LOCALAPPDATA% (C:\Users\<name>\AppData\Local).
# The REAL Microsoft Edge WebView2 lives in "C:\Program Files (x86)\Microsoft\EdgeWebView"
# and must NEVER be touched.

# Folders that the malware creates and that are deleted completely.
MALWARE_DIRS = [
    r"Microsoft\GameDVR",                                   # agent + its logs / state files
    r"Microsoft\EdgeWebView\Application\133.0.3065.92",     # miner + manifest.json
]
# Parent folders that the malware creates. They are removed only if they are
# empty after cleaning (a legit per-user WebView install could live here).
MALWARE_PARENT_DIRS_IF_EMPTY = [
    r"Microsoft\EdgeWebView\Application",
    r"Microsoft\EdgeWebView",
]

# Folders where single malware files may also be dropped.
SUSPECT_DIRS = [
    r"Microsoft\GameDVR",
    r"Microsoft\EdgeWebView",
    r"Microsoft\WindowsApps",   # wuauclt.exe was seen next to this name
    r"Microsoft",               # direct children only
    r"Temp",
]

# File names the malware uses for itself (case-insensitive). They only count
# when found inside SUSPECT_DIRS, under %LOCALAPPDATA%, never in System32.
MALWARE_FILE_NAMES = [
    "GameDVR.exe", "GameDVR.upd.exe", "GameDVR.upd.part",
    "msedgewebview2.exe", "msedgewebview2.exe.part",
    "TokenBroker.exe", "TokenBroker.exe.part",
    "taskhostw.exe", "taskhostw.upd.exe",
    "wuauclt.exe",
    "XMUpd.exe",
]

# Small state files the agent writes in its folder.
MALWARE_STATE_FILES = [
    ".bootstrap.log", ".loader_install", ".cards_clk", ".c2_registry",
    "ap.log", "dvr-config.js", "manifest.json",
]

# The manifest.json the miner drops (exact content, used to confirm the folder).
FAKE_WEBVIEW_MANIFEST_MARKER = '"version":"133.0.3065.92"'
FAKE_WEBVIEW_VERSION = "133.0.3065.92"

# Fake version info used by the loader and the agent: an unsigned exe that
# claims to be Microsoft's taskhostw.exe outside System32 is malware.
FAKE_ORIGINAL_FILENAME = "taskhostw.exe"
FAKE_FILE_DESCRIPTION = "Host Process for Windows Tasks"

# Downloads the user may still have (checked by hash, or by name + hash of contents).
DOWNLOAD_NAMES = ["Matcha External.zip", "loader.exe", "Matcha External"]

# --------------------------------------------------------- persistence ---
# Scheduled task names seen on the infected PC. Deleted only if the task's
# action points inside %LOCALAPPDATA%\Microsoft\(GameDVR|EdgeWebView) or at a
# file whose hash is in KNOWN_HASHES.
TASK_NAMES = [
    "MicrosoftEdgeWebViewUpdate",
    "MicrosoftEdgeWebViewUpdateElevated",
    "MicrosoftEdgeWebViewUpdateMaintenance",
    "WindowsUpdateTask",
    "Host Process for Windows Tasks",
]

# HKCU\Software\Microsoft\Windows\CurrentVersion\Run value names. Same rule:
# only removed when the value data points into a malware location.
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAMES = [
    "MicrosoftEdgeWebView",
    "Host Process for Windows Tasks",
]

# Mutex the agent holds while running (Local\ namespace).
AGENT_MUTEX = r"Local\TaskHostWindow"

# ------------------------------------------------------------- network ---
C2_IPS = ["2.58.56.185"]                     # ws://2.58.56.185:3000/ws
MINING_POOL_IPS = ["104.243.43.115"]         # pool.supportxmr.com:443 resolved here
MINING_POOL_HOSTS = ["pool.supportxmr.com", "rvn.2miners.com"]
FIREWALL_RULE_NAME = "Matcha Remover - block Matcha servers"

# Backup C2 lookup through a smart contract on the Base blockchain (cannot be
# blocked by IP; listed for the README / report only).
C2_CONTRACT = "0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b"

# ------------------------------------------------------- hijacked hosts ---
# The miner hides inside these normal Windows programs (process hollowing).
# A process with one of these names is only treated as hijacked if it is
# connected to a C2 / pool IP, or if its parent / command line points at the
# fake WebView folder. Never kill by name alone.
HOLLOW_TARGETS = ["notepad.exe", "RuntimeBroker.exe"]

# ----------------------------------------------------------- exodus ---
# The agent patches the Exodus crypto wallet (app.asar) to steal the wallet
# password / seed. Exodus lives in %LOCALAPPDATA%\exodus\app-<version>\resources\app.asar
EXODUS_DIR = "exodus"
# Only the specific file name is used; "__PARAM_" (also seen) is too generic on its own.
EXODUS_PATCH_MARKERS = [b"dvr-config.js"]

# ------------------------------------------------ what was stolen (UI text) ---
STOLEN_DATA_TARGETS = [
    "Roblox login cookie (.ROBLOSECURITY)",
    "Discord login token (Discord, Discord Canary, and Discord in browsers)",
    "Saved passwords, cookies and credit cards in Chrome, Edge, Brave, Opera, Firefox, Waterfox and Zen",
    "Riot Games / Valorant / League login session",
    "Exodus and other crypto wallets",
    "Screenshots of your screen and your clipboard",
    "Any file on your PC (it has a remote file browser and uploader)",
]

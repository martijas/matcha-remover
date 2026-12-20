<img src="docs/images/logo.svg" alt="" width="64" align="left">

# Matcha Remover

Removes the malware found in “Matcha External” Roblox cheat downloads from Windows PCs.
Free and open source. No command line: download, run, **Scan my PC**, **Remove everything**.

[Download the latest release](https://github.com/martijas/matcha-remover/releases/latest) ·
[What it changes](#what-the-tool-changes) ·
[Protect your accounts](#after-removing-protect-your-accounts)

[![Build](https://img.shields.io/github/actions/workflow/status/martijas/matcha-remover/build.yml?label=build)](https://github.com/martijas/matcha-remover/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/martijas/matcha-remover)](https://github.com/martijas/matcha-remover/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

## What is Matcha?

“Matcha External” is a paid Roblox cheat. It is an “external”: instead of
injecting into Roblox, it runs as a separate program and draws an overlay over
the game window. Its **official, paid download** (the latest version as of
19 December 2026, delivered to a paying customer as `Matcha External.zip`
through a gofile.io link) is also **malware**. When you run its `loader.exe`,
it secretly installs **two** things:

<p align="center">
  <img src="docs/images/infection-chain-v2.svg" alt="Diagram: Matcha External.zip contains loader.exe. Running it installs a password stealer with remote control (GameDVR.exe) and a hidden crypto miner disguised as Microsoft Edge WebView that hides inside Notepad." width="100%">
</p>

1. **A password stealer with remote control.** It steals your Roblox login,
   your Discord login, passwords and cards saved in your browser, and crypto
   wallets. The attacker can also see your screen and run commands on your PC.
2. **A hidden crypto miner.** It uses your PC to make money for the attacker,
   which makes your PC slow, hot and loud. It hides inside Notepad so Task
   Manager just says “Notepad”.

## Am I infected?

You might be if **you ran “Matcha External”** or a `loader.exe` from it, and:

**Notepad is using a lot of CPU in Task Manager** (often 30% or more), even
though you didn’t open Notepad. Real Notepad uses almost nothing.

<p align="center">
  <img src="docs/images/task-manager-sign.svg" alt="Task Manager showing Notepad using 88.9% CPU and very high power usage, even though it was never opened" width="85%">
</p>

**There is a fake `msedgewebview2.exe` in AppData.** The real Microsoft Edge
WebView lives in `C:\Program Files (x86)`, never in your user folder:

<p align="center">
  <img src="docs/images/real-vs-fake.svg" alt="Real Edge WebView: C:\Program Files (x86)\Microsoft\EdgeWebView. Fake one from Matcha: C:\Users\you\AppData\Local\Microsoft\EdgeWebView\Application\133.0.3065.92" width="90%">
</p>

Other signs:

- Your PC got **slow, hot or loud** for no reason, even when you’re not playing.
- There is a file called **`GameDVR.exe`** inside `AppData\Local\Microsoft\GameDVR\`.
- Your Roblox or Discord account suddenly logged out, traded items, or sent
  messages you didn’t send.

> [!TIP]
> **Not sure? Just run Matcha Remover.** The scan only **looks**; it doesn’t
> delete anything until you click Remove.

## How to use it

<table>
<tr>
<td width="50%" valign="top">

1. Go to the [**Releases**](https://github.com/martijas/matcha-remover/releases/latest)
   page and download **`MatchaRemover.exe`**. Only download it from there.
2. **Double-click** `MatchaRemover.exe`.
3. Windows asks *“Do you want to allow this app to make changes?”* Click **Yes**.
   (It needs admin rights to remove the hidden parts of Matcha.)
4. Click **Scan my PC** and wait about a minute.

</td>
<td width="50%" valign="top">
<img src="docs/images/screen-welcome.png" alt="Matcha Remover welcome screen with a big green Scan my PC button">
</td>
</tr>
<tr>
<td width="50%" valign="top">

5. If Matcha is found, the window turns red and lists what it found.
   Click **Remove everything**.

</td>
<td width="50%" valign="top">
<img src="docs/images/screen-found.png" alt="Results screen: Matcha was found on your PC, with a list of 7 items and a Remove everything button">
</td>
</tr>
<tr>
<td width="50%" valign="top">

6. **Restart your PC** if the tool asks you to.
7. Click **Next: protect your accounts** and follow the steps
   (very important, see [below](#after-removing-protect-your-accounts)).

</td>
<td width="50%" valign="top">
<img src="docs/images/screen-removed.png" alt="Done screen: Matcha has been removed, every item marked Removed">
</td>
</tr>
</table>

<sub>Screenshots show the real app with example scan results.</sub>

### “Windows protected your PC”?

Windows might show a blue box that says **"Windows protected your PC"**
(this is called SmartScreen). Click **More info**, then **Run anyway**.

**Why does this happen?** Windows shows this for programs that don't have a
paid "code signing" certificate and haven't been downloaded by many people
yet. Matcha Remover is a free, volunteer, open-source project, so it isn't
signed. Everything it does is in this repository for anyone to read, and the
`.exe` is built automatically by GitHub from that code (see
[`.github/workflows/build.yml`](.github/workflows/build.yml)).

To be extra sure your download is the real one, check its fingerprint:

### Check the SHA-256 (optional, for the careful)

Each release has a `SHA256SUMS.txt` file. In the folder where you downloaded
the exe, open PowerShell and run:

```powershell
Get-FileHash .\MatchaRemover.exe -Algorithm SHA256
```

The long code it shows must match the one in `SHA256SUMS.txt` (upper/lower
case doesn't matter). If it doesn't match, **don't run it**; download it again
from the Releases page.

## After removing: protect your accounts

<p align="center">
  <img src="docs/images/screen-protect.png" alt="The protect your accounts screen: lists what Matcha could have taken and what to do on a different device" width="70%">
</p>

> [!IMPORTANT]
> **Removing Matcha does not un-steal anything.** Whatever it took before you
> removed it is already with the attacker. Do these steps **on a different
> device** (your phone or a family member's computer), starting today:

1. **Email:** change your email password first, then turn on 2-step verification (2FA).
2. **Roblox:** Settings → Security → **"Log out of all other sessions"**, then change your password.
3. **Discord:** change your password (this kills the stolen login token), then
   User Settings → Devices → log out of all other devices.
4. **Browser passwords:** change every password you had saved in your browser.
5. **Credit cards:** if a card was saved in your browser, **tell your bank**
   so they can freeze or replace it.
6. **Crypto:** make a **new** wallet on a clean device and move everything to it.
7. **Riot Games (Valorant / League):** change your password.

> [!CAUTION]
> **For 100% safety, reinstall Windows.** Matcha's remote-control part could run
> *any* command the attacker wanted. Matcha Remover removes everything we know
> about, but nobody can promise nothing else was added. Back up your files
> (photos, schoolwork, not programs) and reinstall Windows.

---

## For power users

### What the tool changes

Only things that belong to Matcha, and only after you click **Remove**. The
engine follows a strict rule: **nothing is removed by name alone**. A file must
be in a known Matcha location, and a task / startup entry must point at one,
before it is touched (generic names like `WindowsUpdateTask` are also used by
real software).

| What | Action |
|---|---|
| Running Matcha programs (`GameDVR.exe`, the fake `msedgewebview2.exe`, ...) | Stopped |
| `notepad.exe` / `RuntimeBroker.exe` with the miner injected | Stopped **only** if connected to a Matcha server/pool IP or started from the fake WebView folder. Never by name alone. |
| Scheduled tasks `MicrosoftEdgeWebViewUpdate`, `...Elevated`, `...Maintenance`, `WindowsUpdateTask`, `Host Process for Windows Tasks` | Deleted, **only** if their action points at a Matcha location or a known-bad file |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` values `MicrosoftEdgeWebView`, `Host Process for Windows Tasks` | Deleted, same rule |
| `%LOCALAPPDATA%\Microsoft\GameDVR\` | Folder deleted (agent, logs, state files) |
| `%LOCALAPPDATA%\Microsoft\EdgeWebView\Application\133.0.3065.92\` | Folder deleted (miner). Its parent folders are removed only if empty. |
| Matcha file names in `%LOCALAPPDATA%\Microsoft\...` and `%LOCALAPPDATA%\Temp` | Deleted (names listed in `indicators.py`) |
| `Matcha External.zip` / `loader.zip` and the unpacked `loader\loader\` folder (`loader.exe`, `app.exe`, `map.exe`, `usermode\app.exe`), anywhere in the profile (Downloads, Desktop, OneDrive, Documents, Temp extraction folders) | Deleted when the SHA-256 matches, the zip contains a known file, or the file is a re-packed copy of the second build (see below) |
| The same files on other drives, in `C:\ProgramData` or in folders like `C:\Games` | Deleted when the size and SHA-256 match, or by fingerprint |
| Startup-folder programs and shortcuts (`.lnk`) that are or point at a Matcha file | Deleted |
| Windows services / kernel drivers whose file is a Matcha file | Stopped and deleted (finished after a restart) |
| Unknown drivers loaded from a user or Temp folder | **Reported only**, unticked: not proven to be Matcha |
| Unsigned programs started by a proven Matcha program from a user folder | Stopped and deleted |
| Exodus wallet app (`%LOCALAPPDATA%\exodus\app-*\resources\app.asar`) patched by Matcha | Infected `app.asar` is renamed to `app.asar.matcha-infected` (wallet data is not touched), so the trojaned Exodus can't run. Reinstall Exodus from its official site. Your funds should still be moved to a new wallet. |
| Windows Defender exclusions for Matcha's folders or files, and extension exclusions such as `.exe` | Removed |
| Very broad Defender exclusions (a whole drive, `C:\Users`, your Downloads) | **Reported only**, unticked |
| Windows Firewall | **Optional** (checkbox, on by default): adds one outbound block rule named `Matcha Remover - block Matcha servers` for the IPs below |
| Report | Written to your Desktop only when you click **Save report** |

Files that are locked are scheduled for deletion at the next restart; that's
why the tool may ask you to restart.

**Re-packed builds.** The second Matcha build (`loader.zip`) is packed with a
VMProtect-style protector and may be rebuilt for every download, which changes
its SHA-256. Matcha Remover also reads the file header (without running it) and
flags a file only when all three match: the same protector layout, the same
import fingerprint as a known Matcha file, and no valid signature. Other
programs packed with the same protector (many games and anti-cheats) do not
match the import fingerprint and are left alone.

**"Scan not finished".** If the scan was not run as administrator, a check
failed, or a folder had too many files to check completely, the result is
**Scan not finished**, never "clean".

**Known limits.** `.rar` and `.7z` archives can't be opened (the archive itself
is still recognised by its SHA-256). A kernel driver that was loaded and then
deleted leaves no file to find; if you ran `map.exe`, reinstalling Windows is
the only way to be sure.

To remove the firewall rule later (admin PowerShell):

```powershell
netsh advfirewall firewall delete rule name="Matcha Remover - block Matcha servers"
```

### What it will never touch

- The **real** Microsoft Edge WebView2 in `C:\Program Files (x86)\Microsoft\EdgeWebView`
- Anything in `C:\Windows` / `System32`, including the real Notepad
- Roblox, Discord, your games, your browsers, or your saved passwords
  (it doesn't delete them, and it doesn't read or send them)
- Your documents, pictures and other personal files
- The internet: Matcha Remover never connects anywhere and has no telemetry

### Building from source

PyInstaller can't cross-compile, so build on Windows with Python 3.12:

```powershell
git clone https://github.com/martijas/matcha-remover
cd matcha-remover
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt pyinstaller pytest pillow
python -m pytest
pyinstaller matcha_remover.spec --noconfirm --clean
# -> dist\MatchaRemover.exe
```

Run the window from source without building: `python -m matcha_remover`
(open the terminal as administrator for a full scan).

The spec builds a single-file, windowed exe that requests admin via UAC,
embeds honest version info (`CompanyName: Matcha Remover contributors`,
never Microsoft), draws its icon with Pillow at build time, and disables UPX
(UPX causes antivirus false positives). Official releases are built by
[GitHub Actions](.github/workflows/build.yml) on `windows-latest`, which also
runs the tests and publishes `SHA256SUMS.txt`.

### Technical indicators

<details>
<summary><b>Hashes, paths, persistence and network indicators</b> (click to expand)</summary>

All values live in [`matcha_remover/indicators.py`](matcha_remover/indicators.py).

**SHA-256 hashes**

| SHA-256 | File |
|---|---|
| `208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596` | `loader.exe`: Matcha dropper + stealer agent |
| `ec53baa8000c1867c5f567c286a550a2833f6aeccd41f9cb98650d72eba049d7` | `Matcha External.zip`: the download containing `loader.exe` |
| `a3daa065e9bf9b24d89a4bcf6d56b128c9e0b7f64f03edd3b5216d85b573fcb9` | `GameDVR.exe`: stealer / remote-control agent |
| `e2fb7715cbd0eb7f1980f6ff62ed8e33e025c5481f432cf3f2990912ace69fef` | `msedgewebview2.exe`: fake WebView wrapping the XMRig miner |
| `2fb299f6d50146d09d403045481e5244668b18fee6f13f477a817bcad33c9aae` | `loader.zip`: second build |
| `3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b` | `loader\loader\loader.exe` (second build) |
| `fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf` | `loader\loader\app.exe` (second build) |
| `41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520` | `loader\loader\usermode\app.exe` (second build) |
| `87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11` | `loader\loader\map.exe` (second build, requires admin; likely loads a kernel driver) |

**Import fingerprints of the second build** (MD5 of the ordered import list as `dll.function`, lower case, ordinals written as `ordN`; computed by `matcha_remover/pe.py`, close to but not always equal to pefile's imphash; used together with the protector layout and the missing signature)

| Fingerprint | File |
|---|---|
| `db06c467dce77a6c99fdd8865db066bf` | `loader.exe` |
| `d74936154e42598b5df7366d09a38d99` | `app.exe`, `usermode\app.exe` |
| `6a45b0d1ff89b82dde02e7a56603d1fe` | `map.exe` |

**Paths** (relative to `%LOCALAPPDATA%`)

| Path | Purpose |
|---|---|
| `Microsoft\GameDVR\` | Agent folder: `GameDVR.exe`, `.bootstrap.log`, `.loader_install`, `.cards_clk`, `.c2_registry`, `ap.log`, `dvr-config.js` |
| `Microsoft\EdgeWebView\Application\133.0.3065.92\` | Miner folder: hidden, unsigned `msedgewebview2.exe` + `manifest.json` |
| `Microsoft\`, `Microsoft\WindowsApps\`, `Temp\` | Other drop names: `GameDVR.upd.exe`, `TokenBroker.exe`, `taskhostw.exe`, `taskhostw.upd.exe`, `wuauclt.exe`, `XMUpd.exe` (+ `.part` variants) |
| `exodus\app-*\resources\app.asar` | Exodus wallet patched by Matcha (contains `dvr-config.js`) |

The loader and agent carry fake version info (`OriginalFilename: taskhostw.exe`,
`FileDescription: Host Process for Windows Tasks`) while living outside System32
and being unsigned. The agent holds the mutex `Local\TaskHostWindow`.

**Persistence**

| Type | Name | Starts |
|---|---|---|
| Scheduled task | `MicrosoftEdgeWebViewUpdate` | miner, at logon |
| Scheduled task | `MicrosoftEdgeWebViewUpdateElevated` | miner, highest privileges |
| Scheduled task | `MicrosoftEdgeWebViewUpdateMaintenance` | miner, every 2 hours |
| Scheduled task | `WindowsUpdateTask` | miner, highest privileges |
| Scheduled task | `Host Process for Windows Tasks` | `GameDVR.exe` agent, highest privileges |
| HKCU Run value | `MicrosoftEdgeWebView` | miner |
| HKCU Run value | `Host Process for Windows Tasks` | Matcha (same name as the agent task) |

**Network**

| Indicator | Role |
|---|---|
| `2.58.56.185` (`ws://2.58.56.185:3000/ws`) | Command-and-control server for the agent |
| `104.243.43.115:443` | Monero mining pool endpoint the hijacked Notepad connected to |
| `pool.supportxmr.com` | Configured Monero (XMR) pool |
| `rvn.2miners.com` | Configured Ravencoin (RVN) GPU pool |
| `0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b` (Base blockchain) | Smart contract used as a backup C2 address lookup. It can't be blocked by IP. |

**Hollowing targets:** the miner injects itself into `notepad.exe` or
`RuntimeBroker.exe`.

</details>

### The investigation

For how every indicator was found, the timeline and the proof, see the
[`evidence/`](evidence/) folder: the full [investigation report](evidence/REPORT.md),
an [evidence pack](evidence/evidence-pack.pdf) for abuse teams, the
[indicators](evidence/iocs.csv) as CSV, the decompiled strings of the loader, and a
static analysis of the second build. No malware samples are stored in this repository.

### Disclaimer

Matcha Remover is provided as-is, without warranty. It removes the Matcha
variants we know about. It is not a full antivirus; keep Windows Security
turned on. If in doubt, reinstall Windows.

## License

[MIT](LICENSE) © 2026 Matcha Remover contributors

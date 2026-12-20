# Matcha External (official paid download): hidden Monero miner, password stealer and backdoor

**Case:** the official, paid download of "Matcha External" (a paid Roblox "external" cheat: a separate program that draws an overlay over the game window instead of injecting into the client) → hidden XMR (Monero) miner + password/cookie stealer + remote-control backdoor
**Evidence date:** 19 December 2026 (all times local, UTC−08:00)
**Sample:** `loader.exe`, SHA-256 `208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596` (7,496,704 bytes)
**Sources:**
1. The forensic snapshot of the infected PC (process lists, network connections, scheduled tasks, file timestamps, logs).
2. Two earlier static reviews of the dropped files.
3. **A reverse-engineering pass on the `loader.exe` sample itself.** It decrypts the malware's hidden strings (see `first-build-loader/`).

**Provenance:** the analysed file is the **official, paid Matcha External download, the latest version** available on 19 December 2026. A paying customer received it from Matcha as `Matcha External.zip` through a gofile.io link. It is not a cracked or re-uploaded copy. *(Source: the purchaser's own account. Independently re-checked on 2026-12-20: a fresh download through the `/download` command of Matcha's official Discord app is byte-for-byte identical, zip and `loader.exe`. See [provenance/PROVENANCE.md](provenance/PROVENANCE.md).)* Everything this report finds in `loader.exe` therefore shipped in Matcha's own release.

**Privacy:** the victim's Windows username is replaced with `<user>`. Attacker IPs, domains, hashes and the blockchain address are kept on purpose: they are indicators of compromise (IOCs) that people need in order to check their own PCs.

---

## 1. Summary

1. A paying Matcha customer downloaded the latest official **"Matcha External.zip"**, delivered through **gofile.io**. Inside was one file, `loader.exe`.
2. When run, it shows a **fake "VCRUNTIME140.dll was not found" error**, so the user thinks the cheat is just broken. Meanwhile it has already installed itself.
3. It installs a **backdoor** disguised as Xbox Game Bar (`GameDVR.exe`) that connects to the attacker's server and lets them:
   **steal Roblox cookies, Discord tokens, browser passwords, saved credit cards, Riot/Valorant sessions and crypto wallets; take screenshots; browse and upload your files; run any command; and patch the Exodus wallet.**
4. It downloads a **Monero (XMR) miner** disguised as Microsoft Edge WebView and runs it **inside Notepad**. On the victim's PC, "Notepad" used about **3.5 CPU cores and 2.4 GB of RAM** while connected to a mining pool.
5. If its server is taken down, it can **look up a new server address from a smart contract on the Base blockchain**, a technique designed to survive takedowns.
6. Everything restarts on every boot through **6 fake "Microsoft" startup entries**.
7. A free, open-source **Matcha Remover** removes it (Section 12).

---

## 2. Glossary

| Term | Plain English |
|---|---|
| **Dropper / loader** | The first program you run. Its job is to install the real malware. |
| **RAT (Remote Access Trojan)** | A backdoor that lets a stranger control your PC from the internet. |
| **Info-stealer** | Malware that grabs passwords, cookies, cards and wallets and sends them to the attacker. |
| **C2 (command & control)** | The attacker's server that the malware phones home to and takes orders from. |
| **XMR / Monero** | A privacy cryptocurrency that can be mined on normal CPUs and is hard to trace, so malware loves it. |
| **XMRig** | Free, open-source Monero mining software. Malware bundles it to mine for the attacker using *your* electricity. |
| **Mining pool** | A server miners connect to. It pays out to the attacker's wallet. |
| **Process hollowing** | Start a normal program (Notepad), scoop out its insides in memory, and run malware inside the shell. Task Manager still says "Notepad". |
| **`.ROBLOSECURITY` cookie** | Roblox's login token. Whoever has it *is* you. No password or 2FA needed. |
| **Discord token** | Same idea for Discord: full account access. |
| **App-Bound Encryption (ABE)** | Chrome's 2024 protection for saved passwords and cookies ("v20"). This malware has code to break it. |
| **Persistence** | Tricks that make malware restart on every boot (scheduled tasks, Run keys). |
| **EtherHiding** | Hiding the C2 address in a blockchain smart contract, so it can't be taken down like a normal domain. |
| **SHA-256 hash** | A file's fingerprint. If two hashes match, the files are byte-for-byte identical. |
| **String obfuscation** | Encrypting the program's text, like file names and URLs, so antivirus and analysts can't just read it. |

---

## 3. How the Infection Happens (step by step)

```
 Matcha External.zip (gofile.io)
        │
        ▼
 loader.exe  ── "Host Process for Windows Tasks" (fake Microsoft version info, unsigned)
        │  1. relaunches itself with admin rights  ("relaunched elevated (dropper exit)")
        │  2. copies itself to  %LOCALAPPDATA%\Microsoft\GameDVR\GameDVR.exe
        │  3. creates startup tasks + Run key
        │  4. connects to C2  ws://2.58.56.185:3000/ws
        │  5. shows DECOY: "The code execution cannot proceed because VCRUNTIME140.dll was not found…"
        ▼
 GameDVR.exe  (the backdoor / stealer, runs at every logon with highest privileges)
        │  ├── steals: Roblox, Discord, browsers, cards, Riot, wallets, screenshots, files
        │  ├── takes remote commands (shell, file browser, upload, wallpaper, HTTP proxy…)
        │  └── downloads "miner-latest"  →  …\EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe
        ▼
 msedgewebview2.exe  (fake WebView, hidden, contains XMRig 6.26.0 + a GPU miner)
        │  injects into notepad.exe ("hollow target")
        ▼
 notepad.exe  ──►  104.243.43.115:443  (pool.supportxmr.com)  mining Monero for the attacker
```

---

## 4. Timeline on the Victim's PC

| Time | What happened | Evidence |
|---|---|---|
| **08:47:36** | **`Matcha External.zip` downloaded from `gofile.io` / `store10.gofile.io`.** Its only file is `loader.exe` (SHA-256 `208AC4FA…5596`). | `origin.txt`, `ZIP comparison.csv` |
| **08:47:48.577** | The loader creates its install log, `%LOCALAPPDATA%\Microsoft\GameDVR\.bootstrap.log`. | `bootstrap.txt`, `Installation timing.txt` |
| **08:47:48.643** | In **the same 100-nanosecond tick**, the `.loader_install` marker **and** the whole fake `EdgeWebView\Application\133.0.3065.92\` folder tree are created. | `Installation timing.txt` |
| **08:47:52.382** | **The miner (`msedgewebview2.exe`, 33 MB, hidden) is written**, 3.7 seconds later. | `Agent metadata.csv` |
| 08:48:12 | The same `loader.exe` is copied to the Desktop (identical SHA-256). The install log shows it was run **11 times** in total (2 from Downloads, 9 from the Desktop), probably because the "cheat" kept "failing" with the fake error. | `origin.txt`, `bootstrap.txt` |
| 08:58:58 | The stealer writes `.cards_clk`, a marker from its **credit-card collection** routine. | `Agent metadata.csv` + decoded string `.cards_clk` |
| 09:07:36 | User logs on. The scheduled tasks launch the miner and the backdoor. | `persistence.txt` |
| 09:27:52 | **The backdoor updates itself** (new `GameDVR.exe`, different hash) and starts as PID 14444. | `Agent metadata.csv` |
| **14:24:43** | **`Notepad.exe` (PID 2820) starts with nobody opening it and, 1 second later, connects to `104.243.43.115:443`, a Monero mining pool.** | `followup.txt`, `trace.txt` |
| 14:28–14:37 | "Notepad" uses about **3.5 CPU cores and 2.4 GB of RAM** in every sample. `GameDVR.exe` holds an open connection to **`2.58.56.185:3000`** (the C2). | `host.txt`, `Connection samples.csv` |

---

## 5. Inside `loader.exe` (reverse engineering)

### 5.1 First look

| Property | Value | What it means |
|---|---|---|
| Size | 7,496,704 bytes, 64-bit Windows GUI | No console window, runs silently |
| Compiled | 19 Nov 2026 14:05 UTC | About one month before this infection |
| Version info | `CompanyName: Microsoft Corporation`, `OriginalFilename: taskhostw.exe`, `FileDescription: Host Process for Windows Tasks` | **Pretends to be a Windows system file** |
| Digital signature | **None** | Real Microsoft files are always signed |
| Built with | MSVC C++ with statically linked OpenSSL, SQLite and an HTTP/WebSocket client | SQLite is there to read browser password and cookie databases |

### 5.2 Suspicious Windows functions it imports

| Imported function(s) | Used for |
|---|---|
| `CryptUnprotectData` | Decrypting saved browser passwords and cookies (Windows DPAPI) |
| `NCryptOpenStorageProvider`, `NCryptOpenKey`, `NCryptDecrypt` + string **`Google Chromekey1`** + `Microsoft Software Key Storage Provider` | Unwrapping **Chrome's App-Bound Encryption key** |
| `OpenProcessToken`, `DuplicateTokenEx`, `SetThreadToken`, `AdjustTokenPrivileges` + string **`SeDebugPrivilege`** | Stealing a SYSTEM-level token, needed to break Chrome's App-Bound Encryption |
| `BCryptDecrypt` + `ChainingModeGCM` | AES-GCM decryption of the actual password and cookie values |
| `BitBlt`, `CreateCompatibleBitmap`, `GetCursorInfo`, `DrawIconEx`, `GdipSaveImageToStream` | **Taking screenshots** (including the mouse cursor) and compressing them to images |
| `CreateToolhelp32Snapshot`, `Process32FirstW/NextW`, `TerminateProcess` | Finding and **killing your browsers** so their databases unlock (`killBrowsers` command) |
| `ShellExecuteExW`, `CreateProcessA`, `CreatePipe` | Running commands and reading their output (remote shell) |
| `RegSetValueExA` | Writing the Run-key autostart |
| `WSASocket`, `connect`, `getaddrinfo` … | Networking to the C2 |

### 5.3 The hidden strings (decrypted)

The malware **encrypts all its important text**. Each string is stored as 64-bit numbers inside the code and XOR-decoded only at the moment it's needed, so a normal "strings" search shows nothing incriminating. We wrote a small disassembler-based decoder (`first-build-loader/tools/`) that pairs those numbers back up. It recovered the following, with addresses (RVAs) so anyone can verify them:

**Command & control**
| RVA | Decrypted string |
|---|---|
| `0x10cffa` | `ws://2.58.56.185:3000/ws` (main C2, WebSocket) |
| `0x1305a7` | `http://2.58.56.185:3000/` (C2 HTTP, used for downloads) |
| `0x12d844` | `.c2_registry` (cached C2 address file in the GameDVR folder) |
| `0x12deff` | `Mk7#xbytC2v1k` (looks like a key used for the C2 registry) |
| `0x131877` | **`0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b`** (a smart-contract address) |
| `0x1327b5` | `https://mainnet.base.org` + a second provider ending in `…tapi.io` (Base blockchain RPC) |
| `0x12e41d` | `jsonrpc`, `result`, `application/json` (talks JSON-RPC to the blockchain) |
| `0x17f138` | `https://ipwho.is` (looks up your IP address and location) |
| `0x1a6129` | `computerId`, `username` (identifies the victim to the C2) |

> **Blockchain backup C2 (EtherHiding):** the contract address, Base RPC URLs, `jsonrpc`/`result` handling and the `.c2_registry` cache all sit in the C2-connection code. The most likely reading: if `2.58.56.185` goes down, the malware reads the **current C2 address from that smart contract**. A domain or VPS can be taken down; a blockchain record can't. *(The fallback role is an inference from code structure. On 2026-12-20 we read the contract on the public chain: it was created on 2026-11-07, updated once, and still stores `2.58.56.185:3000`, XOR-obfuscated with the loader's own string `Mk7#xbytC2v1k`. See [blockchain/BASE-CONTRACT.md](blockchain/BASE-CONTRACT.md).)*

**Remote-control commands the attacker can send** (`replyId` / `requestId` protocol)
| Command / response | What it lets the attacker do |
|---|---|
| `ping` / `pong` | Check the victim is online |
| `ip_response` | Get your IP and location |
| `screenshot_response`, `images` | **See your screen** |
| `browser_data_response`, `passwords`, `cookies`, `cards` | Dump browser data |
| `discord_token_response`, `tokens` | Steal Discord accounts |
| `roblox_cookie` (`force`) | Steal the Roblox session, even forcing a fresh grab |
| `killBrowsers` | Close your browsers so their files can be copied |
| `file_explorer_response`, `isDirectory`, `size`, `lastModified`, `file_upload_start`, `file_upload_end` | **Browse every folder on your PC and upload any file** |
| `__CMD_DONE__`, `cmd.exe /c` | **Run any command** (full remote shell) |
| `request`, `method`, `url`, `headers`, `body`, `"Exception during local fetch"` | Send web requests *from your PC* (use your IP as a proxy) |
| `wallpaper_response`, `Control Panel\Desktop` / `Wallpaper` | Change your wallpaper (trolling / ransom-style messages) |
| `GameDVR.upd.exe`, `taskhostw.upd.exe`, `--post-update` | Update itself to a new version (this happened at 09:27 on the victim PC) |
| `watcher-latest`, `--from-watcher` | Download a "watcher" that restarts the backdoor if it's killed |
| `--bypass-vm-hard`, `BYPASS_VM_HARD` | A switch for its virtual-machine detection (it tries to avoid running in analysis sandboxes) |

**What it steals**
| Target | Decrypted evidence |
|---|---|
| **Roblox** | `RobloxCookies.dat`, `LocalStorage`, `CookiesData`, a regex for `.ROBLOSECURITY\s+([^;]+)`, `"Failed to extract cookie value"`, `roblox_cookie` |
| **Discord** | `discord`, `discordcanary`, LevelDB scanning (`Local Storage\leveldb`, `.ldb`, `.log`), token regex **`[A-Za-z0-9_-]{18,28}\.[\w-]{6}\.[\w-]{27,110}`**, encrypted-token prefix **`dQw4w9WgXcQ:`**, and Discord inside browsers (`https+++discord.com`) |
| **Chromium browsers** | `chrome.exe`, `msedge.exe`, `brave.exe`, `opera.exe`; `Google\Chrome\User Data`, `Default`, `Profile`, `Login Data`, `Web Data`, `Cookies`, `Network`, `Local State`, the `os_crypt` → `encrypted_key` and (app-bound) `…d_encrypted_key` fields, plus `"Can't decrypt V20 browser data without administrative privileges"` |
| **Saved passwords** (SQL, reconstructed from decrypted fragments) | `SELECT origin_url, username_value, password_value, times_used, date_created, date_last_used, date_password_modified FROM logins` |
| **Credit cards** (SQL, reconstructed from decrypted fragments) | `SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted, … FROM credit_cards` and `… FROM local_stored_cvc WHERE value_encrypted IS NOT NULL` (**saved CVCs too**) |
| **Cookies** (SQL, reconstructed from decrypted fragments) | `SELECT host_key, name, path, encrypted_value, expires_utc FROM cookies` |
| **Chrome v20 (App-Bound) keys** | Three hard-coded base64 keys: `sxxuJBrI…R4c=` (= AES key `B31C6E24…4787`), `6Y831/Th…lmA=` (= ChaCha20 key `E98F37D7…9660`), `zPihzsVm…I5A=` (= XOR key `CCF8A1CE…2390`). These are the publicly documented keys from Chrome's elevation service, used by stealers to decrypt Chrome's newest password and cookie protection. |
| **Firefox-based browsers** | `Firefox`, `Waterfox`, `zen`, `Profiles`, `logins.json`, `cookies.sqlite` |
| **Riot Games (Valorant / League)** | `Riot Client`, `Riot Games`, `…PrivateSettings.yaml` (Riot's saved-login file), `lockfile`, `://127.0.0.1:`, `/entitlements/v1/token`, `riot_cookies`, `sid in c[ookies]` (steals the saved session **and** asks the running Riot client for live tokens) |
| **Exodus crypto wallet** | `exodus_patch`, ASAR unpacking (`"Failed to open ASAR file"`, `"Invalid ASAR header size field"`), `dvr-config.js`, `__PARAM_`, `original-latest`. It **modifies the Exodus app itself** so the next time you unlock your wallet, your password or seed goes to the attacker. |
| **Other wallets / files** | `wallet_extensions`, `wallet.dat`, `file_grabs`, `app_grabs` (from the earlier GameDVR review) |

**Installation & persistence**
| Decrypted string | Meaning |
|---|---|
| `AppMain: relaunched elevated (dropper exit)` | Asks for admin and restarts itself |
| `setupPersistence: installer path=` / `agent already at persist path` | Copies itself into AppData |
| `GameDVR.exe`, `GameDVR.upd.exe`, `.loader_install` | The backdoor's disguise and files |
| `TokenBroker.exe`, `wuauclt.exe` + `WindowsApps`, `taskhostw.exe` | **More fake Windows names** it can use |
| `Local\TaskHostWindow` + `"duplicate agent (mutex held)"` | Makes sure only one copy runs |
| `edge-webview2-runtime`, **`miner-latest`**, `msedgewebview2.exe.part` | **Downloads the miner** from the C2 |
| `{"name":"Microsoft Edge WebView2 Runtime","version":"133.0.3065.92","installed":true}` | The fake manifest it writes next to the miner |
| `Software\Microsoft\Windows\CurrentVersion\Run` + `MicrosoftEdgeWebView` / `Host Process for Windows Tasks` | Run-key autostart |
| `/create /tn "MicrosoftEdgeWebViewUpdate…" /tr "…" /sc onlogon /rl highest /f >nul 2>&1` | Scheduled task, **highest privileges**, at every logon |
| `/sc hourly /mo 2 /rl limited /f` | A second task that restarts it **every 2 hours** |
| `The code execution cannot proceed because VCRUNTIME140.dll was not found. Reinstalling the program may fix this problem.` + `setupPersistence: installer exit after decoy` | **The fake error message (decoy)**. It copies the real Windows error word for word. |

> **Note:** the "VCRUNTIME140.dll was not found" popup is how this malware tricks people. It looks like the cheat is just missing a common Windows file, so the user gives up or retries, but by then the backdoor and miner are already installed. **If a cheat shows this error, assume you're infected.**

---

## 6. The Miner

### 6.1 Where it hides
```
%LOCALAPPDATA%\Microsoft\EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe
SHA-256  E2FB7715CBD0EB7F1980F6FF62ED8E33E025C5481F432CF3F2990912ACE69FEF
33,140,224 bytes · Hidden · NotContentIndexed · Unsigned
```
The real WebView2 lives in `C:\Program Files (x86)\Microsoft\EdgeWebView\` and is signed by Microsoft (version 159.x on this PC). The fake one sits in **your user folder**, uses an **old version number (133.x)**, has **no signature**, and is **hidden** from Explorer and Windows Search.

### 6.2 Two miners in one file
| Embedded program | Identifies itself as |
|---|---|
| Resource #101 (6.5 MB) | **XMRig 6.26.0**: RandomX, `stratum+tcp://` (CPU, Monero) |
| Resource #102 (25 MB) | **"Gamma Rig, Pearl (PRL) GPU miner"**: CUDA/NVIDIA, `stratum+ssl://` (graphics card) |

### 6.3 Its settings (decoded from file offset 1,390,720)
```json
{
  "enable_cpu": 1, "enable_gpu": 0,
  "cpu_config": { "mining_url": "pool.supportxmr.com:443", "use_ssl": 1,
                  "wallet": "[redacted]", "idle_usage": 75, "non_idle_usage": 25 },
  "gpu_config": { "algo": "kawpow", "mining_url": "rvn.2miners.com:6060", "wallet": "[redacted]" },
  "watched_processes": ["Taskmgr.exe","ProcessHacker.exe","procexp.exe","procexp64.exe",
                        "perfmon.exe","resmon.exe","procmon.exe","procmon64.exe","[redacted].exe",
                        "VALORANT-Win64-Shipping.exe","cs2.exe","javaw.exe","Minecraft.Windows.exe"]
}
```
- **75% of your CPU when you're away, 25% while you use the PC**, to stay unnoticed.
- **Hides from Task Manager.** When you open Task Manager, Process Hacker, Process Explorer or Resource Monitor, it backs off.
- **Backs off for games** (Valorant, CS2, Minecraft) so your FPS doesn't drop and give it away.
- Port 443 with SSL makes mining traffic look like normal HTTPS.
- Also contains `/api/miners/submit`, which looks like the miner reporting stats to the attacker's panel.

### 6.4 Hidden inside Notepad
The miner contains `notepad.exe` and the message **`[-] No hollow target executable found (notepad/RuntimeBroker/etc.)`**, so it looks for a harmless Windows program to hide in.

Caught live on the victim PC:

| | Hijacked "Notepad" (PID 2820) | Normal Notepad |
|---|---|---|
| Internet | `104.243.43.115:443` (mining pool), 4 of 4 samples | none |
| CPU | 58.73 CPU-seconds in 16.52 s = **~3.55 cores** | ~0 |
| RAM | **~2.4 GB** | ~20 MB |

The miner contains `RANDOMX_DATASET_BASE_SIZE 2147483648` (2 GiB). Monero's RandomX algorithm needs a ~2 GB dataset in RAM, which is exactly why "Notepad" used 2.4 GB. Security firm Huntress independently lists `104.243.43.115:443` as a mining pool ([source](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)).

---

## 7. Persistence (how it survives a reboot)

| Type | Name (made to look like Microsoft) | Starts | Privileges |
|---|---|---|---|
| Scheduled task | `Host Process for Windows Tasks` | **GameDVR.exe** (backdoor) | **Highest** |
| Scheduled task | `MicrosoftEdgeWebViewUpdate` | miner | Limited |
| Scheduled task | `MicrosoftEdgeWebViewUpdateElevated` | miner | **Highest** |
| Scheduled task | `MicrosoftEdgeWebViewUpdateMaintenance` | miner, **every 2 hours** | Limited |
| Scheduled task | `WindowsUpdateTask` | miner | **Highest** |
| Registry Run key | `HKCU\…\Run\MicrosoftEdgeWebView` | miner | user |

There are six autostarts plus a "watcher" that restarts the backdoor, so deleting one file doesn't remove it. That's why we built a dedicated remover.

---

## 8. Proof that Matcha's download did it

| # | Evidence | Strength |
|---|---|---|
| 1 | The sample's SHA-256 matches the file inside `Matcha External.zip` and the `loader.exe` on the victim's Desktop. | Exact file identity |
| 2 | The malware's own log says `installer path=…\Downloads\Matcha External\loader.exe`. | Its own words |
| 3 | The loader's code contains **every piece of the miner's path** (`EdgeWebView`, `Application`, `133.0.3065.92`, `msedgewebview2.exe`), the fake manifest JSON, and `miner-latest`. | Code-level |
| 4 | The loader's code contains **every scheduled task and Run-key name** found on the PC, and the exact `schtasks` commands. | Code-level |
| 5 | The loader's code contains `ws://2.58.56.185:3000/ws`, and `GameDVR.exe` was live-connected to `2.58.56.185:3000`. | Code + live network |
| 6 | The `.loader_install` marker and the miner's folder were created **in the same 100-ns tick**, and the miner 3.7 s later. | Forensic timing |
| 7 | The loader's code contains the **exact fake VCRUNTIME140 error** and the `installer exit after decoy` log line. | Code-level |
| 8 | The download was Matcha's **official, paid, latest-version** release, not a third-party copy. A fresh download on 2026-12-20 through the **official Discord app's `/download` command** has the same SHA-256 for both the zip and `loader.exe`. The same message says "Close anti-virus" and "Open with Administrator" ([provenance/PROVENANCE.md](provenance/PROVENANCE.md)). | Purchaser's account + fresh download from the official channel |
| 9 | Public sandboxes (Recorded Future Triage, Hybrid Analysis) ran the **identical** `loader.exe` between 2026-11-20 and 2026-12-17 and recorded the same chain: the GameDVR backdoor, its self-update from `2.58.56.185:3000/latest-version`, the same miner hash, the Notepad injection and miner check-ins to `2.58.56.185:8090/api/miners/submit` ([third-party/CORROBORATION.md](third-party/CORROBORATION.md)). | Independent third parties |
| 10 | The Base contract named in the loader exists. It was created on 2026-11-07, updated once, and still stores `2.58.56.185:3000` (XOR-obfuscated with the loader's own string `Mk7#xbytC2v1k`) ([blockchain/BASE-CONTRACT.md](blockchain/BASE-CONTRACT.md)). | Public blockchain record |

---

## 9. What is proven, and what isn't

**Proven:** the sample is the loader from Matcha's official, paid Matcha External download (latest version on 19 December 2026). It contains the stealer, backdoor, miner-installer and persistence code described above. The miner and backdoor were installed and running on the victim's PC, connected to the pool and the C2.

**Not proven:**
- *Exactly what* was sent to the attacker. There was no network capture, but assume everything listed in Section 5.3 was taken.
- That the loader actually performed the blockchain lookup during this infection (there was no network capture). The contract itself was read on 2026-12-20: it exists and points to the same C2 (see [blockchain/BASE-CONTRACT.md](blockchain/BASE-CONTRACT.md)).
- *Who* Matcha's developers are by name. The malware shipped in Matcha's official release, but the wallet is redacted in the source data, and the IP and contract don't name a person.
- Every hidden string. Some are XORed with keys loaded from memory and were only partly recovered (e.g. the second Base RPC host ending in `…tapi.io`).
- Nothing was executed and no attacker server was contacted during this analysis.

**Independent corroboration (added 2026-12-20).** Full table with links: [third-party/CORROBORATION.md](third-party/CORROBORATION.md).
- Public sandboxes reproduced the behaviour of this exact `loader.exe` weeks before this infection (see row 9 above). They also show it drops `TokenBroker.exe` (Run value "Windows Token Broker Service") and that port 8090 on the C2 host is the miner's reporting endpoint.
- After installing the malware, the loader writes and starts `%TEMP%\MSVCRuntime\loader.exe`, which is the second build's `loader.exe` (`3ad44d0b…`). The second-build files (a VMProtect-packed loader, an overlay program and `map.exe`, which loads a kernel driver) were publicly seen from April–May 2026. On their own, sandboxes saw them do no stealing, mining or C2 contact. The most likely reading is that they are the cheat itself, started by the malicious loader. That is an inference.
- In fairness: one public sandbox copy (2026-12-10) has the identical malicious loader inside an archive under the name `Xeno.exe`, another Roblox executor. Fake "Matcha External" copies spreading other malware also exist. The finding in this report rests on Matcha's own official channel, which on 2026-12-20 still served this exact file (see [provenance/PROVENANCE.md](provenance/PROVENANCE.md)), not on those copies.
- `104.243.43.115` is a long-running public SupportXMR pool node used by many miners, not attacker-owned infrastructure. `2.58.56.185` has no public abuse listing yet.

---

## 10. Indicators of Compromise (IOCs)

**SHA-256**
```
208AC4FA617877D45AC7FEFB6C50DE269F9FA3B463023274EC28ACD58BF15596  loader.exe (Matcha External)
EC53BAA8000C1867C5F567C286A550A2833F6AECCD41F9CB98650D72EBA049D7  Matcha External.zip
A3DAA065E9BF9B24D89A4BCF6D56B128C9E0B7F64F03EDD3B5216D85B573FCB9  GameDVR.exe (updated agent)
E2FB7715CBD0EB7F1980F6FF62ED8E33E025C5481F432CF3F2990912ACE69FEF  msedgewebview2.exe (miner)
```
**Network**
```
ws://2.58.56.185:3000/ws        C2 (WebSocket)
http://2.58.56.185:3000/        C2 (HTTP / downloads)
2.58.56.185:8090                miner reporting endpoint (/api/miners/submit)
http://2.58.56.185:3000/latest-version   agent self-update download
104.243.43.115:443              Monero pool endpoint (hijacked Notepad)
pool.supportxmr.com:443         configured XMR pool
rvn.2miners.com:6060            configured RVN pool (GPU, off)
https://ipwho.is                victim IP geolocation
https://mainnet.base.org        Base blockchain RPC (backup C2 lookup)
0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b   Base smart contract (backup C2; stores 2.58.56.185:3000)
0x1F8F858933C39DC1557aF92C11c860B31c6279ca   contract deployer / owner
gofile.io / store10.gofile.io   distribution
```
**Files** (under `%LOCALAPPDATA%`)
```
Microsoft\GameDVR\GameDVR.exe  ·  GameDVR.upd.exe  ·  GameDVR.upd.part
Microsoft\GameDVR\.bootstrap.log  ·  .loader_install  ·  .cards_clk  ·  .c2_registry
Microsoft\EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe  (hidden)
Microsoft\EdgeWebView\Application\133.0.3065.92\manifest.json      (hidden)
also used as names: TokenBroker.exe, wuauclt.exe, taskhostw.exe, taskhostw.upd.exe, XMUpd.exe
exodus\app-*\resources\app.asar   (patched; contains dvr-config.js)
```
**Persistence**
```
Run value "Windows Token Broker Service" (TokenBroker.exe), seen in public sandboxes
%TEMP%\MSVCRuntime\loader.exe   (second build, started by the loader)
Tasks: "Host Process for Windows Tasks", MicrosoftEdgeWebViewUpdate, …Elevated, …Maintenance, WindowsUpdateTask
HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeWebView
Mutex: Local\TaskHostWindow
```

---

## 11. If You Ran Matcha: What to Do

1. **Run Matcha Remover** (below), or disconnect from the internet if you can't yet.
2. From a **different, clean device** (phone, another PC):
   - **Email first:** change the password and turn on 2FA. Email is the key to everything else.
   - **Roblox:** Settings → Security → **"Log out of all other sessions"**, then change your password.
   - **Discord:** change your password (this resets your token) and log out all devices.
   - **Browsers:** change every password that was saved in Chrome, Edge, Brave, Opera or Firefox.
   - **Credit cards:** if a card was saved in the browser, **tell your bank now** so it can be frozen or replaced (the CVC may have been stolen too).
   - **Crypto:** create a **new** wallet on a clean device and move your funds. If you use Exodus, reinstall it from exodus.com.
   - **Riot/Valorant:** change your password.
3. For 100% safety, **reinstall Windows**. The backdoor could run any command, so the attacker may have installed more things.

---

## 12. Matcha Remover (free & open source)

**Matcha Remover** is one `.exe`, no command line, three buttons. All the code is public on GitHub so anyone can check exactly what it does.

**How to use it:** download `MatchaRemover.exe` from the GitHub Releases page → double-click → click **Yes** on the admin prompt → **Scan my PC** → **Remove everything** → restart → follow the "protect your accounts" steps it shows.

**What it does:**
- **Stops** the backdoor, the watcher, the miner, and any Notepad/RuntimeBroker that the miner has hijacked (only if it's connected to Matcha's servers).
- **Deletes** all 6 startup entries (each one is only removed if it points at Matcha's files).
- **Deletes** the `GameDVR` and fake `EdgeWebView 133.0.3065.92` folders and every Matcha file and download (`Matcha External.zip`, `loader.exe`), matched by hash.
- **Disables a trojaned Exodus wallet** by renaming the patched `app.asar` (your wallet data isn't deleted) and tells you to reinstall Exodus.
- **Removes** any Windows Defender exclusions that point at Matcha's files.
- **Blocks** Matcha's C2 and mining servers in Windows Firewall (optional, on by default).
- Saves a report to your Desktop and shows the account-safety checklist.

**What it never touches:** the real Microsoft Edge WebView2, anything in `C:\Windows` or `Program Files`, Roblox, your browsers, your files, or any task or registry entry that doesn't point at Matcha's files.

**For developers:** Python + Tkinter, built into a single `--uac-admin` executable with PyInstaller by GitHub Actions. Every indicator lives in one readable file (`matcha_remover/indicators.py`), and there are unit tests for the "never delete the wrong thing" rules. Source: this repository, https://github.com/martijas/matcha-remover

---


## Appendix A: Evidence map

Files marked *private bundle* are from the forensic snapshot of the victim's PC. They are not published because they contain the victim's personal data; abuse teams and researchers can request redacted copies.

| Claim | Where |
|---|---|
| Decrypted strings (all addresses) | `first-build-loader/decoded-strings-merged.txt`, `decoded-strings-clean.txt` |
| Imports, version info, sections | `first-build-loader/pe-header-and-imports.txt` |
| Decoder source (re-run it yourself) | `first-build-loader/tools/xorstr2.py`, `sweep.py`, `brute.py` |
| Sample hash | `first-build-loader/SHA256.txt` |
| Install log | private bundle → `bootstrap.txt` |
| Timestamps | private bundle → `Detailed review/Installation timing.txt`, `Agent metadata.csv` |
| Miner config & identity | private bundle → `miner-offsets.txt`, `Detailed review/Miner identities.csv` |
| Notepad CPU and pool connection | private bundle → `host.txt`, `trace.txt`, `Detailed review/Connection samples.csv` |
| Scheduled tasks / Run key | private bundle → `persistence.txt`, `trace.txt` |
| Agent (GameDVR) indicators | private bundle → `Reverse engineering update/Agent indicators.csv` |
| Screenshots | private bundle → `Visual evidence/*.png` |

## Appendix B: How the hidden strings were recovered

1. Disassembled `.text` with Capstone (static only; the sample was never run).
2. Collected every 64-bit immediate constant (`movabs reg, imm64` / `mov qword [rsp+x], imm`).
3. The compiler-generated obfuscation stores N encrypted qwords followed by N key qwords and XORs them pairwise at runtime. Pairing them back (e.g. `0x7cc4fffd0958f9f5 ^ 0x1985cac54f1b81c5` → `0xCF85Ae`) and keeping printable results gives the plain text.
4. Results were cross-checked against the infected PC: the decoded C2 IP, task names, file names and log lines all match what was observed live. That's how we know the decoding is correct.

## Appendix C: What about Potassium?

Potassium (a different Roblox executor) was installed on the same PC the same morning, so it was checked too. **No link to the miner or stealer was found:** no Matcha, miner, pool, wallet, C2 or stealer strings in its files (including its XOR-masked DLL, key `c4912e7d`), and only local network activity. The infection files appeared seconds after the Matcha loader ran.

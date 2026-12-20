# Independent corroboration of the Matcha External malware report

Checked 2026-12-20. These are public third-party pages about the report's indicators, mostly sandboxes, threat-intel pages and vendor posts. Every page listed below was opened and read. Nothing was downloaded or uploaded. No malware host (2.58.56.185, 104.243.43.115) was contacted.

Match strength:
- **Same hash**: the page shows a file with the same SHA-256 as the report.
- **Same infra**: the page shows the same IP, port, URL or contract.
- **Same behaviour**: similar technique only. No shared file or host.

Dates are as shown on each page. Triage shows submission times without a time zone.

## 1. Sources

| # | Indicator | Source | Date | What it says | Match | URL |
|---|---|---|---|---|---|---|
| 1 | loader.exe `208ac4fa…15596` | Recorded Future Triage, sample 261217-fep47afv3q (`loader.exe`) | 2026-12-17 04:47 | Score 10/10, family **xmrig**. Process tree: `loader.exe` creates task "Host Process for Windows Tasks" → `…\Local\Microsoft\GameDVR\GameDVR.exe` (onlogon, highest) and starts it. `GameDVR.exe` downloads `http://2.58.56.185:3000/latest-version` with certutil/curl → `GameDVR.upd.exe`, then runs `GameDVR.exe --post-update`. Tasks `MicrosoftEdgeWebViewUpdate`, `…Maintenance` (hourly /mo 2), `…Elevated`. Run key `MicrosoftEdgeWebView` → `…\EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe`. `msedgewebview2.exe` starts `notepad.exe --encargs <hex>` (injected, thread context set) and makes 12 curl POSTs to `http://2.58.56.185:8090/api/miners/submit`. Dropped `msedgewebview2.exe.part` has SHA-256 **`e2fb7715…69fef`** (the report's miner). Also drops `Temp\MSVCRuntime\loader.exe` = **`3ad44d0b…940b`** (see §2). Signature "Reads user/profile data of web browsers". | Same hash + same infra + same behaviour | https://tria.ge/261217-fep47afv3q/behavioral1 |
| 2 | loader.exe `208ac4fa…15596` | Triage, sample 261203-p3eg2aet6y (`loader.exe`) | 2026-12-03 12:50 | Same chain as #1: GameDVR.exe, TokenBroker.exe, the three EdgeWebView tasks, Run key, miner `e2fb7715…` in the fake EdgeWebView folder, notepad `--encargs` ×2, POSTs to `2.58.56.185:8090/api/miners/submit`, and `Temp\MSVCRuntime\loader.exe` = `3ad44d0b…940b`. Also lists `GameDVR\.bootstrap.log`. | Same hash + same infra + same behaviour | https://tria.ge/261203-p3eg2aet6y/behavioral1 |
| 3 | loader.exe `208ac4fa…15596` | Triage sample search | 2026-11-22 → 2026-12-17 | Five public reports, all scored 10/10 and tagged xmrig/miner/persistence. Earliest: 261122-ny6kaagz6q (filename from a malware feed, date 2026-11-21). Signatures include "XMRig Miner payload", "Downloads MZ/PE file", "Adds Run key". | Same hash | https://tria.ge/s?q=sha256%3A208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596 · https://tria.ge/261122-ny6kaagz6q |
| 4 | loader.exe `208ac4fa…15596` | Triage, sample 261210-xny7wsa18j | 2026-12-10 19:00 | Archive `2e4086fb…77f4` (3.0 MB) contains the **identical binary named `Xeno.exe`** (MD5 `83630210c7549962c4748fc1dc67e795`). Same GameDVR/EdgeWebView tasks, Run key and `2.58.56.185:8090/api/miners/submit` POSTs. | Same hash + same infra | https://tria.ge/261210-xny7wsa18j/behavioral1 |
| 5 | loader.exe `208ac4fa…15596` | Hybrid Analysis | first seen 2026-11-20 23:08 UTC | "Malicious", threat score 100/100, 3/25 AV engines, CrowdStrike `win/malicious_confidence_70%`. | Same hash | https://www.hybrid-analysis.com/sample/208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596 |
| 6 | Miner `e2fb7715…69fef` | Triage, sample 261123-knpx1adv9w (feed filename, MD5 `bf20a8c2…`) | 2026-11-23 08:45 | 10/10, family **xmrig**. Run alone, it starts two `notepad.exe --encargs …` processes (injected; they request SeLockMemoryPrivilege) and POSTs JSON to `http://2.58.56.185:8090/api/miners/submit`. Signatures include parent-PID spoofing and "Detects executables referencing many IR and analysis tools". | Same hash + same infra | https://tria.ge/261123-knpx1adv9w/behavioral1 |
| 7 | Miner `e2fb7715…69fef` | Hybrid Analysis | first seen 2026-11-21 14:02 UTC | "Malicious", 100/100, 10/25 engines, CrowdStrike `malicious_confidence_100%`. `www.xmrig.com` string in the binary. | Same hash | https://www.hybrid-analysis.com/sample/e2fb7715cbd0eb7f1980f6ff62ed8e33e025c5481f432cf3f2990912ace69fef |
| 8 | GameDVR.exe `a3daa065…fcb9` | Hybrid Analysis | first seen 2026-12-19 13:19 UTC | "Malicious", 100/100, 5/25 engines, CrowdStrike `malicious_confidence_90%`. Submitter unknown. Triage has no report for this hash. | Same hash | https://www.hybrid-analysis.com/sample/a3daa065e9bf9b24d89a4bcf6d56b128c9e0b7f64f03edd3b5216d85b573fcb9 |
| 9 | Contract `0xCF85AeE0…466b` | Basescan (Base explorer) | created 2026-11-07 09:35:40 UTC | Unverified contract. One call, `setEndpoint(string)`, at 2026-11-07 09:39:53 UTC (tx `0x5038f6dd…f2bf`). It stores `7f45021b56574f5a720a430b587d5b07`. XORed with the loader string `Mk7#xbytC2v1k`, that value is **`2.58.56.185:3000`**. The deployer `0x1F8F8589…79ca` has 3 transactions: funding, creation and this call. Full on-chain analysis: [`../blockchain/BASE-CONTRACT.md`](../blockchain/BASE-CONTRACT.md). | Same infra (public record) | https://basescan.org/address/0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b · https://basescan.org/tx/0x5038f6dd572d368ab48e43875d33a4d5ef7bb39eb1c58e0ca4067284e363f2bf |
| 10 | C2 IP 2.58.56.185 | SANS ISC; ipinfo.io; AlienVault OTX | 2026-12-20 | AS210558, 1337 Services GmbH. Reverse DNS `2.58.56.185.powered.by.rdp.sh`, a rented VPS ("Hosting: detected"). Geolocation differs by source (NL/DE/FR). ISC: no reports, no feeds. OTX: 0 pulses. So the IP has **no public abuse listing** yet. | Same infra (reputation only) | https://isc.sans.edu/ipinfo/2.58.56.185 · https://ipinfo.io/2.58.56.185 · https://otx.alienvault.com/api/v1/indicators/IPv4/2.58.56.185/general |
| 11 | Pool IP 104.243.43.115:443 | Huntress, "Exploitation of NemesIIS (CVE-2026-142748)…" (last updated 2026-12-15) | 2026-12 | IoC table row: "`104.243.43.115:443` \| Private pool for cryptominer". This was in an **unrelated** IIS-exploitation campaign. | Same IP, different campaign | https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet |
| 12 | Pool IP 104.243.43.115 | SANS ISC | 2026-12-20 | AS23470 ReliableSite.Net. Threat feed **"MinerPool"**, first seen 2022-09-01, last seen 2026-12-20. Linked from xmrig-tagged articles. This is a long-lived public pool node used by many miners, not infrastructure owned by the Matcha attacker. | Same IP (pool role) | https://isc.sans.edu/ipinfo/104.243.43.115 |
| 13 | "Matcha External" name | Cybersecuritynews on McAfee Labs' "Marsalek" stealer (2026-11-05) | 2026-11-05 | McAfee saw "fake versions of Roblox script executors such as … Matcha External". The listed distribution URLs are a GitHub repo `hxxps://github[.]com/shreddfv/Matcha-External/…`. The malware is a different stealer family. It does not mention GameDVR, a miner or 2.58.56.185. | Name only (different malware) | https://cybersecuritynews.com/hackers-hide-marsalek-malware/ |
| 14 | GameDVR folder, Exodus patching, ipwho.is | Bitdefender Labs, "Fake Xeno Roblox Cheats Deliver Powerful Java Stealer…" (2026-08-03) | 2026-08-03 | Fake Xeno executor. Third stage is written to `%LOCALAPPDATA%\Microsoft\GameDVR`. A Java stealer/RAT that patches **Exodus**, uses `ipwho.is`, and persists via Run key "Display Calibration". C2 `solthere[.]net`. No IPs, no miner. | Same behaviour only (different, Java-based family) | https://www.bitdefender.com/en-us/blog/labs/fake-xeno-roblox-discord-executor |
| 15 | "Matcha External" site | matcha.com.de | 2026-12-20 | Claims to be "the only official Matcha External website". It says Matcha is **free** and tells users to add the folder to Defender exclusions. Because the real product is paid, this looks like a look-alike site. It does not describe the report's malware. | Context only | https://matcha.com.de/ |

Checked but not usable:
- MalwareBazaar, URLhaus and ThreatFox pages returned a bot check, and their APIs need an Auth-Key.
- AbuseIPDB returned HTTP 403 for both IPs.
- VirusTotal pages are JavaScript-only, and its API needs a key.
- ANY.RUN search needs a login.
- jamesbrine.com.au returned HTTP 410.
- No Reddit, forum or YouTube post was found that describes this specific malware.
- No web page contains the report's hashes, `.c2_registry`, `--from-watcher` or `miner-latest` as text.
- Triage has no reports for the zip `ec53baa8…`, GameDVR `a3daa065…` or the second-build archive `2fb299f6…`.

## 2. The second build (`loader.zip`)

**The first build installs and starts the second build.** In two public Triage runs of the first-build `loader.exe` (#1 and #2, on 2026-12-03 and 2026-12-17), the loader writes `%TEMP%\MSVCRuntime\loader.exe` and starts it as its own child process. That file is 14.2 MB, with SHA-256 `3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b`, which is exactly the second build's `loader.exe`. Triage also records that the parent "wrote to memory of" this child. So the two builds belong to one delivery chain, and this is confirmed by hash.

**The second-build files are older than the first build and widely shared.**
- Hybrid Analysis first saw the second-build `loader.exe` on **2026-05-13** and `map.exe` on **2026-04-24**.
- Triage holds about 43 public submissions of the same `loader.exe` from 2026-11-12 to 2026-12-15. Their names are `loader.exe`, `loader.rar`, `loader.zip` and `binaries.zip`.
- Two archive layouts match `STATIC-ANALYSIS.md`. One is `loader/app.exe`, `loader/loader.exe`, `loader/map.exe`, `loader/usermode/app.exe` (Triage 261116-ppldesht5v). The other is `binaries.zip`, which also contains `patch_loader.py` and `imgui.ini` (261113-15twaasv4l).
- `loader.exe` and `map.exe` have the same hashes as the report. The `app.exe` hashes differ between archives, so the overlay program is rebuilt often.

**What sandboxes saw the second-build files do on their own:**

| File | Result | Source |
|---|---|---|
| `loader.exe` `3ad44d0b…` | Triage 1/10: no signatures, no network, no child process. Hybrid Analysis: "Malicious" 50/100, 12/25 engines, CrowdStrike `malicious_confidence_100%`. DIE packer match **VMProtect**. | https://tria.ge/261116-ppldesht5v/behavioral3 · https://www.hybrid-analysis.com/sample/3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b |
| `map.exe` `87626a12…` | Triage 8/10: "LoadsDriver", privileges SeLoadDriverPrivilege and SeDebugPrivilege, and it creates a randomly named service whose ImagePath is an extensionless file in `%TEMP%`. Hybrid Analysis: 90/100 "Trojan.Generic", VMProtect, "Drops system driver", `NtLoadDriver`. This fits the report's guess of a **kernel-driver mapper**. | https://tria.ge/261116-ppldesht5v/behavioral5 · https://www.hybrid-analysis.com/sample/87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11 |
| `usermode/app.exe` `41e42d13…` | Hybrid Analysis "Win64/Packed.VMProtect", 6/26 engines, first seen 2026-12-16. Other `app.exe` builds scored 1/10 in Triage. | https://www.hybrid-analysis.com/sample/41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520 |
| `app.exe` `fc35ece3…` | Hybrid Analysis 404; no public report. | — |

**Conclusion.**
- No public sandbox shows the second build stealing data, mining, or contacting 2.58.56.185.
- Its protector (VMProtect) and its driver loading are now confirmed by third parties.
- The second build existed months before the malicious first build, and the first build starts it after the malware is installed. The most likely reading is that the second build is the actual cheat (a loader plus an overlay plus a driver mapper), and the malicious first-build `loader.exe` wraps it. This is an inference: packed code can hide behaviour from sandboxes.
- The report's "not confirmed" label for the second build's malicious behaviour should stay. The link between the two builds can now be called confirmed.

## 3. What this adds

- **Behaviour replicated by third parties.** Independent public sandboxes ran the identical first-build `loader.exe` between 2026-11-20 and 2026-12-17, weeks before this infection. They reproduced the report's chain step by step: the GameDVR backdoor with the "Host Process for Windows Tasks" task, the self-update from `2.58.56.185:3000/latest-version`, the fake `EdgeWebView\Application\133.0.3065.92\msedgewebview2.exe` miner (same hash) with its Run key and three tasks, the Notepad injection, and miner check-ins to `2.58.56.185:8090/api/miners/submit`.
- **Blockchain backup C2 confirmed.** The Base contract on the public chain decodes to the same C2 address. It was set on 2026-11-07, two weeks before the first public sample.
- **New details for the report:**
  - Port 8090 is the miner's reporting endpoint. The report had only seen it in TIME_WAIT.
  - `TokenBroker.exe` is really dropped, about 490 KB, with Run key "Windows Token Broker Service". The report lists it only as a possible name.
  - The second build's `loader.exe` is launched from `%TEMP%\MSVCRuntime\`.
- **Caveats for wording:**
  - The identical malicious loader also circulated under the name **`Xeno.exe`** (#4), so the binary is not seen only under the Matcha name.
  - Fake "Matcha External" copies from other malware groups exist (#13, #15). The report's claim rests on Matcha's official channel: on 2026-12-20 its Discord app's `/download` command still served this exact file (see [`../provenance/PROVENANCE.md`](../provenance/PROVENANCE.md)).
  - The pool IP is a shared public pool (#11, #12). Huntress shows the pool, not a link to Matcha.
  - No public abuse listing exists yet for 2.58.56.185.

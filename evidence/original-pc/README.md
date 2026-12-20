# Original PC evidence (redacted)

The forensic snapshot taken on the infected PC on **19 December 2026**, the day Matcha External's official download
was run. These are the original logs, process and network samples, startup entries, import tables and review slides,
with personal data removed. The [main report](../REPORT.md) quotes from them; this folder lets you check the quotes
against the source.

All times are the PC's **local time, UTC−08:00**, exactly as logged. (The report and `iocs.csv` use UTC: add 8 hours.)
The snapshot was analysis-only. Nothing on the PC was run, removed or changed while it was taken, and no sample was
uploaded anywhere.

## Start here

| File | What it shows |
|---|---|
| [`bootstrap.txt`](bootstrap.txt) | The malware's own install log (`%LOCALAPPDATA%\Microsoft\GameDVR\.bootstrap.log`). It names the installer, `Downloads\Matcha External\loader.exe`, then launches `GameDVR.exe`, sets up persistence, shows the decoy and reports `C2 init ok` |
| [`origin.txt`](origin.txt) | Where each file came from: `Matcha External.zip` (source host `gofile.io`), its `loader.exe` hash, and the creation times of the install log, `GameDVR.exe` and the fake `msedgewebview2.exe` |
| [`READ FIRST.txt`](READ%20FIRST.txt) | The reviewer's one-page summary of what links the files, written on the day |
| [`persistence.txt`](persistence.txt) | The five scheduled tasks and the live `GameDVR.exe` connection to `2.58.56.185:3000` |
| [`Visual evidence/`](Visual%20evidence/) | 13 summary slides from the review (download to install, the two embedded miners, CPU use, connections, startup entries, stealer targets, file hashes) |

## Everything else

| Path | What it is |
|---|---|
| `host.txt`, `followup.txt`, `trace.txt` | Process lists, CPU samples and TCP connections: Notepad PID 2820 using ~3.5 cores and connected to the mining pool `104.243.43.115:443` |
| `miner-offsets.txt` | Where the miner's settings sit inside the fake `msedgewebview2.exe`: CPU mining on, `pool.supportxmr.com:443`, the watch list of programs (Task Manager and others) |
| `indicator-tests.txt`, `sections.txt`, `*-imports.txt` | Byte-level tests and PE section and import tables for the three Matcha files |
| `Detailed review/` | CSV tables behind the slides: process and connection samples, startup tasks, install timing, miner identities and settings, call sites and imports for the Matcha files |
| `Reverse engineering update/` | Recovered labels from the agent and loader (stealer targets, server address, miner path) and the ledger of checks that passed |
| `host.ps1.txt`, `trace.ps1.txt`, `loader.cjs.txt`, `inspect.cjs.txt` | The read-only scripts used to collect the above, kept as inert text |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Hashes of every file in this folder as published |

## What was redacted

- **The Windows username** is replaced by `<user>` (and its short form by `<USER~1>`). The account's Windows SID is
  shortened to `S-1-5-21-<redacted>-1000`. The analyst's working folder is shown as `<analysis folder>`.
- **The local IP address** and the **miner's wallet values** were already removed in the original snapshot
  (`[local IPv4]`, `[redacted]`, `withheld`).
- **Another program on the same PC.** The PC also had a different Roblox executor installed. The review found nothing
  linking it to this malware, and it is not part of the Matcha evidence, so every entry about it was taken out: whole
  files, CSV rows, process and connection entries, and rows on three slides (09, 10, 24). In text files the gap is
  marked `[removed: entries about another program on this PC that are not part of the Matcha evidence]`. The search
  scripts no longer list its name. Its executables, scripts and the review sections about it are not published.
- **Slides** are the originals except for those three, and the "PRIVATE" label in each footer is removed. Some slide
  footers name a source file that is not published because it was mainly about the other program.

Nothing else was changed: no line was reworded, and every value that remains (times, PIDs, hashes, offsets,
addresses) is as recorded. Binaries are not included. Investigators who need the unredacted snapshot can ask through
an issue.

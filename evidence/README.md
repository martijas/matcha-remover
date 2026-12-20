# Evidence

Public proof of what the official, paid "Matcha External" download does, for anyone who needs to check it: abuse and security
teams, researchers, power users, or players who ran it.

**No malware is stored in this repository.** It has reports, decompiled strings, analysis notes and the scripts used to
produce them. Each sample is identified by its SHA-256 hash, so you can match it against your own copy or a malware
database. Security and abuse teams can request a sample as a password-protected archive by opening an issue.

## What's here

| Path | What it is |
|---|---|
| [`REPORT.md`](REPORT.md) | The full technical report on the first build: how the infection works, decrypted strings, the miner, persistence, the timeline on an infected PC, what is and isn't proven, and indicators |
| [`evidence-pack.pdf`](evidence-pack.pdf) ([HTML](evidence-pack.html)) | A short evidence pack for hosting and abuse teams: hashes, server addresses, the malware's own install log, and its live network connections on an infected PC |
| [`iocs.csv`](iocs.csv) | Indicators of compromise (hashes, IPs, URLs, domains, the blockchain contract) in a form tools can import |
| [`first-build-loader/`](first-build-loader/) | Decompiled output of the first build's `loader.exe`: decrypted strings with their addresses, plain strings, PE header and imports, and the decoder scripts to reproduce them |
| [`provenance/PROVENANCE.md`](provenance/PROVENANCE.md) | A fresh download through the official Matcha Discord app's `/download` command (2026-12-20) is byte-for-byte the analysed file. Includes a redacted screenshot of the official message ("Close anti-virus", "Open with Administrator") |
| [`blockchain/BASE-CONTRACT.md`](blockchain/BASE-CONTRACT.md) | Read-only check of the Base contract the loader uses as a backup: created 2026-11-07, updated once, still stores the C2 `2.58.56.185:3000`. Script and raw responses included |
| [`third-party/CORROBORATION.md`](third-party/CORROBORATION.md) | Independent public sources (sandboxes, threat-intel pages, explorer records) that confirm the indicators, plus caveats |
| [`original-pc/`](original-pc/) | The forensic snapshot from the infected PC on 19 Dec 2026, redacted: the malware's own install log, process and network samples, startup entries, import tables and 13 review slides. Username, SID and anything about another program on the same PC removed |
| [`second-build/STATIC-ANALYSIS.md`](second-build/STATIC-ANALYSIS.md) | Static analysis of the second, packed build (`loader.zip`): hashes, sections, import fingerprints and what can and cannot be read from it |

## The two builds

| | First build | Second build |
|---|---|---|
| Download | `Matcha External.zip`, the official paid download (latest version, 19 Dec 2026), delivered via gofile.io | `loader.zip` |
| Files | `loader.exe` | `loader.exe`, `app.exe`, `map.exe`, `usermode\app.exe` |
| Analysis | Strings decrypted; behaviour confirmed on an infected PC | Packed; static analysis only |
| Proven to steal and mine | Yes | Not established |
| Link | Installs the malware, then starts the second build from `%TEMP%\MSVCRuntime\` (public sandboxes) | Publicly seen since Apr–May 2026; looks like the cheat itself (inference) |

## Reproducing the decrypted strings

The scripts in `first-build-loader/tools/` need Python 3, `pefile` and `capstone`, and a copy of the sample with
SHA-256 `208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596`. They only read the file; they never run
it. Use them on an isolated machine anyway, as with any malware sample.

## What is deliberately left out

- **Malware samples**, for safety.
- **The unredacted forensic snapshot of the infected PC.** The redacted version is in [`original-pc/`](original-pc/),
  with the username replaced by `<user>` and entries about an unrelated program on the same PC removed.
- **The developers' names.** The analysed file is Matcha's own official, paid release (see the provenance note at
  the top of [`REPORT.md`](REPORT.md)), so the malware shipped in Matcha's release. The evidence does not identify
  the people behind Matcha by name.

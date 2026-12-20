# Provenance: a fresh download from Matcha's official Discord is the same file

**What was done (2026-12-20, 06:31 UTC):** in Matcha's official Discord server, the `/download` command of the server's verified **"Matcha" app** ("Get the Matcha download link") was used in a support ticket. The app replied privately with "Matcha Installation · Click Here to Download Matcha", a gofile.io link. The file behind that link was downloaded. It was **not opened or run**.

![Matcha's official Discord app answering /download (usernames and IDs redacted)](official-discord-download-command.png)

*Screenshot by the requester. Their username, user ID and the server's member list are removed. Nothing else was changed.*

## Result: identical, byte for byte

| File | SHA-256 | Analysed sample (REPORT.md) |
|---|---|---|
| `Matcha External.zip` (3,160,880 bytes) | `ec53baa8000c1867c5f567c286a550a2833f6aeccd41f9cb98650d72eba049d7` | **identical** |
| `loader.exe` inside it (7,496,704 bytes, the zip's only file) | `208ac4fa617877d45ac7fefb6c50de269f9fa3b463023274ec28acd58bf15596` | **identical** |

Check it yourself: `sha256sum "Matcha External.zip"`, then `unzip -p "Matcha External.zip" loader.exe | sha256sum`.

## The official instructions

The same message tells the user to:

1. **Close anti-virus**
2. Download
3. Extract the files
4. **Open with Administrator**
5. Register / Login

Turning off antivirus and granting administrator rights is exactly what the loader needs. Administrator rights let it create its "Highest" privilege scheduled tasks (REPORT.md section 7). Antivirus being off lets the miner and backdoor install without being stopped.

## What this adds

- The analysed malware is what **Matcha's own official distribution channel serves**. This is no longer just the purchaser's account of one earlier download: on 2026-12-20, the official bot handed out the same file again.
- This answers the caveat in [`../third-party/CORROBORATION.md`](../third-party/CORROBORATION.md) that the same binary was also seen under the name `Xeno.exe`. Whoever else re-shared it, Matcha's official `/download` command distributes this exact malicious loader.

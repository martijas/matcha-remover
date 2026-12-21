# Contributing to Matcha Remover

Thanks for helping! A few rules keep this tool safe for the people who use it.

## Ground rules

1. **Safety first.** The remover must never delete anything by name alone.
   Every file has to be in a known malware location, and every scheduled task /
   Run value has to point at one (see the header of `matcha_remover/indicators.py`).
   A false positive that deletes a real program is worse than a missed file.
2. **Plain language.** Anything shown in the main window must be understandable
   by a kid who tried cheats and now is worried that he has a virus.. Technical details belong behind "Advanced: show details"
   or in the saved report.
3. **No new runtime dependencies** unless there is no other way. The GUI is
   plain Tkinter on purpose.
4. **No network access** at runtime, except the optional firewall rule which is
   local. No telemetry, ever.
5. **Never commit malware samples** (`.exe`, `.zip`, ...). Hashes are enough.

## Layout

| File | What it is |
|---|---|
| `matcha_remover/indicators.py` | Every hash, path, task name and IP we look for |
| `matcha_remover/models.py` | Data classes + the engine API contract |
| `matcha_remover/engine.py` | Scanning and removal (Windows only) |
| `matcha_remover/gui.py` | The Tkinter window |
| `matcha_remover.spec` | PyInstaller recipe for `MatchaRemover.exe` |
| `tests/` | `pytest` tests |

## Development

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt pytest pyinstaller pillow
python -m pytest
python -m matcha_remover          # run the window from source
pyinstaller matcha_remover.spec --noconfirm --clean
```

Test removal only inside a **virtual machine** with a snapshot, never on a
real PC, and never run real Matcha samples outside an isolated lab.

## New indicators

If you found a new Matcha variant, open an issue with the SHA-256, the path(s),
task names and where you saw them. Please don't attach the sample itself;
link to a VirusTotal / MalwareBazaar page instead.

## Releases

Push a tag like `v1.0.1`. GitHub Actions builds the exe on Windows, runs the
tests, and publishes the exe and `SHA256SUMS.txt` as a Release. Remember to
bump `__version__` in `matcha_remover/__init__.py` first.

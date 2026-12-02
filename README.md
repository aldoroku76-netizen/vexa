# VEXA Forensic Suite (`v3.2.0`)

Modular PEP-621 Windows PE, DRM virtualization, and in-memory forensic suite combining **Detect-It-Easy (`diec`)**, **PE-bear (`PE-bear` / `SIG.txt` / Capstone)**, and **PE-sieve (`pe-sieve64`)** with zero-copy `mmap` stratified Shannon entropy, proof-gated VUNE auditing, and OS security posture inspection.

- **Repository**: [https://github.com/aldoroku76-netizen/vexa](https://github.com/aldoroku76-netizen/vexa)
- **Releases & Checksums**: [https://github.com/aldoroku76-netizen/vexa/releases](https://github.com/aldoroku76-netizen/vexa/releases)

## Key Capabilities

- **Layer 1 - Static, `mmap` Entropy & DIE**: 4MB chunked SHA-256, zero-copy `mmap` section views, C-speed 256KB stratified Shannon entropy, overlay analysis, and `diec.exe` packer/DRM detection.
- **Layer 2 - PE Headers, VUNE & PE-bear Dossier**: Lazy `pefile` (`fast_load=True`) directory parsing, WinVerifyTrust Authenticode tamper verification, `.text` IAT `FF 15`/`FF 25` call-site xrefs, VUNE weakness detection, `SIG.txt` signature matching, and Capstone entry-point disassembly.
- **Layer 3 - Ring-3 Memory (`PE-sieve`) & `.tag` Correlation**: Live PID memory audits (`pe-sieve64.exe`) and offline dump directory (`dump_report.json` + `.tag` inline/detour hooks + `VIRTUAL` PE-bear dossier) parsing.
- **Layer 4 - Windows Posture, Tokens & Ring-1 Drivers**: Process token privilege auditing, `VirtualQueryEx` private `RWX` region enumeration, `driverquery /v` kernel driver verification, Secure Boot / HVCI / VBS posture checks, and Defender exclusions.
- **Dual CLI / GUI Mode**: Launch interactive dark telemetry Tkinter desktop GUI or run headless `--pe` / `--folder` / `--json` / `--report` scans.

## Project Structure

```text
.
├── .github/workflows/ci.yml       # Windows CI (ruff + pytest)
├── assets/                        # App icons, SVG/PNG logos, toolbar icons
├── scripts/build_single_exe.bat   # Standalone PyInstaller build script
├── src/vexa/                      # Modular PEP-621 Python package
│   ├── __init__.py
│   ├── __main__.py                # Frozen & `python -m vexa` entrypoint
│   ├── app_gui.py                 # Non-blocking Tkinter forensic UI
│   ├── cli.py                     # Dual CLI/GUI dispatcher
│   ├── help_content.py            # Built-in F1 operator guide
│   ├── pe_bear_doc.py             # PE-bear dossier & Capstone analyzer
│   ├── pe_deep_auditor.py         # Proof-gated VUNE & IAT xref engine
│   ├── report_generator.py        # Markdown, HTML & JSON exporters
│   ├── resource_resolver.py       # PyInstaller _MEIPASS & repo asset resolver
│   ├── sec_auditor_core.py        # 4-layer forensic engine & cache
│   ├── win_forensics.py           # WinVerifyTrust, drivers & posture audits
│   └── win_integration.py         # Windows AppUserModelID & DWM dark titlebar
├── tests/test_engine_validation.py
├── pyproject.toml
├── requirements.txt
└── vexa_onefile.spec
```

## Quick Start

### Install From Source

```powershell
python -m pip install -e ".[dev]"
```

Place portable external engines inside `bin/` (not tracked in Git):
- `bin/Detect It Easy/diec.exe` (with `db/`)
- `bin/pe-sieve64.exe`
- `bin/PE - Bear/PE-bear.exe` (with `SIG.txt`)

### Run GUI or CLI

```powershell
# Launch desktop GUI
vexa --gui

# Headless PE audit (module invocation)
python -m vexa --cli --pe "C:\Windows\System32\notepad.exe" --out audit_notepad.json

# Headless PE audit via console script + Markdown/HTML documentation
vexa --cli --pe "C:\Windows\System32\notepad.exe" --out audit_entrypoint.json --report report.md
```

### Quality Gate & Single-EXE Build

```powershell
ruff check src/ tests/
pytest -v
pyinstaller --clean vexa_onefile.spec
```

Verify release checksum against `dist\SHA256SUMS.txt`:

```powershell
Get-FileHash dist\VEXA_Forensic_Suite.exe -Algorithm SHA256
```

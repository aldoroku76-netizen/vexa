# VEXA Forensic Suite (`v4.0.0`)
<p align="center">
  <img src="assets/vexa_logo.svg" alt="VEXA Forensic Suite Logo" width="136" height="136" />
</p>
<h1 align="center">VEXA // Enterprise PE, DRM &amp; X-Memory Forensic Hub</h1>
<p align="center">
  <strong>Independent Digital Forensics Orchestration Hub by Timotius</strong><br/>
  Unifying <code>Detect-It-Easy (diec)</code>, <code>PE-bear (SIG.txt / Capstone)</code>, and <code>PE-sieve (pe-sieve64)</code>
</p>
Enterprise Windows PE, DRM virtualization, and live in-memory digital forensics suite combining **Detect-It-Easy (`diec`)**, **PE-bear (`PE-bear` / `SIG.txt` / Capstone)**, and **PE-sieve (`pe-sieve64`)** with zero-copy `mmap` stratified Shannon entropy, proof-gated VUNE auditing, **MITRE ATT&CK** mapping, **Chain-of-Custody** evidence hashing, and a native **Windows WebView2 (`pywebview`)** workstation UI.

- **Repository**: [https://github.com/aldoroku76-netizen/vexa](https://github.com/aldoroku76-netizen/vexa)
- **Releases & Checksums**: [https://github.com/aldoroku76-netizen/vexa/releases](https://github.com/aldoroku76-netizen/vexa/releases)

## Key Capabilities (`v4.0.0`)

- **Enterprise WebView2 DFIR Workstation (`src/vexa/ui/`)**: Offline single-page interface powered by Windows Edge WebView2 (`pywebview`), featuring `[00] EXECUTIVE OVERVIEW`, interactive 5-layer isometric pipeline inspection, guided Chain-of-Custody metadata (`Case ID`, `Examiner`, `Acquisition UTC`, `SHA-256`, `MD5`, `Imphash`), drag-and-drop evidence loading, and standalone corporate HTML/CSV/JSON report exports. Legacy Tkinter remains available via `vexa --legacy-gui`.
- **5-Repo UI/UX Architecture**: Built with `nextlevelbuilder/ui-ux-pro-max-skill` (DFIR dark tokens `#09090B` / `#121215` / `#18181B` / `#CCFF00` / `#F59E0B` / `#EF4444`), `Motionsites-AI/claude-skill` (stepper & viewport hierarchy), `wheresryan22/anatomy` (interactive 5-layer isometric SVG telemetry), `darkroomengineering/lenis` (vendored smooth scrolling with `prefers-reduced-motion` and `data-lenis-prevent`), and `heydamir/unslop` (9-pass redline audit).
- **Layer 1 - Static, `mmap` Entropy & DIE**: 4MB chunked SHA-256 & MD5, zero-copy `mmap` section views, C-speed 256KB stratified Shannon entropy, overlay analysis, and `diec.exe` packer/DRM detection.
- **Layer 2 - PE Headers, VUNE & PE-bear Dossier**: Lazy `pefile` (`fast_load=True`) parsing, `imphash` extraction, WinVerifyTrust Authenticode verification, `.text` IAT `FF 15`/`FF 25` call-site xrefs, VUNE weakness detection, `SIG.txt` signature matching, and Capstone disassembly.
- **Layer 3 - Ring-3 Memory (`PE-sieve`) & `.tag` Correlation**: Live PID memory audits (`pe-sieve64.exe`) and offline dump directory (`dump_report.json` + `.tag` inline/detour hooks + `VIRTUAL` PE-bear dossier) parsing.
- **Layer 4 - Windows Posture, Tokens & Ring-1 Drivers**: Process token privilege auditing, `VirtualQueryEx` private `RWX` region enumeration, `driverquery /v` kernel driver verification, Secure Boot / HVCI / VBS posture checks, and Defender exclusions.
- **Layer 5 - MITRE ATT&CK Auto-Mapper & Corporate Reports**: Automatic behavioral evidence correlation (`T1055`, `T1486`, `T1547.001`, `T1555`, `T1562.001`, `T1622`) with print-ready XSS-escaped HTML and CSV summaries.

## Project Structure

```text
.
├── .github/workflows/ci.yml       # Windows CI + Release ZIP/EXE publisher
├── assets/                        # App icons, SVG/PNG logos, toolbar icons
├── scripts/build_single_exe.bat   # Standalone PyInstaller build script
├── src/vexa/
│   ├── __init__.py
│   ├── __main__.py                # Frozen & `python -m vexa` entrypoint
│   ├── core/
│   │   ├── mitre_mapper.py        # Behavioral evidence to MITRE ATT&CK mapper
│   │   └── report_exporter.py     # Print-ready HTML & CSV Chain-of-Custody export
│   ├── ui/
│   │   ├── web_bridge.py          # pywebview Python<->JS DFIR bridge & file dialogs
│   │   └── web/                   # Offline SPA (index.html, styles.css, app.js, vendor/lenis)
│   ├── app_gui.py                 # Legacy Tkinter forensic UI (--legacy-gui)
│   ├── cli.py                     # Dual CLI / WebView2 GUI / legacy-GUI dispatcher
│   ├── help_content.py            # Built-in operator documentation
│   ├── pe_bear_doc.py             # PE-bear dossier & Capstone analyzer
│   ├── pe_deep_auditor.py         # Proof-gated VUNE & IAT xref engine
│   ├── report_generator.py        # Markdown, HTML & JSON exporters
│   ├── resource_resolver.py       # PyInstaller _MEIPASS & repo asset resolver
│   ├── sec_auditor_core.py        # 4-layer forensic engine & cache
│   ├── win_forensics.py           # WinVerifyTrust, drivers & posture audits
│   └── win_integration.py         # AppUserModelID, HWND icon & DWM dark titlebar
├── tests/test_engine_validation.py
├── pyproject.toml
├── requirements.txt
└── vexa_onefile.spec
```

## Release Packages & Quick Start

### Prebuilt Release Assets
- **`VEXA_v4.0.0_Win64_Portable.zip`** (Recommended for Analysts & Evaluators): Portable archive containing `VEXA_Forensic_Suite.exe`, `bin/` runtime engines, `QUICKSTART_GUIDE.txt`, and `SHA256SUMS.txt`.
- **`VEXA_Forensic_Suite.exe`**: Standalone single-file Windows executable.

### Install From Source

```powershell
python -m pip install -e ".[dev]"
```

Place portable external engines inside `bin/` (not tracked in Git):
- `bin/Detect It Easy/diec.exe` (with `db/`)
- `bin/pe-sieve64.exe`
- `bin/PE - Bear/PE-bear.exe` (with `SIG.txt`)

### Run WebView2 GUI, Legacy GUI, or Headless CLI

```powershell
# Launch native WebView2 DFIR workstation (default)
vexa --gui

# Launch legacy Tkinter workstation
vexa --legacy-gui

# Headless PE audit (includes Layer 1-4 + MITRE ATT&CK mapping)
python -m vexa --cli --pe "C:\Windows\System32\notepad.exe" --out audit_notepad.json

# Headless PE audit via console script + Markdown/HTML documentation
vexa --cli --pe "C:\Windows\System32\notepad.exe" --out audit_entrypoint.json --report report.md
```

### Quality Gate & Single-EXE Build

```powershell
ruff check src/ tests/
pytest -v
pyinstaller --clean --noconfirm vexa_onefile.spec
```

Verify release checksum against `dist\SHA256SUMS.txt`:

```powershell
Get-FileHash dist\VEXA_Forensic_Suite.exe -Algorithm SHA256
Get-FileHash dist\VEXA_v4.0.0_Win64_Portable.zip -Algorithm SHA256
```

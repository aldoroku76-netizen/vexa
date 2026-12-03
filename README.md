<p align="center">
  <img src="assets/vexa_logo.svg" alt="VEXA Forensic Hub Logo" width="136" />
</p>

<h1 align="center">VEXA Forensic Hub (v4.3.0)</h1>

<p align="center">
  <strong>Enterprise Windows PE, DRM Virtualization, and In-Memory Forensic Orchestration Hub</strong><br/>
  Authored by <strong>Timotius</strong> | Licensed under <strong>MIT (Hub Only)</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-4.3.0-CCFF00?style=flat-square&labelColor=09090B" alt="Version 4.3.0" />
  <img src="https://img.shields.io/badge/Platform-Windows%2011%20%7C%20WebView2-18181B?style=flat-square" alt="Windows WebView2" />
  <img src="https://img.shields.io/badge/Hub%20License-MIT%20(Timotius)-27272A?style=flat-square" alt="MIT License" />
</p>

> **Hub Scope & Non-Ownership Notice:** VEXA is strictly an orchestration hub, desktop UI, proof-gated correlation layer, and Python automation wrapper created by **Timotius**. VEXA claims **zero ownership or credit** over external reverse-engineering tools placed inside `bin/` (`Detect-It-Easy`, `PE-bear`, `Capstone`, `PE-sieve`).

- **Repository**: [https://github.com/aldoroku76-netizen/vexa](https://github.com/aldoroku76-netizen/vexa)
- **Releases & Checksums**: [https://github.com/aldoroku76-netizen/vexa/releases](https://github.com/aldoroku76-netizen/vexa/releases)
- **User Guide (EN / ID)**: [USAGE.md](USAGE.md)
- **Third-Party Licenses & Credits**: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

---

## Third-Party Attribution

All external analysis engines remain the intellectual property of their respective authors and are kept **external** in `bin/` (not packed inside `VEXA_Forensic_Suite.exe`):

| External Tool / Engine | Upstream Author(s) | License | Repository |
| :--- | :--- | :--- | :--- |
| **Detect-It-Easy (`diec`)** | horsicq | MIT | [https://github.com/horsicq/Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy) |
| **PE-bear (`PE-bear`, `SIG.txt`, `bearparser`)** | hasherezade | GPL-2.0 | [https://github.com/hasherezade/pe-bear](https://github.com/hasherezade/pe-bear) |
| **Capstone Disassembly Engine** | Nguyen Anh Quynh / Contributors | BSD 3-Clause | [https://github.com/capstone-engine/capstone](https://github.com/capstone-engine/capstone) |
| **PE-sieve (`pe-sieve64`)** | hasherezade | BSD 2-Clause | [https://github.com/hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) |
| **UPX (`upx.exe`)** | Markus Oberhumer, Laszlo Molnar & John Reiser | GPL-2.0 | [https://github.com/upx/upx](https://github.com/upx/upx) |
| **Lenis Smooth Scroll** | Darkroom Engineering | MIT | [https://github.com/darkroomengineering/lenis](https://github.com/darkroomengineering/lenis) |

---

## Key Capabilities (`v4.3.0`)

- **Three-Way Heuristic Attribution Breakdown (`src/vexa/sec_auditor_core.py`)**: Retains existing proof-gated DRM and malware scores while splitting exported Markdown, HTML, and JSON findings into three explicit research buckets to prevent false-positive conflation:
  - **Commercial Anti-Tamper Traits**: oversized sections (`>50 MB`), non-`.rsrc` high-entropy blocks (`>7.2` / `>=7.5` bit/byte), TLS callbacks, anti-debug IAT imports, and DIE commercial protector hits.
  - **Crack / Bypass Security Regressions**: missing or tampered Authenticode signatures, disabled exploit mitigations (`ASLR`, `DEP`, `CFG`, `ForceIntegrity`), non-`.text` EntryPoints, and unsigned sideloaded proxy DLLs (`EOSSDK-Win64-Shipping.dll`, `steam_api64.dll`, `version.dll`, etc.).
  - **True Malware / Host Compromise IOCs**: verified process injection xrefs and PE-sieve memory implants, Windows Defender exclusion tampering targeting game/broad paths, obfuscated PowerShell or dropper/shadow-wipe scripts, and suspicious external public C2 sockets.
- **Layer 3 `PE-sieve` 150s Resilience & Failure Classification (`src/vexa/core/memory_scanner.py`)**: Expands primary `pe-sieve64.exe` scan timeout to `150` seconds for massive multi-RWX binaries (`>400 MB`), recording exact `scan_duration_seconds` and explicit failure classification (`Completed`, `Timeout [Large RWX Process]`, or `Access Denied [Ring-0 Anti-Cheat Block]`).
- **Layer 4 Windows Security Posture & Kernel Anti-Cheat Driver Auditing (`src/vexa/win_forensics.py`)**: Captures **Secure Boot** (`Confirm-SecureBootUEFI` with Registry `UEFISecureBootEnabled` fallback), **VBS**, **HVCI / Memory Integrity**, TestSigning/DSE status, and active Ring-0 kernel anti-cheat or unsigned/hypervisor-suspect `.sys` drivers (EA Javelin / `EAAntiCheat`, Riot Vanguard, Easy Anti-Cheat, BattlEye, Ricochet, FACEIT, etc.).
- **Research-Ready Binary & Directory Snapshot Table + Automatic Host Privacy Sanitization**: Exports a side-by-side metadata snapshot table (Focused EXE Size, Compile Timestamp UTC, Authenticode Signer, Overall Entropy, `RWX` Section Count/Size, Exploit Mitigations, Total vs. Unsigned PEs, Detected Proxy DLLs), automatically redacts local Windows usernames (`C:\Users\<Username>\` -> `C:\Users\<USER>\`) across MD, HTML, JSON, and CSV exports, and filters benign standard startup apps (`OneDrive`, `Discord`, `Steam`, `EpicGamesLauncher`, etc.) away from suspicious or game-path persistence entries.
- **Explainable "Why Flagged?" Evidence & API Chains (`src/vexa/core/evidence_explainer.py`)**: Converts raw IAT, entropy, string, and PE-sieve telemetry into structured `ForensicFinding` cards detailing `why_suspicious`, concrete RVA/offset/API evidence, MITRE ID, and DRM vs. malware false-positive calibration.
- **Zero-Copy String, IOC & Single-Byte XOR Extractor (`src/vexa/core/string_ioc_extractor.py`)**: Scans ASCII/UTF-16LE artifacts via `mmap` (ransomware shadow deletion commands, C2 URLs/webhooks, browser/wallet paths, Base64/encoded PowerShell) plus single-byte XOR (`0x01..0xFF`) scanning across high-entropy sections.
- **Hybrid Safe Unpacker & Payload Carver (`src/vexa/core/unpacker_engine.py`)**: Safely unpacks UPX binaries inside `./forensic_dumps/unpacked/<sha256>/` with Before/After entropy & IAT diffs, carves embedded PE/ZIP/script payloads from overlays and `.rsrc`, and orchestrates dynamic in-memory unpacking via `pe-sieve64.exe /dmode 3 /imp 3` (VM/Sandbox confirmation gated).
- **Fast Startup & Clean External `bin/` Layout**: Deferred heavy imports (`pefile`, `psutil`, `capstone`) initialize in the background after the WebView2 window renders, while external engines resolve in order (`<exe_dir>/bin` -> `<repo>/bin` -> `_MEIPASS` -> recursive glob -> user override).
- **Parallel Batch Directory Triage (`src/vexa/core/folder_scanner.py`)**: Recursive `os.scandir()` discovery with a 2-byte `b"MZ"` magic pre-filter, `ThreadPoolExecutor` static + `mmap` entropy + IAT correlation, throttled `100ms` UI progress events, working **Cancel Scan**, and on-demand `diec.exe` execution.
- **Native WebView2 Workstation + In-App Fast Tutorial**: Interactive `[00] EXECUTIVE OVERVIEW`, 5-layer isometric stack (`wheresryan22/anatomy`), 3-step progressive onboarding modal (`GUIDE [F1]`), Credits & Licenses modal, and smooth scroll (`darkroomengineering/lenis`).

---

## Project Structure

```text
.
├── .github/workflows/ci.yml       # Windows CI + Portable ZIP/EXE Release workflow
├── assets/                        # VEXA Hub SVG/PNG/ICO brand assets
├── src/vexa/
│   ├── __init__.py                # v4.3.0 Hub metadata + PEP 562 lazy exports
│   ├── __main__.py                # Frozen & `python -m vexa` entrypoint
│   ├── core/
│   │   ├── folder_scanner.py      # Parallel scandir + MZ pre-filter + Cancel support
│   │   ├── mitre_mapper.py        # Behavioral evidence to MITRE ATT&CK mapper
│   │   └── report_exporter.py     # Print-ready HTML & CSV Chain-of-Custody export
│   ├── ui/
│   │   ├── web_bridge.py          # Lazy WebView2 Python<->JS bridge, prefs & cancel API
│   │   └── web/                   # Offline DFIR SPA (Fast Tutorial, Credits, Isometric Stack)
│   ├── utils/paths.py             # External bin/ (exe -> repo -> _MEIPASS) & asset resolver
│   ├── app_gui.py                 # Legacy Tkinter fallback (--legacy-gui)
│   ├── cli.py                     # Dual CLI / WebView2 GUI / legacy-GUI dispatcher
│   ├── pe_bear_doc.py             # PE-bear dossier & Capstone analyzer
│   ├── pe_deep_auditor.py         # Proof-gated VUNE & IAT xref engine
│   ├── report_generator.py        # Markdown, HTML & JSON exporters
│   ├── sec_auditor_core.py        # 4-layer forensic engine & cache
│   ├── win_forensics.py           # WinVerifyTrust, drivers & posture audits
│   └── win_integration.py         # AppUserModelID, HWND icon & DWM dark titlebar
├── tests/test_engine_validation.py
├── LICENSE                        # MIT License (Copyright 2026 Timotius - Hub Only)
├── THIRD_PARTY_NOTICES.md         # Full upstream attributions & licenses
├── USAGE.md                       # Step-by-step analyst & evaluator guide (EN / ID)
├── pyproject.toml
├── requirements.txt
└── vexa_onefile.spec
```

---

## Quick Start

For complete step-by-step instructions (including no-Python Portable ZIP execution and DRM vs Malware verdict interpretation), see **[USAGE.md](USAGE.md)**.

### Option A: Portable Release (No Python Required)
1. Download **`VEXA_v4.3.0_Win64_Portable.zip`** and **`SHA256SUMS.txt`** from [Releases](https://github.com/aldoroku76-netizen/vexa/releases).
2. Verify integrity against `SHA256SUMS.txt`, then extract all files into a local folder keeping `bin\` beside `VEXA_Forensic_Suite.exe`.
3. Double-click `VEXA_Forensic_Suite.exe` (or run elevated for full Layer 3/4 `pe-sieve64` inspection).

### Windows SmartScreen & Integrity Verification
`VEXA_Forensic_Suite.exe` is an **unsigned open-source PyInstaller build** (no commercial Authenticode EV code-signing certificate is purchased for this independent academic/DFIR hub). Because of this, Windows Defender SmartScreen may display *"Windows protected your PC"* on first launch.

Before clicking **More info -> Run anyway**, always verify your downloaded binary and Portable ZIP against the official `SHA256SUMS.txt` published on the GitHub Release page:

```powershell
Get-FileHash .\VEXA_v4.3.0_Win64_Portable.zip -Algorithm SHA256
Get-FileHash .\VEXA_Forensic_Suite.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Confirm that the SHA-256 digests match character-for-character before execution (or build directly from source via Option B below).

### Option B: Install & Build From Source

```powershell
python -m pip install -e ".[dev]"
```

Launch WebView2 GUI, legacy Tkinter GUI, or headless CLI:

```powershell
# Launch WebView2 Enterprise DFIR Hub (default)
vexa --gui

# Launch legacy Tkinter fallback
vexa --legacy-gui

# Headless PE audit (Layers 1-4 + 3-Way Attribution + Snapshot + Sanitized MD/HTML/JSON)
python -m vexa --cli --pe "C:\Windows\System32\notepad.exe" --out audit_notepad.json --report audit_notepad.md

# Fast parallel batch directory triage (headless CLI)
python -m vexa --cli --folder "C:\Path\To\TargetFolder" --out folder_triage.json
```

### Quality Gate & Single-EXE Build

```powershell
python -m ruff check src/ tests/
python -m pytest -v
cmd /c scripts\build_single_exe.bat
Get-FileHash .\VEXA_Forensic_Suite.exe -Algorithm SHA256
Get-FileHash .\dist\VEXA_v4.3.0_Win64_Portable.zip -Algorithm SHA256
```

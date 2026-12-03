# VEXA Forensic Hub (`v4.3.0`) - Usage Guide (English / Bahasa Indonesia)

Practical field guide for digital forensics analysts, SOC teams, and academic evaluators testing Windows executables, packed commercial software/games, and live process memory.

---

## 1. Extracting & Launching `VEXA_v4.3.0_Win64_Portable.zip` (No Python Required)

### English
1. Download `VEXA_v4.3.0_Win64_Portable.zip` and `SHA256SUMS.txt` from GitHub Releases and verify checksums before launching:
   ```powershell
   Get-FileHash .\VEXA_v4.3.0_Win64_Portable.zip -Algorithm SHA256
   Get-FileHash .\VEXA_Forensic_Suite.exe -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```
2. Right-click the ZIP -> **Extract All...** into a dedicated folder (for example `C:\Tools\VEXA_v4.3.0_Win64\`).
3. Ensure the folder layout stays intact so VEXA can orchestrate external engines from `bin\`:
   ```text
   VEXA_v4.3.0_Win64\
   ├── VEXA_Forensic_Suite.exe
   ├── bin\
   │   ├── Detect It Easy\diec.exe   (or bin\die\diec.exe)
   │   ├── PE - Bear\PE-bear.exe      (with SIG.txt)
   │   └── pe-sieve64.exe
   ├── LICENSE
   ├── THIRD_PARTY_NOTICES.md
   └── USAGE.md
   ```
4. Double-click **`VEXA_Forensic_Suite.exe`**. On first launch, the interactive **Fast Tutorial** opens automatically (press `F1` anytime to reopen, or toggle **Don't show again**).
   > **Tip:** Right-click -> **Run as administrator** when scanning elevated system processes with `PE-sieve` (`Layer 3`).

### Windows SmartScreen & Integrity Verification
`VEXA_Forensic_Suite.exe` is an **unsigned open-source PyInstaller executable**. Windows Defender SmartScreen may show *"Windows protected your PC"* on first execution. Always compare `Get-FileHash` output for both `VEXA_v4.3.0_Win64_Portable.zip` and `VEXA_Forensic_Suite.exe` against the published `SHA256SUMS.txt` before selecting **More info -> Run anyway**.

### Bahasa Indonesia
1. Unduh `VEXA_v4.3.0_Win64_Portable.zip` dan `SHA256SUMS.txt` dari GitHub Releases, lalu verifikasi hash SHA-256 via `Get-FileHash`.
2. Ekstrak seluruh isi ZIP ke folder lokal (jangan memindahkan `VEXA_Forensic_Suite.exe` keluar dari folder tanpa ikut membawa subfolder `bin\`).
3. Klik dua kali **`VEXA_Forensic_Suite.exe`** (tidak perlu instalasi Python). Karena file ini adalah build open-source PyInstaller tanpa sertifikat berbayar (unsigned), Windows SmartScreen dapat memunculkan peringatan; pastikan hash cocok dengan `SHA256SUMS.txt` lalu pilih **More info -> Run anyway**. Untuk audit proses di memori (`Layer 3 PE-sieve`), jalankan via klik kanan -> **Run as administrator**.

---

## 2. Auditing a Single `.exe` / `.dll` / `.sys` Binary

### Steps (EN / ID)
1. **Load Target / Muat File Target**:
   - **Drag and drop** any `.exe`, `.dll`, `.sys`, `.ocx`, or `.scr` directly onto the top dropzone bar, OR
   - Click **BROWSE** to select the binary, OR paste its path and press `Enter` / **RUN AUDIT**.
2. **Observe 5-Stage Progress / Pantau 5 Tahap Audit**:
   - **Stage 1**: Cryptographic digests (`SHA-256`, `MD5`), zero-copy `mmap` 256 KB stratified Shannon entropy, and `diec.exe` signature check.
   - **Stage 2**: PE Header inspection, `Imphash`, WinVerifyTrust Authenticode verification, `.text` IAT call-site cross-references (`FF 15` / `FF 25`), VUNE weaknesses, and MITRE ATT&CK mapping.
   - **Stage 3**: Ring-3 `pe-sieve64.exe` memory scan (executed if a live PID is attached).
   - **Stage 4**: Host OS posture (Secure Boot / HVCI / Defender exclusions / Startup Registry / Drivers).
   - **Stage 5**: Proof-gated **DRM vs Threat** correlation verdict.
3. Click **Open PE-bear** on tab `[02] HEADERS, IAT & MITRE` whenever you want deeper manual structural disassembly in external `PE-bear.exe`.

---

## 3. Fast Parallel Batch Directory Triage (`[06] DIRECTORY TRIAGE`)

Scanning entire installed directories or game/software builds is parallelized in `v4.1.0`:
1. Drop an entire folder onto the top dropzone bar, OR switch to **`[06] DIRECTORY TRIAGE`** and click **`BATCH DIRECTORY TRIAGE`**.
2. **How VEXA keeps scans fast**:
   - Uses recursive `os.scandir()` and checks the first 2 bytes (`MZ` header) before invoking `pefile`, skipping non-PE files immediately.
   - Processes PE headers, stratified `mmap` entropy, and IAT lookups in parallel (`ThreadPoolExecutor`).
   - Leaves **`Deep DIE Scan`** disabled by default during bulk scans so dozens/hundreds of PEs finish in ~1-2 seconds.
3. **Drill-down & Cancellation**:
   - Check **`Deep DIE Scan`** only if you explicitly want external `diec.exe` signatures across the top flagged PEs in a batch.
   - **Double-click** any suspicious row in the `[06]` table to immediately run a full 5-layer single-file audit (with `diec.exe`) on that binary.
   - Click **`CANCEL SCAN`** inside the progress bar at any moment to abort long directory sweeps cleanly.

---

## 4. Runtime Memory Scan (`PE-sieve`) & Token/Registry Audit via `PICK PROC`

1. Click **`PICK PROC`** in the top action bar to open the live Windows process table.
2. Filter by process name, numeric PID, or executable path, then click the target row to attach its PID (and executable path if blank).
3. Click **`RUN AUDIT`** (or **`Run Layer 3 Only`** inside `[03] PE-SIEVE`).
4. VEXA invokes external `bin/pe-sieve64.exe` and inspects:
   - Replaced modules (`replaced`), patched code (`patched`), IAT hooks (`iat_hooked`), and implanted PEs or shellcode (`implanted_pe` / `implanted_shc`).
   - Layer 4 process token privileges (`SeDebugPrivilege`, integrity level), loaded kernel drivers, and Windows Defender exclusions.

---

## 5. Interpreting Verdicts & Exporting Reports

### Understanding DRM vs Malware Verdicts (Membedakan DRM vs Malware)
VEXA applies **proof-gated classification** to eliminate false positives on commercial software:

| Verdict Banner / Badge | Meaning (EN) | Arti & Tindak Lanjut (ID) |
| :--- | :--- | :--- |
| **CLEAN** | Valid Authenticode or standard sections with zero verified hostile proofs. | Aman; tidak ada indikator injeksi/malware terverifikasi. |
| **COMMERCIAL DRM / VM PROTECTED** | High entropy (`>= 7.5` bit/byte), packed sections, or commercial VM signatures (Denuvo, VMProtect, Themida, SteamStub) WITHOUT hostile strings, stealer targets, or RWX shellcode implants. | Proteksi anti-tamper/DRM komersial atau binary unsigned tanpa bukti payload jahat. Tetap verifikasi SHA-256 sumber unduhan. |
| **HIGH-RISK THREAT** (`HIGH` / `CRITICAL`) | Tampered Authenticode signature, verified malicious API call-site xrefs (`WriteProcessMemory` / `CreateRemoteThread` verified in `.text`), ransomware shadow-copy deletion commands (`vssadmin`), stealer webhooks, or live `PE-sieve` memory implants. | Terbukti berisiko tinggi/berbahaya. Jangan jalankan di host utama; analisis hanya di VM/Sandbox terisolasi. |

### Exporting Chain-of-Custody Evidence
1. On **`[00] EXECUTIVE OVERVIEW`**, review the **"Why Flagged? Concrete Evidence Breakdown"** accordion cards to verify API chains, exact file offsets, and false-positive notes.
2. Enter **`Case ID`** and **`Examiner / Analyst`** (hashes `SHA-256`, `MD5`, and `Imphash` populate automatically).
3. Click **`EXPORT`** -> choose:
   - **HTML Forensic Report**: Standalone, offline, print-ready corporate report with Chain-of-Custody hashes, MITRE ATT&CK table, Why Flagged? explanations, String IOCs/XOR hits, and Unpack Diff.
   - **JSON Telemetry**: Complete machine-readable 5-layer telemetry + research continuity metadata.
   - **CSV Triage Summary**: Flat spreadsheet summary for SOC case tracking or batch folder review.

---

## 6. Inspecting Strings/XOR (`[07]`) & Safe Unpacking / Carving (`[08]`) (`v4.2.0`)

- **Strings, IOCs & Single-Byte XOR (`[07] STRINGS & IOCS`)**: View categorized ASCII/UTF-16LE URLs, Discord webhooks, shadow-copy deletion commands (`vssadmin`), Base64/PowerShell blobs, and single-byte XOR (`0x01..0xFF`) decoded strings from high-entropy sections.
- **Static UPX Unpack & Payload Carver (`[08] UNPACK & CARVER`)**:
  - When packing or overlay payloads are detected, click the contextual **`UNPACK & RE-AUDIT`** banner on `[00]`.
  - **`UNPACK UPX & RE-AUDIT`**: Decompresses a quarantined copy (`./forensic_dumps/unpacked/<sha256>/`) via external `bin/upx/upx.exe`, automatically re-audits it, and displays the **Before vs. After Unpack Diff** (entropy drop + newly revealed IAT APIs and IOCs).
  - **`CARVE OVERLAY & .RSRC`**: Extracts hidden secondary PE executables, ZIP archives, or scripts as non-executable `.bin` files for one-click inspection in VEXA or `PE-bear.exe`.
  - **`DYNAMIC UNPACK (PE-SIEVE)`** *(VM/Sandbox Only)*: After safety confirmation, runs `pe-sieve64.exe /dmode 3 /imp 3` on an attached live PID and lists all reconstructed payloads for instant re-auditing.

---

## 7. IEEE Academic Research Export Pipeline (`v4.3.0`)

Every exported Markdown (`.md`), HTML (`.html`), and JSON (`.json`) forensic report includes research-ready telemetry designed for reproducible side-by-side comparison of official DRM-protected binaries vs. cracked/bypassed distributions:

- **Binary & Directory Snapshot Table**: Summarizes Target Game/Folder, Focused EXE Size (bytes & MB), Compile Timestamp (UTC), Authenticode Signer & Status, Overall Entropy, `RWX` Section Count & Total Size, Exploit Mitigations (`ASLR`/`DEP`/`CFG`/`ForceIntegrity`), Total PEs vs. Unsigned PEs, and Detected Proxy DLLs.
- **Three-Way Heuristic Attribution Breakdown**: Separates **Commercial Anti-Tamper Traits** (`>50 MB` sections, `>7.2` entropy blocks, TLS callbacks, anti-debug IAT), **Crack / Bypass Security Regressions** (missing/broken Authenticode, disabled `ASLR`/`CFG`/`ForceIntegrity`, non-`.text` EntryPoint, unsigned proxy DLLs), and **True Malware / Host Compromise IOCs** (process injection / PE-sieve implants, game-path Defender exclusions, obfuscated PowerShell droppers, external C2 sockets).
- **Resilient Layer 3 `PE-sieve` Telemetry (`150s` timeout)**: Records exact `scan_duration_seconds` and classifies outcomes cleanly as `Completed`, `Timeout [Large RWX Process]`, or `Access Denied [Ring-0 Anti-Cheat Block]`.
- **Layer 4 Windows Security Posture & Active Drivers**: Reports Secure Boot (`Confirm-SecureBootUEFI` with Registry fallback), VBS, HVCI / Memory Integrity, and active Ring-0 kernel anti-cheat or unsigned `.sys` drivers (EA Javelin, Vanguard, Easy Anti-Cheat, BattlEye, etc.).
- **Automatic Host Privacy Sanitization & Noise Filtering**: Redacts local Windows usernames (`C:\Users\<Username>\` -> `C:\Users\<USER>\`) across all exported paths, command lines, and Registry keys, and separates benign standard startup entries (`OneDrive`, `Discord`, `Steam`, `EpicGamesLauncher`) from suspicious or game-path persistence entries.



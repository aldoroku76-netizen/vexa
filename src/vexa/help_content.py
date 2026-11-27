import ctypes
import importlib.util
import os
from typing import List, Tuple

from vexa.sec_auditor_core import (
    DIEC_CANDIDATES,
    HAS_PYWIN32,
    PEBEAR_CANDIDATES,
    PESIEVE_CANDIDATES,
    _resolve_engine_path,
)


def _is_user_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def collect_environment_readiness() -> str:
    """Run live local diagnostics for admin privilege, bundled native engines, and Python deps."""
    is_admin = _is_user_admin()
    diec_path = _resolve_engine_path(DIEC_CANDIDATES)
    pesieve_path = _resolve_engine_path(PESIEVE_CANDIDATES)
    pebear_path = _resolve_engine_path(PEBEAR_CANDIDATES)

    has_pefile = importlib.util.find_spec("pefile") is not None
    has_psutil = importlib.util.find_spec("psutil") is not None

    lines = [
        "[STATUS KESELURUHAN LINGKUNGAN SAAT INI (LIVE CHECK)]",
        f"- Hak Akses Administrator (UAC) : {'READY (Elevated Admin)' if is_admin else 'TERBATAS (Non-Admin // Jalankan Run as Administrator untuk Layer 3 & Defender HKLM)'}",
        f"- Engine Detect-It-Easy (diec)  : {'READY' if os.path.isfile(diec_path) else 'MISSING'} -> {diec_path}",
        f"- Engine PE-sieve64             : {'READY' if os.path.isfile(pesieve_path) else 'MISSING'} -> {pesieve_path}",
        f"- Engine PE-bear GUI            : {'READY' if os.path.isfile(pebear_path) else 'MISSING'} -> {pebear_path}",
        f"- Modul Python Forensik         : pefile={'OK' if has_pefile else 'MISSING'} | psutil={'OK' if has_psutil else 'MISSING'} | pywin32={'OK' if HAS_PYWIN32 else 'MISSING'}",
        "",
        "[APA YANG HARUS DISIAPKAN SEBELUM MEMAKAI VEXA]",
        "1. Folder / File Target dalam keadaan DIAM (At Rest):",
        "   - Ekstrak file game/crack ke folder khusus, JANGAN klik dua kali file .exe/.bat/.vbs target.",
        "2. Mode Administrator (UAC):",
        "   - Wajib jika ingin mengaudit proses aktif di Layer 3 (PE-sieve) dan membaca Registry HKLM Defender Exclusions di Layer 4.",
        "   - Untuk Layer 0/1/2 (SCAN FOLDER, Entropy, DIE, Headers, IAT) bisa berjalan normal meski Non-Admin.",
        "3. Lingkungan Uji Aman (Wajib bila ingin lanjut test menjalankan game/crack):",
        "   - Siapkan Windows Sandbox atau Virtual Machine (VMware/VirtualBox) dengan Snapshot sebelum menyentuh file mencurigakan.",
        "   - Putuskan internet / blokir koneksi Outbound di Firewall agar game offline tidak mengirim data ke luar bila ternyata Infostealer.",
        "4. Browser ke VirusTotal (Opsional tapi sangat disarankan):",
        "   - Siap dipakai untuk menempel hash SHA-256 hasil tombol [COPY SHA256] tanpa perlu upload ulang file game besar.",
        "5. Output Folder Write Access:",
        "   - Saat Layer 3 PE-sieve dijalankan, VEXA membuat subfolder ./forensic_dumps/pid_<PID>/ di folder kerja saat ini.",
    ]
    return "\n".join(lines)


HELP_TOPICS: List[Tuple[str, str]] = [
    ("01_PREP", "[01] PERSIAPAN & CEK SISTEM"),
    ("02_FEATURES", "[02] SEMUA FITUR & TOMBOL"),
    ("03_WORKFLOW", "[03] CARA PAKAI (STEP BY STEP)"),
    ("04_TABS", "[04] ARTI HASIL TAB [01]-[06]"),
    ("05_OUTPUT", "[05] HASIL EKSPOR & SKOR RISIKO"),
]


def get_help_topic_text(topic_id: str) -> str:
    """Return full Indonesian documentation text for the requested Help topic."""
    if topic_id == "01_PREP":
        return collect_environment_readiness()

    if topic_id == "02_FEATURES":
        return "\n".join([
            "[PENJELASAN LENGKAP SEMUA TOMBOL & FITUR DI VEXA]",
            "",
            "A. BARIS PERINTAH ATAS (TOP BAR - BARIS 1)",
            "- PE-BEAR       : Membuka binary di TARGET PE ke aplikasi disassembler/viewer PE-bear untuk analisis assembly/struktur header manual.",
            "- EXPORT JSON   : Menyimpan seluruh data telemetry mentah (single PE + folder triage + research_continuity) menjadi 1 file .json terstruktur.",
            "- EXPORT REPORT : Membuat 2 file laporan dokumentasi lengkap sekaligus (.md Markdown + .html visual gelap) yang mudah dipahami pemula maupun profesional.",
            "- RUN FULL AUDIT: Menjalankan Audit 4 Lapisan berurutan tanpa jeda (Layer 1 -> Layer 2 -> Layer 3 jika ada PID -> Layer 4) lalu mengisi Matriks Tab [05].",
            "- HELP [F1]     : Membuka panduan fitur interaktif dan diagnostik kesiapan environment ini (bisa dibuka kapan saja termasuk saat scan berjalan).",
            "",
            "B. BARIS TARGET & PROSES (TOP BAR - BARIS 2)",
            "- TARGET PE     : Kotak path binary (.exe / .dll / .sys) yang sedang dipilih untuk bedah mendalam.",
            "- BROWSE PE     : Memilih 1 file binary dari Windows Explorer.",
            "- SCAN FOLDER   : Memindai 1 folder game/crack PENUH secara rekursif ke semua subfolder (.exe, .dll, .sys, script, shortcut, serta konfigurasi .ini/.cfg/.toml crack) dan melewati aset media/pak raksasa.",
            "- PID (OPT)     : Nomor Process ID (angka) jika Anda ingin mengaudit proses program yang sedang berjalan di RAM.",
            "- PICK PROC     : Membuka daftar semua proses Windows yang sedang berjalan lengkap dengan kotak FILTER agar tidak perlu membuka Task Manager.",
            "",
            "C. PANEL TELEMETRI KIRI (LEFT RAIL)",
            "- TELEMETRY VERDICT : Status ringkas binary aktif (STANDBY // READY, CLEAN // LOW ANOMALY, PROTECTED // DRM / VM, THREAT // TAMPERED SIG, atau THREAT // HIGH RISK).",
            "- COPY SHA256       : Menyalin hash SHA-256 file TARGET PE ke clipboard untuk dicek ke VirusTotal.",
            "- 1. STATIC + DIE SCAN   : Layer 1 (SHA-256, Entropy per section, kurva 64-jendela & ukuran blok >=7.5 bit/byte Denuvo, Detect-It-Easy, dan Overlay).",
            "- 2. HEADER & IAT AUDIT  : Layer 2 (Mitigasi ASLR/DEP/CFG, verifikasi kriptografi WinVerifyTrust Authenticode vs Tampered, TLS Callback, dan Suspicious API di IAT).",
            "- 3. PE-SIEVE MEM SCAN   : Layer 3 (pe-sieve64.exe adaptif /data 2 lalu fallback /data 0 pada game raksasa agar tidak timeout palsu 0/0).",
            "- 4. TOKEN & REG AUDIT   : Layer 4 (Integrity Level, privilege, Ring-3 Loaded Modules & VirtualQueryEx RWX, Ring-1 .sys Drivers, Windows Security Posture, hosts, koneksi eksternal, dan Registry Run/Defender).",
            "",
            "D. TOMBOL TAMBAHAN DI DALAM TAB",
            "- COPY ROW (Tab [01])           : Menyalin detail section PE terpilih (VA, VSize, RawSize, Ratio, Entropy, MD5 64KB awal, Hex preview) ke clipboard.",
            "- EXPORT PE-BEAR DOC (Tab [02/03]) : Mengekspor dokumentasi struktur ala PE-bear lengkap (Headers, 16 DataDirs, Section Hdrs + V/R Delta, IAT/EAT, Debug PDB, Security Tab, SIG.txt & Capstone Disasm @ EP) ke .md + .html.",
            "- LOAD DUMP DIR (Tab [03])      : Memuat folder dump PE-sieve (mis. forensic_dumps/pid_3328) untuk mengorelasi dump_report.json, semua file .tag hook API, dan membedah dump PE VIRTUAL ke PE-bear Dossier.",
            "- INSPECT PE (Tab [06])         : Mengambil file .exe/.dll yang dipilih di tabel Folder Triage, memasukkannya ke TARGET PE, dan menjalankan Layer 1 + Layer 2 + VUNE otomatis (bisa juga double-click baris).",
            "",
            "E. LOADING PROGRESSION HUD (BAR BAWAH)",
            "- Menampilkan badge fase aktif (IDLE / DISCOVERY / PE_TRIAGE / DIE_SCAN / STAGE 1..4 / DONE), deskripsi file atau tahap yang sedang berjalan, persentase 0%-100%, progress bar hijau/oranye berdenyut, dan stopwatch real-time (00:XX.X).",
        ])

    if topic_id == "03_WORKFLOW":
        return "\n".join([
            "[CARA PAKAI VEXA - 3 SKENARIO RISET LENGKAP]",
            "",
            "=== SKENARIO 1: RISET 1 FOLDER GAME CRACK / PATCH PENUH (PALING AMAN) ===",
            "1. Pastikan file game sudah diekstrak tetapi JANGAN dijalankan terlebih dahulu.",
            "2. Klik [SCAN FOLDER] di bar atas (atau [SCAN GAME FOLDER] di layar awal).",
            "3. Pilih folder root game -> tunggu scan selesai -> VEXA otomatis membuka Tab [06] FOLDER.",
            "4. File paling berbahaya (CRITICAL / HIGH) otomatis ditaruh di baris paling atas.",
            "5. Klik setiap baris berwarna Merah/Kuning, baca kolom 'PEMULA NOTE' dan 'FINDINGS' di panel bawah.",
            "6. Untuk file .exe atau .dll mencurigakan, klik ganda barisnya (atau klik [INSPECT PE]) untuk membedah struktur section, IAT API, dan DIE signature.",
            "7. Klik [COPY SHA256] di panel kiri lalu cek reputasi hash di VirusTotal.",
            "8. Klik [EXPORT REPORT] untuk menyimpan laporan lengkap (.md + .html).",
            "",
            "=== SKENARIO 2: AUDIT MENDALAM 1 FILE (.EXE / .DLL / .SYS) ===",
            "1. Klik [BROWSE PE] dan pilih binary target (misal Setup.exe, Game.exe, atau version.dll).",
            "2. Klik [RUN FULL AUDIT] di kanan atas (tombol hijau lime).",
            "3. Periksa Tab [01] SECTIONS & ENTROPY (cari section RWX atau Overlay besar pada launcher kecil).",
            "4. Periksa Tab [02] HEADERS & IAT (cek apakah SIGNED = True/False dan apakah ada Flagged IAT Process_Injection / Ransomware / Credential).",
            "5. Periksa Tab [05] DRM VS MALWARE untuk melihat perbandingan skor DRM game vs indikasi Malware.",
            "",
            "=== SKENARIO 3: AUDIT PROSES GAME HIDUP DI SANDBOX / VM ===",
            "1. Jalankan game HANYA jika Layer 1-2 aman dan Anda berada di Windows Sandbox / VM.",
            "2. Saat game aktif berjalan, buka VEXA (Run as Admin) -> klik [PICK PROC].",
            "3. Ketik nama proses game pada kotak FILTER -> klik [SELECT PID].",
            "4. Klik [RUN FULL AUDIT] (atau tombol 3 & 4 di panel kiri).",
            "5. Periksa Tab [03] PE-SIEVE (apakah ada kode asing disuntikkan ke RAM) dan Tab [04] TOKEN & REG (apakah ada koneksi internet asing atau penambahan pengecualian Defender).",
        ])

    if topic_id == "04_TABS":
        return "\n".join([
            "[PENJELASAN HASIL YANG KELUAR DI MASING-MASING TAB [01] s/d [06]]",
            "",
            "1. TAB [01] SECTIONS & ENTROPY",
            "   - Banner atas menampilkan hasil Detect-It-Easy (compiler/packer seperti Microsoft MSVC, Denuvo, UPX, VMProtect), Entropi total (0.0-8.0), total MB blok >=7.5 bit/byte + kurva 64-jendela, serta status OVERLAY.",
            "   - Tabel section menampilkan VA, VSize, RSize, Entropy Bar [████░░], Permission (R/W/X), dan Verdict:",
            "     * NORMAL               : Section program biasa.",
            "     * ALERT: RWX (Merah)   : Area memori bisa Dibaca+Ditulis+Dieksekusi sekaligus. Sinyal kuat unpacker/shellcode malware.",
            "     * DRM_VM_CANDIDATE     : Section >50 MB dengan entropi >7.2 (ciri khas proteksi game seperti Denuvo).",
            "     * PACKED_OR_ENCRYPTED  : Section dengan entropi >7.2 (terkompresi/terenkripsi padat).",
            "     * VIRTUAL_UNPACK_STUB  : Ukuran mentah di disk 0 byte tetapi membesar di RAM saat dijalankan.",
            "   - Klik baris mana saja untuk melihat preview Hex 24 byte pertama & MD5 64KB secara instan di Inspector bawah.",
            "",
            "2. TAB [02] HEADERS & VUNE",
            "   - Menampilkan arsitektur (0x8664 = 64-bit, 0x14c = 32-bit), waktu kompilasi UTC, status verifikasi WinVerifyTrust Authenticode, Binary Identity (CompanyName, OriginalFilename, Manifest UAC), daftar VUNE kerentanan kompilasi (DEP/ASLR/CFG//GS/SafeSEH/Unsafe CRT/DLL Hijack Surface/Cleartext HTTP/Secret Token), serta verifikasi xrefs panggilan kode (.text FF 15/FF 25) dan bukti offset byte.",
            "   - Menyertakan blok `pe_bear_dossier` lengkap: Rich Header, 16 Data Directories, Section Hdrs (Raw/Virt/V-R Delta/Entropy), IAT per-DLL, EAT Exports, Debug CodeView PDB, PE-bear SIG.txt signature match, dan Capstone Disassembly @ EntryPoint (klik [EXPORT PE-BEAR DOC] untuk mengekspor .md + .html).",
            "",
            "3. TAB [03] PE-SIEVE",
            "   - Hasil scan memori hidup PID target oleh pe-sieve64.exe (otomatis /data 2 lalu fallback /data 0 jika timeout pada game ratusan MB).",
            "   - Indikator kritis: 'replaced' > 0 (Process Hollowing), 'iat_hooked' > 0 (pembajakan API), 'implanted_pe' / 'implanted_shc' > 0 (kode/shellcode disuntikkan). Jika berstatus 'timeout'/'error', laporan menegaskan scan tidak selesai (tidak pernah ditulis 0/0 bersih palsu).",
            "   - Otomatis membaca `dump_artifacts` (dump_report.json, seluruh log hook `.tag`, dan PE-bear dossier dari PE utama yang di-dump mode VIRTUAL); gunakan tombol [LOAD DUMP DIR] untuk memuat ulang folder `forensic_dumps/pid_<PID>` kapan saja.",
            "",
            "4. TAB [04] TOKEN & REG (DITAMBAH RING-3 MODULES/RWX & RING-1 DRIVERS/POSTURE)",
            "   - token_integrity_level & token_privileges : Level token (Medium/High/System) dan privilege (mis. SeDebugPrivilege).",
            "   - runtime_process_deep  : Daftar DLL bypass/unsigned yang termuat di proses target (setara System Informer Modules) & hasil VirtualQueryEx halaman memori berizin LIVE PAGE_EXECUTE_READWRITE (Private RWX unbacked).",
            "   - security_posture      : Kondisi Secure Boot, HVCI Memory Integrity, VBS, VulnerableDriverBlocklist, TestSigning & NoIntegrityChecks (syarat umum hypervisor bypass Ring -1).",
            "   - kernel_drivers        : Audit driver .sys aktif (EnumDeviceDrivers / driverquery /v fallback), mengecek driver di luar Windows, driver pihak ketiga, atau driver tanpa tanda tangan valid.",
            "   - network_connections / external_connections & hosts_file_entries : Socket aktif (dibedakan Local/LAN vs External Public IP) serta entri file Windows hosts.",
            "   - suspicious_open_files & registry_persistence : File di Temp/AppData/ProgramData + autostart Run & Defender Exclusions.",
            "",
            "5. TAB [05] PROOF & DRM",
            "   - Menampilkan Validation Ledger REA-style: memisahkan BUKTI TERVERIFIKASI (verified_threats) vs heuristik standar yang diturunkan (unverified_heuristics) agar EXE unsigned biasa tidak dianggap CRITICAL palsu, serta membandingkan skor DRM vs Malware terkalibrasi.",
            "",
            "6. TAB [06] FOLDER",
            "   - Kolom VUNES (xH/yM/zL) kini muncul di SETIAP file (PE, script, LNK, config), baik bersih maupun bertanda, lengkap dengan Status Detail (`UNSIGNED_APP_NO_PROOF`, `TAMPERED_BINARY`, `VERIFIED_MALICIOUS`, `VERIFIED_CLEAN`), detail VUNE, dan bukti offset/RVA.",
        ])

    return "\n".join([
        "[HASIL FILE EKSPOR & CARA MEMBACA SKOR RISIKO]",
        "",
        "A. FILE APA SAJA YANG DIHASILKAN OLEH VEXA?",
        "1. Tombol [EXPORT REPORT] menghasilkan 2 file sekaligus di lokasi pilihan Anda:",
        "   - <NamaFile>.md   : Laporan Markdown lengkap berisi Ringkasan Eksekutif, Panduan Pemula & Glosarium, Tabel Audit Folder & VUNE Semua File, Telemetri Lapis 1-4 (Static/Denuvo >7.5MB, Auth Tamper, VUNE, PE-sieve, Ring-3 Modules/RWX & Ring-1 Drivers/Posture), serta Seksi 4 Kontinuitas Riset & Next Steps.",
        "   - <NamaFile>.html : Halaman laporan offline bergaya gelap (aman dari injeksi XSS, siap dibuka di browser Chrome/Edge atau dicetak ke PDF dengan Ctrl+P).",
        "2. Tombol [EXPORT JSON] menghasilkan 1 file:",
        "   - <NamaFile>.json : Seluruh struktur data mentah audit termasuk VUNE per file, bukti offset, validation_ledger, dan blok terstruktur 'research_continuity'.",
        "3. Tombol [3. PE-SIEVE MEM SCAN] / [RUN FULL AUDIT] dengan PID aktif menghasilkan folder:",
        "   - ./forensic_dumps/pid_<PID>/scan_report.json dan file hasil dump (.dll / .exe / .shc) bila pe-sieve menemukan modul termodifikasi di RAM.",
        "",
        "B. ARTI TIER SKOR & STATUS VALIDASI (PROOF-GATED)",
        "- CRITICAL (65 - 100)    : HANYA muncul bila ADA BUKTI NYATA terverifikasi di byte file/memori (string destruktif vssadmin/stealer webhook dengan offset+RVA, penyamaran OriginalFilename, RWX + >1 xrefs injeksi antar-proses terverifikasi, sertifikat rusak + RWX/injeksi, atau PE-sieve implanted).",
        "- HIGH (35 - 64)         : Sertifikat rusak/tampered pasca-kompilasi (`TAMPERED_BINARY`), driver .sys di folder game, atau permukaan eksploitasi tinggi.",
        "- DRM_OR_PACKED (Skor <35 + VM/Packer): Ciri proteksi komersial (Denuvo/VMProtect) atau binary terkompresi tanpa bukti payload malware.",
        "- REVIEW (15 - 34)       : Perlu verifikasi manual, misal proxy DLL unsigned (`version.dll`, `steam_api64.dll`, `OnlineFix64.dll`), overlay besar, atau config crack `.ini`.",
        "- CLEAN (0 - 14)         : Termasuk `UNSIGNED_APP_NO_PROOF` (EXE/aplikasi tidak bertanda tangan resmi yang lolos pemeriksaan tanpa bukti jahat, namun tetap menampilkan VUNE kompilasi bila ada).",
    ])


def build_combined_help_markdown() -> str:
    """Export all Help topics as a single clean text block if copied or inspected in tests."""
    sections = []
    for tid, title in HELP_TOPICS:
        sections.append(f"=== {title} ===\n{get_help_topic_text(tid)}")
    return "\n\n".join(sections)

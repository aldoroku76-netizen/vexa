import hashlib
import itertools
import json
import math
import mmap
import os
import re
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

try:
    import winreg
except ImportError:
    winreg = None

import pefile
import psutil

try:
    import win32api
    import win32con
    import win32security
    HAS_PYWIN32 = True
except ImportError:
    HAS_PYWIN32 = False

from vexa.pe_bear_doc import extract_pe_bear_dossier, summarize_pesieve_dump_dir
from vexa.pe_deep_auditor import analyze_pe_vunes_and_proofs, is_benign_pki_or_schema_http
from vexa.utils.paths import get_external_bin_path
from vexa.win_forensics import (
    audit_live_process_memory_and_modules,
    audit_loaded_kernel_drivers,
    audit_windows_security_posture,
    classify_startup_and_defender_entries,
    read_hosts_file_entries,
    sanitize_username_paths,
    verify_authenticode_signature,
)

DIEC_CANDIDATES = (
    os.path.join("bin", "die", "diec.exe"),
    os.path.join("bin", "Detect It Easy", "diec.exe"),
)
PESIEVE_CANDIDATES = (
    os.path.join("bin", "pe-sieve", "pe-sieve64.exe"),
    os.path.join("bin", "pe-sieve64.exe"),
)
PEBEAR_CANDIDATES = (
    os.path.join("bin", "pe-bear", "PE-bear.exe"),
    os.path.join("bin", "PE - Bear", "PE-bear.exe"),
)

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _resolve_engine_path(candidates: Sequence[str]) -> str:
    """Resolve the first existing external engine executable via orchestrator or exe -> repo -> _MEIPASS."""
    from vexa.core.orchestrator import resolve_engine

    if candidates == DIEC_CANDIDATES:
        hit = resolve_engine("diec")
        if hit:
            return hit
    elif candidates == PESIEVE_CANDIDATES:
        from vexa.core.memory_scanner import resolve_pesieve_executable

        hit = resolve_pesieve_executable()
        if hit:
            return hit
    elif candidates == PEBEAR_CANDIDATES:
        hit = resolve_engine("pe-bear")
        if hit:
            return hit

    resolved = [get_external_bin_path(rel) for rel in candidates]
    for path in resolved:
        if os.path.isfile(path):
            return path
    return resolved[0]


SUSPICIOUS_IAT_APIS = {
    "Process_Injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtMapViewOfSection",
    ],
    "Ransomware_Crypto_File": [
        "CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "DeleteShadowCopies",
    ],
    "Credential_Phishing_Network": [
        "WinHttpOpen", "WinHttpSendRequest", "InternetOpenUrlA",
        "InternetOpenUrlW", "URLDownloadToFileW", "CredEnumerateW", "CryptUnprotectData",
    ],
    "Privilege_Persistence": [
        "AdjustTokenPrivileges", "OpenProcessToken", "RegSetValueExW",
        "CreateServiceW", "ShellExecuteExW",
    ],
    "Anti_Debug_DRM_Or_Evasion": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugStringW", "AddVectoredExceptionHandler",
    ],
}

PE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".asi", ".flt",
    ".addon", ".addon64", ".addon32", ".pyd",
}
SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf",
    ".py", ".pyw", ".reg",
}
SHORTCUT_EXTENSIONS = {".lnk", ".url"}
CONFIG_EXTENSIONS = {".ini", ".cfg", ".toml"}

STANDARD_PE_SECTIONS = {
    ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".bss",
    ".idata", ".edata", ".tls", ".xdata", "_rdata", ".didata", ".rodata",
    ".gfids", ".00cfg", ".crt", ".itext", ".orpc", ".sdata", ".ndis",
    "code", "data", "bss", "init", "page",
}

CRACK_PROXY_DLL_NAMES = {
    "version.dll", "winmm.dll", "dxgi.dll", "d3d8.dll", "d3d9.dll", "d3d11.dll", "dinput8.dll",
    "d3dcompiler_47.dll", "dbghelp.dll", "winhttp.dll", "wsock32.dll", "bink2w64.dll",
    "steam_api.dll", "steam_api64.dll", "steamclient64.dll", "eossdk-win64-shipping.dll",
    "eossdk-win32-shipping.dll", "galaxy64.dll", "uplay_r1_loader64.dll", "uplay_r2_loader64.dll",
    "uplay_r164.dll", "uplay_r264.dll", "onlinefix64.dll", "emp.dll", "voices38.dll",
    "customdll64.dll", "codex64.dll", "goldberg.dll", "anadius64.dll", "rld64.dll", "cpy64.dll",
}

CRACK_CONFIG_FILENAMES = {
    "steam_emu.ini", "coldclientloader.ini", "onlinefix.ini", "anadius.cfg",
    "cream_api.ini", "uplay_r1_loader.ini", "uplay_r2_loader.ini", "codex.ini",
    "goldberg_emulator.ini", "rune.ini", "tenoke.ini", "voices38.ini", "settings.ini",
}

SCRIPT_THREAT_RULES: Tuple[Tuple[str, int, str, str, re.Pattern[str]], ...] = (
    (
        "DEFENDER_EXCLUSION_TAMPER",
        45,
        "CRITICAL",
        "Attempts to add Windows Defender exclusion or disable real-time AV monitoring.",
        re.compile(r"(Add-MpPreference|Set-MpPreference|ExclusionPath|DisableRealtimeMonitoring)", re.IGNORECASE),
    ),
    (
        "SHADOW_COPY_WIPE",
        50,
        "CRITICAL",
        "Deletes Windows Volume Shadow Copies / recovery backups (classic Ransomware behavior).",
        re.compile(r"(vssadmin[^\r\n]*delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|bcdedit[^\r\n]*recoveryenabled\s+no)", re.IGNORECASE),
    ),
    (
        "ENCODED_OR_HIDDEN_SHELL",
        35,
        "HIGH",
        "Launches hidden or Base64-encoded PowerShell/command payload.",
        re.compile(r"(powershell[^\r\n]*(-enc\b|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden)|mshta\s+http)", re.IGNORECASE),
    ),
    (
        "REMOTE_STAGER_DOWNLOAD",
        30,
        "HIGH",
        "Downloads or executes remote code via curl/bitsadmin/certutil/Invoke-WebRequest.",
        re.compile(r"(Invoke-Expression|\bIEX\b|Invoke-WebRequest|\bIRM\b|DownloadString|DownloadFile|bitsadmin|certutil[^\r\n]*-urlcache)", re.IGNORECASE),
    ),
    (
        "PERSISTENCE_REG_TASK",
        25,
        "MEDIUM",
        "Establishes startup persistence via Scheduled Tasks or Run registry keys.",
        re.compile(r"(schtasks\s+/create|reg\s+add[^\r\n]*\\CurrentVersion\\Run)", re.IGNORECASE),
    ),
    (
        "REGISTRY_POLICY_TAMPER",
        25,
        "MEDIUM",
        "Modifies Windows Run autorun, Defender exclusions, or Image File Execution Options.",
        re.compile(r"\\(?:CurrentVersion\\Run|Windows Defender\\Exclusions|Image File Execution Options)", re.IGNORECASE),
    ),
    (
        "MEMORY_TRAINER_OR_WIN32_SCRIPT",
        20,
        "MEDIUM",
        "Script accesses process memory APIs, ctypes.windll, or local cheat/RPC trainer frameworks; inspect source code before executing.",
        re.compile(r"\b(WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|ctypes\.windll|pymem|FastMCP|memory_mod)\b", re.IGNORECASE),
    ),
    (
        "TEMP_APPDATA_STAGING",
        20,
        "MEDIUM",
        "Stages or executes binaries inside user TEMP or AppData directories.",
        re.compile(r"(%TEMP%|%APPDATA%|%LOCALAPPDATA%|\$env:TEMP|\$env:APPDATA)[^\r\n]*\.(exe|dll|ps1|bat|vbs)", re.IGNORECASE),
    ),
)


class InvalidPEFormatError(pefile.PEFormatError, ValueError):
    """Raised when a target file is not a valid Windows PE binary."""


class BinarySecurityAuditor:
    """High-performance, thread-safe PE & runtime memory forensic engine.

    Uses fast_load=True with lazy directory parsing, 4MB streaming SHA-256,
    mmap zero-copy section slicing, and stratified C-speed entropy sampling.
    """

    _instance_cache: Dict[str, "BinarySecurityAuditor"] = {}
    _cache_lock = threading.Lock()

    @classmethod
    def get_cached(cls, target_pe_path: str, dump_dir: str = "./forensic_dumps") -> "BinarySecurityAuditor":
        """Return a cached auditor keyed by (abspath, mtime), evicting stale PE handles."""
        abs_p = os.path.abspath(target_pe_path)
        mtime = os.path.getmtime(abs_p) if os.path.isfile(abs_p) else 0.0
        cache_key = f"{abs_p}::{mtime}"
        with cls._cache_lock:
            cached = cls._instance_cache.get(cache_key)
            if cached is not None:
                return cached
            for old in cls._instance_cache.values():
                old.close()
            cls._instance_cache.clear()
            fresh = cls(abs_p, dump_dir)
            cls._instance_cache[cache_key] = fresh
            return fresh

    def __init__(self, target_pe_path: str, dump_dir: str = "./forensic_dumps"):
        if not os.path.isfile(target_pe_path):
            raise FileNotFoundError(f"Target file not found: {target_pe_path}")
        self.target_pe_path = os.path.abspath(target_pe_path)
        self.dump_dir = os.path.abspath(dump_dir)
        os.makedirs(self.dump_dir, exist_ok=True)
        # Skip massive relocation/resource/debug tables initially for fast startup.
        try:
            self.pe = pefile.PE(self.target_pe_path, fast_load=True)
        except pefile.PEFormatError as exc:
            raise InvalidPEFormatError(
                f"Not a valid Windows PE binary ({self.target_pe_path}): {exc}"
            ) from exc
        self._directories_parsed = False
        self._parse_lock = threading.Lock()

    def close(self) -> None:
        if getattr(self, "pe", None) is not None:
            try:
                self.pe.close()
            except Exception:
                pass
            self.pe = None

    def __enter__(self) -> "BinarySecurityAuditor":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _ensure_directories_parsed(self) -> None:
        with self._parse_lock:
            if self._directories_parsed:
                return
            dirs = [
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            ]
            self.pe.parse_data_directories(directories=dirs)
            self._directories_parsed = True

    @staticmethod
    def calculate_shannon_entropy(data: Union[bytes, bytearray, memoryview], max_sample_bytes: int = 262144) -> float:
        """Compute C-speed Shannon entropy with 256KB (64x4KB) stratified sampling for large buffers."""
        n = len(data)
        if n == 0:
            return 0.0

        if n > max_sample_bytes:
            num_chunks = 64
            chunk_size = max(1, max_sample_bytes // num_chunks)
            step = max(1, n // num_chunks)
            sampled = bytearray(num_chunks * chunk_size)
            own_mv = not isinstance(data, memoryview)
            mv = data if isinstance(data, memoryview) else memoryview(data)
            filled_len = 0
            try:
                for i in range(num_chunks):
                    start = min(i * step, max(0, n - chunk_size))
                    end = min(start + chunk_size, n)
                    span = end - start
                    with mv[start:end] as chunk_view:
                        sampled[filled_len : filled_len + span] = chunk_view
                    filled_len += span
            finally:
                if own_mv:
                    mv.release()
            b_target = bytes(sampled[:filled_len])
            total = filled_len
        else:
            b_target = data if isinstance(data, bytes) else bytes(data)
            total = n

        if total == 0:
            return 0.0

        entropy = 0.0
        for b in range(256):
            c = b_target.count(b)
            if c:
                p = c / total
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    @staticmethod
    def make_entropy_bar(entropy: float, width: int = 10) -> str:
        filled = max(0, min(width, int(round((entropy / 8.0) * width))))
        return f"[{'█' * filled}{'░' * (width - filled)}] {entropy:.4f}"

    @classmethod
    def compute_entropy_profile(
        cls,
        data: Union[bytes, bytearray, memoryview],
        windows: int = 16,
        window_bytes: int = 8192,
    ) -> Dict[str, Any]:
        """Compute a fast multi-window Shannon entropy curve to spot Denuvo (>7.5 bit/byte) blocks."""
        n = len(data)
        if n == 0:
            return {"windows": [], "sparkline": "", "max_entropy": 0.0, "high_entropy_windows_75": 0}
        own_mv = not isinstance(data, memoryview)
        mv = data if isinstance(data, memoryview) else memoryview(data)
        glyphs = "▁▂▃▄▅▆▇█"
        vals: List[float] = []
        try:
            count = min(windows, max(1, (n + window_bytes - 1) // window_bytes))
            step = max(1, (n - window_bytes) // max(1, count - 1)) if n > window_bytes else 0
            for idx in range(count):
                start = min(idx * step, max(0, n - window_bytes)) if n > window_bytes else 0
                end = min(start + window_bytes, n)
                with mv[start:end] as slice_mv:
                    h = cls.calculate_shannon_entropy(slice_mv, max_sample_bytes=window_bytes)
                vals.append(round(h, 3))
        finally:
            if own_mv:
                mv.release()
        spark = "".join(glyphs[min(7, max(0, int((v / 8.0) * 7.99)))] for v in vals)
        return {
            "window_values": vals,
            "sparkline": spark,
            "max_entropy": max(vals, default=0.0),
            "high_entropy_windows_75": sum(1 for v in vals if v >= 7.5),
        }

    @staticmethod
    def run_diec_for_path(target_path: str) -> Dict[str, Any]:
        diec_exe = _resolve_engine_path(DIEC_CANDIDATES)
        if not os.path.isfile(diec_exe):
            return {"status": "missing_binary", "expected_path": diec_exe}
        die_dir = os.path.dirname(diec_exe)
        try:
            cmd = [diec_exe, "-j", "-d", target_path]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                cwd=die_dir,
                timeout=25,
                creationflags=CREATE_NO_WINDOW,
            )
            out = proc.stdout.strip()
            if proc.returncode != 0 and not out:
                return {"status": "error", "returncode": proc.returncode, "message": proc.stderr.strip() or "diec error"}
            return json.loads(out) if out.startswith("{") else {"raw": out}
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "message": "DIE scan timed out after 25s on large binary"}
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def run_diec_signature_scan(self) -> Dict[str, Any]:
        return self.run_diec_for_path(self.target_pe_path)

    @staticmethod
    def _classify_section_flags(
        sec_entropy: float,
        raw_sz: int,
        vsize: int,
        chars: int,
        sec_name: str = "",
    ) -> Tuple[str, str]:
        is_r = bool(chars & 0x40000000)
        is_w = bool(chars & 0x80000000)
        is_x = bool(chars & 0x20000000)
        perms_str = f"{'R' if is_r else '-'}{'W' if is_w else '-'}{'X' if is_x else '-'}"
        sname_low = sec_name.strip().lower()

        classification = "NORMAL"
        if is_w and is_x:
            classification = "ALERT: RWX (Self-Modifying / Packer / Shellcode)"
        elif sec_entropy > 7.2 and raw_sz > 50 * 1024 * 1024:
            classification = "DRM_VM_CANDIDATE (High Entropy Large VM Section)"
        elif sec_entropy >= 7.5 and sname_low != ".rsrc":
            classification = "HIGH_ENTROPY_GT_7.5 (Encrypted / Denuvo / Packed)"
        elif sec_entropy > 7.2:
            if sname_low == ".rsrc":
                classification = "RESOURCE_COMPRESSED (Icons / Embedded Assets > 7.2)"
            else:
                classification = "PACKED_OR_ENCRYPTED (Entropy > 7.2)"
        elif vsize > 0 and raw_sz == 0:
            classification = "VIRTUAL_UNPACK_STUB (RawSize = 0)"
        elif sname_low and sname_low not in STANDARD_PE_SECTIONS and (is_x or sec_entropy > 6.8):
            classification = f"NON_STANDARD_SECTION ({sec_name})"
        return perms_str, classification

    @staticmethod
    def _check_authenticode_present(pe: pefile.PE, file_size: int) -> bool:
        try:
            sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
            return bool(0 < sec_dir.VirtualAddress < file_size and sec_dir.Size > 8)
        except (IndexError, AttributeError):
            return False

    @staticmethod
    def _extract_tls_callbacks(pe: pefile.PE) -> List[str]:
        opt = pe.OPTIONAL_HEADER
        is_pe64 = opt.Magic == 0x20B
        tls_callbacks: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            try:
                cb_table_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
                callback_rva = cb_table_va - opt.ImageBase
                ptr_size = 8 if is_pe64 else 4
                if callback_rva > 0:
                    for idx in range(16):
                        rva = callback_rva + (idx * ptr_size)
                        cb_addr = pe.get_qword_at_rva(rva) if is_pe64 else pe.get_dword_at_rva(rva)
                        if not cb_addr:
                            break
                        tls_callbacks.append(hex(cb_addr))
            except Exception:
                pass
        return tls_callbacks

    @staticmethod
    def _extract_flagged_iat(pe: pefile.PE) -> Tuple[List[str], Dict[str, List[str]]]:
        flagged_imports: Dict[str, List[str]] = {k: [] for k in SUSPICIOUS_IAT_APIS}
        imported_dlls: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore")
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name.decode("utf-8", errors="ignore")
                        func_lower = func_name.lower()
                        for category, api_list in SUSPICIOUS_IAT_APIS.items():
                            if any(api.lower() in func_lower for api in api_list):
                                flagged_imports[category].append(f"{dll_name}!{func_name}")
        return imported_dlls, {k: v for k, v in flagged_imports.items() if v}

    @staticmethod
    def _extract_die_protections(die_scan: Optional[Dict[str, Any]]) -> List[str]:
        if not isinstance(die_scan, dict) or "detects" not in die_scan:
            return []
        prots: List[str] = []
        for det in die_scan.get("detects", []):
            for val in det.get("values", []):
                vtype = str(val.get("type", "")).lower()
                s = str(val.get("string", "")) or str(val.get("name", ""))
                if vtype in ("protection", "packer", "protector", "crypter") and s:
                    prots.append(s)
        return prots

    def analyze_static_and_entropy(self) -> Dict[str, Any]:
        file_size = os.path.getsize(self.target_pe_path)
        sha256_hasher = hashlib.sha256()
        md5_hasher = hashlib.md5()

        # Stream SHA-256 and MD5 in 4MB chunks to bound RAM and keep UI responsive on 500MB+ files.
        with open(self.target_pe_path, "rb") as f:
            while chunk := f.read(4 * 1024 * 1024):
                sha256_hasher.update(chunk)
                md5_hasher.update(chunk)
            sha256_hash = sha256_hasher.hexdigest()
            md5_hash = md5_hasher.hexdigest()

            overall_entropy = 0.0
            entropy_profile: Dict[str, Any] = {"window_values": [], "sparkline": "", "max_entropy": 0.0, "high_entropy_windows_75": 0}
            sections_report: List[Dict[str, Any]] = []
            sections_gt_75: List[Dict[str, Any]] = []
            high_entropy_gt75_bytes = 0
            overlay_info: Dict[str, Any] = {"present": False, "size": 0, "entropy": 0.0}

            if file_size > 0:
                f.seek(0)
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    with memoryview(mm) as root_mv:
                        overall_entropy = self.calculate_shannon_entropy(root_mv)
                        entropy_profile = self.compute_entropy_profile(root_mv, windows=16)
                        for idx, section in enumerate(self.pe.sections):
                            sec_name = section.Name.decode("utf-8", errors="ignore").strip("\x00") or f"SEC_{idx}"
                            raw_ptr = section.PointerToRawData
                            raw_sz = section.SizeOfRawData
                            slice_end = min(raw_ptr + raw_sz, file_size)

                            if raw_sz > 0 and 0 <= raw_ptr < file_size and slice_end > raw_ptr:
                                with root_mv[raw_ptr:slice_end] as sec_mv:
                                    sec_entropy = self.calculate_shannon_entropy(sec_mv)
                                    with sec_mv[:24] as head_mv:
                                        head_hex = bytes(head_mv).hex(" ").upper()
                                    with sec_mv[:65536] as md5_mv:
                                        sec_md5_fast = hashlib.md5(md5_mv).hexdigest()
                            else:
                                sec_entropy = 0.0
                                head_hex = "EMPTY (VIRTUAL ONLY)"
                                sec_md5_fast = "0" * 32

                            perms_str, classification = self._classify_section_flags(
                                sec_entropy, raw_sz, section.Misc_VirtualSize, section.Characteristics, sec_name=sec_name
                            )

                            if sec_entropy >= 7.5 and sec_name.lower() != ".rsrc" and raw_sz > 0:
                                high_entropy_gt75_bytes += raw_sz
                                sections_gt_75.append({"name": sec_name, "rsize": raw_sz, "entropy": sec_entropy})

                            v_ratio = round(section.Misc_VirtualSize / raw_sz, 2) if raw_sz > 0 else 0.0

                            sections_report.append({
                                "index": idx,
                                "name": sec_name,
                                "va": hex(section.VirtualAddress),
                                "raw_offset": raw_ptr,
                                "vsize": section.Misc_VirtualSize,
                                "rsize": raw_sz,
                                "entropy": sec_entropy,
                                "entropy_bar": self.make_entropy_bar(sec_entropy),
                                "perms": perms_str,
                                "verdict": classification,
                                "inspector_detail": (
                                    f"SEC[{idx}] {sec_name} // VA: {hex(section.VirtualAddress)} | "
                                    f"VSize: {section.Misc_VirtualSize:,} B | RawSize: {raw_sz:,} B (Ratio: {v_ratio}x) | "
                                    f"Perms: {perms_str} | Entropy: {sec_entropy}/8.0 | "
                                    f"Head64K-MD5: {sec_md5_fast[:16]}... | Hex[0:24]: {head_hex}"
                                ),
                            })

                        overlay_offset = self.pe.get_overlay_data_start_offset()
                        if overlay_offset is not None and 0 <= overlay_offset < file_size:
                            with root_mv[overlay_offset:] as ov_mv:
                                overlay_info = {
                                    "present": True,
                                    "offset": hex(overlay_offset),
                                    "size": len(ov_mv),
                                    "entropy": self.calculate_shannon_entropy(ov_mv),
                                }

        die_scan = self.run_diec_signature_scan()
        die_protections = self._extract_die_protections(die_scan)
        denuvo_residual = (
            any("denuvo" in p.lower() for p in die_protections)
            or high_entropy_gt75_bytes >= 20 * 1024 * 1024
            or any("DRM_VM_CANDIDATE" in s.get("verdict", "") for s in sections_report)
        )

        self._last_sections_summary = sections_report
        return {
            "file_path": self.target_pe_path,
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "md5": md5_hash,
            "overall_entropy": overall_entropy,
            "entropy_profile": entropy_profile,
            "sections_gt_75": sections_gt_75,
            "high_entropy_gt75_bytes": high_entropy_gt75_bytes,
            "high_entropy_gt75_mb": round(high_entropy_gt75_bytes / (1024 * 1024), 2),
            "die_protections": die_protections,
            "denuvo_residual_likely": denuvo_residual,
            "die_scan": die_scan,
            "sections": sections_report,
            "overlay": overlay_info,
        }

    def inspect_pe_headers(self) -> Dict[str, Any]:
        self._ensure_directories_parsed()
        opt = self.pe.OPTIONAL_HEADER
        file_hdr = self.pe.FILE_HEADER
        dll_chars = opt.DllCharacteristics

        mitigations = {
            "ASLR": bool(dll_chars & 0x0040),
            "HighEntropyVA": bool(dll_chars & 0x0020),
            "DEP_NX": bool(dll_chars & 0x0100),
            "CFG": bool(dll_chars & 0x4000),
            "ForceIntegrity": bool(dll_chars & 0x0080),
        }

        tls_callbacks = self._extract_tls_callbacks(self.pe)
        imported_dlls, flagged_iat = self._extract_flagged_iat(self.pe)
        all_apis_set = set()
        if hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        all_apis_set.add(imp.name.decode("utf-8", errors="ignore"))
        all_imported_apis = sorted(all_apis_set)[:2000]
        imported_api_count = len(all_apis_set)
        try:
            imphash = self.pe.get_imphash() or ""
        except Exception:
            imphash = ""
        file_size = os.path.getsize(self.target_pe_path)
        has_sec_dir = self._check_authenticode_present(self.pe, file_size)
        sig_info = verify_authenticode_signature(self.target_pe_path, has_sec_dir_hint=has_sec_dir)

        ep_rva = opt.AddressOfEntryPoint
        ep_sec = "OUTSIDE_SECTIONS"
        rwx_secs: List[str] = []
        non_standard_secs: List[str] = []
        for idx, sec in enumerate(self.pe.sections):
            sn = sec.Name.decode("utf-8", errors="ignore").strip("\x00") or f"SEC_{idx}"
            span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if sec.VirtualAddress <= ep_rva < (sec.VirtualAddress + span):
                ep_sec = sn
            if (sec.Characteristics & 0x80000000) and (sec.Characteristics & 0x20000000):
                rwx_secs.append(sn)
            sn_low = sn.lower()
            if sn_low and sn_low not in STANDARD_PE_SECTIONS and ((sec.Characteristics & 0x20000000) != 0):
                non_standard_secs.append(sn)

        deep_res: Dict[str, Any] = {
            "binary_identity": {},
            "iat_xref_validation": {},
            "vulnerabilities": [],
            "vune_counts": {"total": 0, "high": 0, "medium": 0, "low": 0},
            "evidence_proofs": [],
            "critical_proof_count": 0,
            "high_proof_count": 0,
            "detected_urls": [],
        }
        pe_bear_dossier: Dict[str, Any] = {}
        if file_size > 0:
            try:
                with open(self.target_pe_path, "rb") as f:
                    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                        with memoryview(mm) as root_mv:
                            deep_res = analyze_pe_vunes_and_proofs(
                                self.pe,
                                root_mv,
                                self.target_pe_path,
                                file_size,
                                sig_info["trusted_valid"],
                                sig_info,
                                flagged_iat,
                                imported_dlls,
                                rwx_secs,
                                deep_string_scan=True,
                            )
                            pe_bear_dossier = extract_pe_bear_dossier(
                                self.pe,
                                root_mv,
                                self.target_pe_path,
                                file_size,
                                sig_info,
                                sections_summary=getattr(self, "_last_sections_summary", None),
                                tls_callbacks=tls_callbacks,
                            )
            except Exception:
                pass

        return {
            "arch": hex(file_hdr.Machine),
            "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(file_hdr.TimeDateStamp)),
            "image_base": hex(opt.ImageBase),
            "authenticode_present": has_sec_dir,
            "authenticode_valid": sig_info["trusted_valid"],
            "signature_status": sig_info["status"],
            "signature_tampered": sig_info["tampered"],
            "signer_subject": sig_info["signer_subject"],
            "signature_winerror": sig_info["winerror_hex"],
            "entry_point_rva": hex(ep_rva),
            "entry_point_section": ep_sec,
            "entry_point_outside_text": ep_sec not in (".text", "CODE"),
            "mitigations": mitigations,
            "tls_callbacks": tls_callbacks,
            "imported_dll_count": len(imported_dlls),
            "imported_dlls": imported_dlls[:100],
            "imported_api_count": imported_api_count,
            "imported_apis": all_imported_apis,
            "imphash": imphash,
            "flagged_iat": flagged_iat,
            "rwx_sections": rwx_secs,
            "non_standard_sections": non_standard_secs,
            "binary_identity": deep_res["binary_identity"],
            "iat_xref_validation": deep_res["iat_xref_validation"],
            "vulnerabilities": deep_res["vulnerabilities"],
            "vune_counts": deep_res["vune_counts"],
            "evidence_proofs": deep_res["evidence_proofs"],
            "critical_proof_count": deep_res["critical_proof_count"],
            "high_proof_count": deep_res["high_proof_count"],
            "detected_urls": deep_res["detected_urls"],
            "pe_bear_dossier": pe_bear_dossier,
        }

    @staticmethod
    def _parse_pesieve_output(stdout_str: str, stderr_str: str, rc: int, pid_dump_dir: str, profile: str) -> Dict[str, Any]:
        dump_artifacts = (
            summarize_pesieve_dump_dir(pid_dump_dir)
            if pid_dump_dir and os.path.isdir(pid_dump_dir)
            else {"present": False}
        )
        json_start = stdout_str.find("{")
        if json_start != -1:
            return {
                "status": "ok",
                "scan_profile": profile,
                "returncode": rc,
                "dump_dir": pid_dump_dir,
                "report": json.loads(stdout_str[json_start:]),
                "dump_artifacts": dump_artifacts,
            }
        report_file = os.path.join(pid_dump_dir, "scan_report.json")
        if os.path.isfile(report_file):
            with open(report_file, encoding="utf-8", errors="replace") as rf:
                return {
                    "status": "ok",
                    "scan_profile": profile,
                    "returncode": rc,
                    "dump_dir": pid_dump_dir,
                    "report": json.load(rf),
                    "dump_artifacts": dump_artifacts,
                }
        return {
            "status": "raw",
            "scan_profile": profile,
            "returncode": rc,
            "dump_dir": pid_dump_dir,
            "output": stdout_str,
            "stderr": stderr_str,
            "dump_artifacts": dump_artifacts,
        }

    @classmethod
    def load_pesieve_dump_directory(cls, dump_dir_or_report: str) -> Dict[str, Any]:
        """Load an existing PE-sieve pid_<PID> dump directory (scan_report.json + dump_report.json + .tag + dumped PE)."""
        target = os.path.abspath(str(dump_dir_or_report or "").strip())
        abs_dir = os.path.dirname(target) if os.path.isfile(target) else target
        if not abs_dir or not os.path.isdir(abs_dir):
            return {"status": "error", "dump_dir": abs_dir, "message": f"Directory not found: {abs_dir}"}

        report_data: Dict[str, Any] = {}
        report_file = os.path.join(abs_dir, "scan_report.json")
        if os.path.isfile(report_file):
            try:
                with open(report_file, "r", encoding="utf-8", errors="replace") as rf:
                    report_data = json.load(rf)
            except Exception as exc:
                return {"status": "error", "dump_dir": abs_dir, "message": f"Failed to parse scan_report.json: {exc}"}

        dump_artifacts = summarize_pesieve_dump_dir(abs_dir)
        has_dump_evidence = bool(
            report_data
            or dump_artifacts.get("dumped_pe_count")
            or dump_artifacts.get("dumped_shellcode_count")
            or dump_artifacts.get("hooked_modules_with_api_tags")
        )
        if not has_dump_evidence:
            return {
                "status": "error",
                "dump_dir": abs_dir,
                "message": f"Tidak ada scan_report.json, dump_report.json, atau .tag hooks di {abs_dir}",
            }

        return {
            "status": "ok" if report_data else "raw_dump_only",
            "scan_profile": "loaded_pesieve_dump_dir",
            "returncode": 0,
            "dump_dir": abs_dir,
            "report": report_data,
            "dump_artifacts": dump_artifacts,
        }

    @staticmethod
    def classify_pesieve_result(res: Optional[Dict[str, Any]]) -> str:
        """Classify PE-sieve execution outcome for academic/DFIR reporting."""
        if not isinstance(res, dict) or not res:
            return "Not Run"
        explicit = str(res.get("failure_classification") or "").strip()
        if explicit and explicit != "Not Run":
            return explicit
        status = str(res.get("status") or "").lower().strip()
        if status in ("timeout", "ok_partial_timeout"):
            return "Timeout [Large RWX Process]"
        if status == "skipped":
            return "Skipped [No Live PID]"
        if status == "missing_binary":
            return "Missing Binary"
        if status == "access_denied":
            return "Access Denied [Ring-0 Anti-Cheat Block]"

        msg_blob = " ".join(
            str(res.get(k) or "") for k in ("message", "stderr", "output", "reason")
        ).lower()
        rc = res.get("returncode")
        access_denied_tokens = (
            "access is denied",
            "access denied",
            "cannot open",
            "could not open",
            "failed to open",
            "openprocess",
            "error: 5",
            "0x5",
            "0xc0000022",
            "protected process",
            "anti-cheat",
            "insufficient privileges",
        )
        if any(tok in msg_blob for tok in access_denied_tokens) or (
            status in ("raw", "error") and rc in (5, -1, 0xC0000022) and not res.get("report")
        ):
            return "Access Denied [Ring-0 Anti-Cheat Block]"

        if status == "ok" or (
            status == "raw_dump_only" and (res.get("dump_artifacts") or {}).get("present")
        ):
            return "Completed"
        return f"Error [{status or 'unknown'}]"

    @classmethod
    def scan_pid_pesieve(
        cls,
        pid: int,
        dump_dir: str = "./forensic_dumps",
        dump_mode: int = 1,
        timeout_s: int = 150,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        primary_timeout = max(1, int(timeout_s))
        fallback_timeout = min(60, max(30, primary_timeout // 2))

        pesieve_exe = _resolve_engine_path(PESIEVE_CANDIDATES)
        if not os.path.isfile(pesieve_exe):
            out = {
                "status": "missing_binary",
                "expected_path": pesieve_exe,
                "scan_duration_seconds": round(time.perf_counter() - t0, 2),
                "timeout_limit_seconds": primary_timeout,
            }
            out["failure_classification"] = cls.classify_pesieve_result(out)
            return out

        pid_dump_dir = os.path.abspath(os.path.join(dump_dir, f"pid_{pid}"))
        os.makedirs(pid_dump_dir, exist_ok=True)
        pesieve_dir = os.path.dirname(pesieve_exe)

        # Primary scan: /data 2 skips gigabytes of non-exec DEP assets on large games while scanning code, shellcode, IAT & threads.
        profiles = [
            (
                "exec_threads_iat (/data 2 /shellc 3 /iat 3 /threads)",
                [
                    pesieve_exe, "/pid", str(pid), "/data", "2", "/shellc", "3",
                    "/iat", "3", "/threads", "/dmode", str(dump_mode), "/jlvl", "1",
                    "/quiet", "/dir", pid_dump_dir, "/json",
                ],
                primary_timeout,
            ),
            (
                "fast_exec_fallback (/data 0 /shellc 1 /iat 1)",
                [
                    pesieve_exe, "/pid", str(pid), "/data", "0", "/shellc", "1",
                    "/iat", "1", "/dmode", str(dump_mode), "/jlvl", "1",
                    "/quiet", "/dir", pid_dump_dir, "/json",
                ],
                fallback_timeout,
            ),
        ]

        last_timeout_msg = ""
        for profile_name, cmd, prof_timeout_s in profiles:
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    cwd=pesieve_dir,
                    timeout=prof_timeout_s,
                    creationflags=CREATE_NO_WINDOW,
                )
                out = cls._parse_pesieve_output(
                    proc.stdout.strip(), proc.stderr.strip(), proc.returncode, pid_dump_dir, profile_name
                )
                out["scan_duration_seconds"] = round(time.perf_counter() - t0, 2)
                out["timeout_limit_seconds"] = prof_timeout_s
                classification = cls.classify_pesieve_result(out)
                out["failure_classification"] = classification
                if classification == "Access Denied [Ring-0 Anti-Cheat Block]":
                    out["status"] = "access_denied"
                    if not out.get("message"):
                        out["message"] = (
                            f"PE-sieve access denied while inspecting PID {pid} "
                            "(likely blocked by Ring-0 anti-cheat kernel driver or Protected Process Light)."
                        )
                return out
            except subprocess.TimeoutExpired:
                last_timeout_msg = f"pe-sieve ({profile_name}) timed out after {prof_timeout_s}s on PID {pid}"
                report_file = os.path.join(pid_dump_dir, "scan_report.json")
                if os.path.isfile(report_file):
                    try:
                        with open(report_file, encoding="utf-8") as rf:
                            out = {
                                "status": "ok_partial_timeout",
                                "scan_profile": profile_name,
                                "returncode": -1,
                                "dump_dir": pid_dump_dir,
                                "report": json.load(rf),
                                "dump_artifacts": summarize_pesieve_dump_dir(pid_dump_dir),
                                "message": last_timeout_msg,
                                "scan_duration_seconds": round(time.perf_counter() - t0, 2),
                                "timeout_limit_seconds": prof_timeout_s,
                                "failure_classification": "Timeout [Large RWX Process]",
                            }
                            return out
                    except Exception:
                        pass
            except Exception as exc:
                out = {
                    "status": "error",
                    "scan_profile": profile_name,
                    "message": str(exc),
                    "scan_duration_seconds": round(time.perf_counter() - t0, 2),
                    "timeout_limit_seconds": prof_timeout_s,
                }
                out["failure_classification"] = cls.classify_pesieve_result(out)
                return out

        return {
            "status": "timeout",
            "message": last_timeout_msg or f"pe-sieve timed out on PID {pid}",
            "dump_dir": pid_dump_dir,
            "scan_duration_seconds": round(time.perf_counter() - t0, 2),
            "timeout_limit_seconds": primary_timeout,
            "failure_classification": "Timeout [Large RWX Process]",
        }

    def scan_process_memory_pesieve(self, pid: int, dump_mode: int = 1, timeout_s: int = 150) -> Dict[str, Any]:
        return self.scan_pid_pesieve(pid, dump_dir=self.dump_dir, dump_mode=dump_mode, timeout_s=timeout_s)

    @staticmethod
    def _is_local_or_private_ip(addr_port: str) -> bool:
        if not addr_port or addr_port in ("-", "LISTEN"):
            return True
        host = addr_port.rsplit(":", 1)[0].strip("[]")
        if host in ("127.0.0.1", "::1", "0.0.0.0", "::"):
            return True
        if host.startswith(("127.", "10.", "192.168.", "169.254.", "fe80:")):
            return True
        if host.startswith("172."):
            parts = host.split(".")
            if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
                return True
        return False

    @staticmethod
    def _decode_integrity_level(token_handle: Any) -> str:
        try:
            sid_and_attr = win32security.GetTokenInformation(token_handle, win32security.TokenIntegrityLevel)
            sid = sid_and_attr[0]
            rid = sid.GetSubAuthority(sid.GetSubAuthorityCount() - 1)
            if rid < 0x1000:
                return f"Untrusted ({hex(rid)})"
            if rid < 0x2000:
                return f"Low ({hex(rid)})"
            if rid < 0x3000:
                return f"Medium ({hex(rid)})"
            if rid < 0x4000:
                return f"High/Admin ({hex(rid)})"
            return f"System ({hex(rid)})"
        except Exception:
            return "Unknown"

    @classmethod
    def audit_system_and_token(
        cls,
        pid: Optional[int] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
        target_path: str = "",
    ) -> Dict[str, Any]:
        if progress_cb:
            progress_cb("LAYER 4 // Reading hosts file, Windows Defender/VBS posture & Ring-1 drivers...")
        result: Dict[str, Any] = {
            "token_integrity_level": "-",
            "token_privileges": [],
            "network_connections": [],
            "external_connections": [],
            "suspicious_open_files": [],
            "registry_persistence": {},
            "hosts_file_entries": read_hosts_file_entries(),
            "security_posture": audit_windows_security_posture(),
            "kernel_drivers": audit_loaded_kernel_drivers(),
            "runtime_process_deep": None,
        }
        if progress_cb:
            progress_cb("LAYER 4 // Checking Autorun & Defender Registry persistence hives...")

        if winreg is not None:
            reg_targets = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
                    "Defender_Exclusions",
                ),
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
                    "Defender_Active_Exclusions",
                ),
            ]
            for root, subkey, label in reg_targets:
                entries: Dict[str, str] = {}
                try:
                    with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                        for i in range(64):
                            try:
                                name, val, _ = winreg.EnumValue(k, i)
                                entries[name] = str(val)[:260]
                            except OSError:
                                break
                except OSError as e:
                    entries["_access"] = f"Locked/Empty ({e})"
                result["registry_persistence"][label] = entries

        result["registry_classification"] = classify_startup_and_defender_entries(
            result["registry_persistence"],
            target_path=target_path,
        )

        if pid is None:
            return result

        if HAS_PYWIN32:
            ph = None
            th = None
            try:
                pqi = getattr(win32con, "PROCESS_QUERY_INFORMATION", 0x0400)
                pqli = getattr(win32con, "PROCESS_QUERY_LIMITED_INFORMATION", 0x1000)
                try:
                    ph = win32api.OpenProcess(pqi, False, pid)
                except Exception:
                    ph = win32api.OpenProcess(pqli, False, pid)
                th = win32security.OpenProcessToken(ph, win32security.TOKEN_QUERY)
                result["token_integrity_level"] = cls._decode_integrity_level(th)
                for luid, attr in win32security.GetTokenInformation(th, win32security.TokenPrivileges):
                    pname = win32security.LookupPrivilegeName(None, luid)
                    enabled = bool(
                        attr & (win32security.SE_PRIVILEGE_ENABLED | win32security.SE_PRIVILEGE_ENABLED_BY_DEFAULT)
                    )
                    result["token_privileges"].append({"privilege": pname, "enabled": enabled})
            except Exception as e:
                result["token_privileges"].append({"error": str(e)})
            finally:
                if th is not None:
                    win32api.CloseHandle(th)
                if ph is not None:
                    win32api.CloseHandle(ph)

        try:
            p = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, OSError) as e:
            result["process_audit_error"] = str(e)
            return result

        try:
            conns = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
            for conn in itertools.islice(conns, 80):
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-"
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "LISTEN"
                is_local = cls._is_local_or_private_ip(raddr)
                conn_obj = {
                    "local": laddr,
                    "remote": raddr,
                    "status": conn.status,
                    "scope": "LOCAL_OR_LAN" if is_local else "EXTERNAL_PUBLIC",
                }
                result["network_connections"].append(conn_obj)
                if not is_local:
                    result["external_connections"].append(conn_obj)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError) as e:
            result["network_error"] = str(e)

        watch_dirs = ("temp", "appdata", "programdata", "startup", "tasks")
        try:
            for f in itertools.islice(p.open_files(), 100):
                if any(w in f.path.lower() for w in watch_dirs):
                    result["suspicious_open_files"].append(f.path)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError) as e:
            result["open_files_error"] = str(e)

        result["runtime_process_deep"] = audit_live_process_memory_and_modules(
            pid, crack_dll_names=CRACK_PROXY_DLL_NAMES
        )
        return result

    @staticmethod
    def list_running_processes() -> List[Dict[str, Any]]:
        """Enumerate live Windows processes cleanly for Process Picker."""
        procs: List[Dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                procs.append({
                    "pid": int(info["pid"]),
                    "name": info.get("name") or "",
                    "exe": info.get("exe") or "",
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        procs.sort(key=lambda item: (item["name"].lower(), item["pid"]))
        return procs

    @staticmethod
    def _evaluate_pe_validation_ledger(
        fname: str,
        ext: str,
        file_size: int,
        has_sig: bool,
        sig_info: Dict[str, Any],
        flagged_iat: Dict[str, List[str]],
        tls_callbacks: Sequence[str],
        ep_sec: str,
        rwx_secs: Sequence[str],
        packed_secs: Sequence[str],
        non_standard_secs: Sequence[str],
        drm_vm_secs: Sequence[str],
        high_entropy_gt75_bytes: int,
        overlay_size: int,
        overlay_entropy: float,
        is_proxy_crack_name: bool,
        has_double_ext: bool,
        deep_res: Dict[str, Any],
        replaced_count: int = 0,
        implanted_count: int = 0,
        priv_rwx_cnt: int = 0,
        crack_mods: Optional[Sequence[Dict[str, Any]]] = None,
        ext_conns: Optional[Sequence[Dict[str, Any]]] = None,
        hv_drvs: Optional[Sequence[Any]] = None,
        unsig_drvs: Optional[Sequence[Any]] = None,
        posture: Optional[Dict[str, Any]] = None,
        defender_exclusions: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Correlate verified proofs vs unvalidated heuristics so unsigned clean apps do not falsely trigger CRITICAL."""
        evidence_proofs = list(deep_res.get("evidence_proofs") or [])
        iat_xrefs = deep_res.get("iat_xref_validation") or {}
        crit_proofs = [p for p in evidence_proofs if p.get("severity") == "CRITICAL"]
        high_proofs = [p for p in evidence_proofs if p.get("severity") == "HIGH"]

        verified_threats: List[Dict[str, Any]] = []
        unverified_heuristics: List[Dict[str, Any]] = []
        findings: List[str] = []
        beginner_reasons: List[str] = []
        score = 0
        has_critical_verification = False

        # 1. Critical byte-level / masquerade / runtime proof obligations
        for cp in crit_proofs:
            verified_threats.append({
                "proof_id": cp.get("proof_id", "PROOF"),
                "severity": "CRITICAL",
                "location": f"{cp.get('section', '-')} @ {cp.get('file_offset', '-')} (RVA {cp.get('rva', '-')})",
                "evidence": cp.get("snippet", "-"),
                "verified_by": cp.get("verified_by", "PE byte proof"),
            })
        if crit_proofs:
            score += 65
            has_critical_verification = True
            sample_ids = ", ".join(sorted({c.get("proof_id", "PROOF") for c in crit_proofs}))
            first = crit_proofs[0]
            findings.append(
                f"VERIFIED_MALICIOUS_PROOF ({sample_ids}): {first.get('section')}@{first.get('file_offset')} -> {first.get('snippet', '')[:60]}"
            )
            beginner_reasons.append(
                f"BUKTI NYATA TERVERIFIKASI di dalam byte binary ({sample_ids} pada {first.get('section')} offset {first.get('file_offset')})."
            )

        if has_double_ext:
            score += 45
            verified_threats.append({
                "proof_id": "DOUBLE_EXTENSION_MASQUERADE",
                "severity": "HIGH",
                "location": "Filename",
                "evidence": fname,
                "verified_by": "Filename extension analysis",
            })
            findings.append("DOUBLE_EXTENSION: Masqueraded executable filename")
            beginner_reasons.append("Nama file memakai ekstensi ganda (menyamar jadi dokumen/gambar padahal program).")
            if not has_sig and (crit_proofs or rwx_secs):
                has_critical_verification = True

        if replaced_count > 0 or implanted_count > 0:
            score += 65
            has_critical_verification = True
            verified_threats.append({
                "proof_id": "RUNTIME_MEMORY_IMPLANT",
                "severity": "CRITICAL",
                "location": "Ring-3 PID Memory",
                "evidence": f"replaced={replaced_count}, implanted={implanted_count}",
                "verified_by": "PE-sieve memory scan",
            })
            findings.append(f"PESIEVE_IMPLANT_PROOF: replaced={replaced_count}, implanted={implanted_count}")
            beginner_reasons.append("PE-sieve membuktikan kode di RAM telah diganti atau disuntik shellcode/DLL asing.")

        sig_status = str(sig_info.get("status", "UNSIGNED"))
        sig_tampered = bool(sig_info.get("tampered", False))
        if sig_tampered:
            score += 40
            verified_threats.append({
                "proof_id": "AUTHENTICODE_HASH_MISMATCH",
                "severity": "HIGH",
                "location": "IMAGE_DIRECTORY_ENTRY_SECURITY",
                "evidence": f"{sig_status} (winerror={sig_info.get('winerror_hex', '-')})",
                "verified_by": "Windows WinVerifyTrust",
            })
            findings.append(f"TAMPERED_SIGNATURE: {sig_status} (binary altered after publisher signing)")
            beginner_reasons.append(
                "Sertifikat digital asli di dalam berkas ini RUSAK/TIDAK COCOK (bukti file telah dimodifikasi/di-crack pasca-kompilasi)."
            )
        elif sig_status == "UNTRUSTED_OR_SELF_SIGNED":
            score += 15
            unverified_heuristics.append({
                "signal": "UNTRUSTED_OR_SELF_SIGNED",
                "status": "UNVALIDATED_CERT_CHAIN",
                "reason": "Self-signed or custom CA certificate; not proven malicious without payload proof.",
            })
            findings.append(f"UNTRUSTED_SIGNATURE: Self-signed/untrusted root ({sig_info.get('signer_subject') or 'Unknown'})")
        elif sig_status in ("EXPIRED", "REVOKED", "INVALID_SIGNATURE"):
            score += 12
            findings.append(f"BAD_SIGNATURE_STATUS: {sig_status}")

        for hp in high_proofs:
            if hp.get("proof_id") == "HARDCODED_SECRET_PROOF":
                score += 18
                verified_threats.append({
                    "proof_id": "HARDCODED_SECRET_PROOF",
                    "severity": "HIGH",
                    "location": f"{hp.get('section')} @ {hp.get('file_offset')}",
                    "evidence": hp.get("snippet", ""),
                    "verified_by": hp.get("verified_by", "Exact byte match"),
                })
                findings.append(f"EMBEDDED_SECRET_KEY: {hp.get('section')}@{hp.get('file_offset')}")

        if ext == ".sys":
            score += 35
            verified_threats.append({
                "proof_id": "GAME_DIR_KERNEL_DRIVER",
                "severity": "HIGH",
                "location": fname,
                "evidence": f"Ring-0 .sys driver inside game folder (sig={sig_status})",
                "verified_by": "Extension & directory audit",
            })
            findings.append(f"GAME_DIR_KERNEL_DRIVER: Ring-0 driver {fname} inside game directory")
            beginner_reasons.append(
                "Ditemukan driver kernel Windows (.sys) di dalam folder game; wajib diaudit terhadap risiko hypervisor/BYOVD bypass."
            )

        if is_proxy_crack_name and not has_sig:
            score += 22
            findings.append(f"SIDELOAD_PROXY_CANDIDATE: Unsigned {fname} in game directory")
            beginner_reasons.append(
                f"File '{fname}' tidak memiliki tanda tangan digital valid dan namanya umum dipakai sebagai proxy DLL sideloading / crack."
            )
        elif not has_sig and ext == ".exe":
            score += 5
            unverified_heuristics.append({
                "signal": "UNSIGNED_EXE",
                "status": "NO_SIGNATURE_NOT_MALICIOUS",
                "reason": "Executable is unsigned (common in indie games, tools, and cracks); treated as neutral unless concrete proof exists.",
            })
            findings.append("UNSIGNED_EXE: No Authenticode signature (no malicious proof inferred)")

        if rwx_secs:
            score += 15 if has_sig else 28
            verified_threats.append({
                "proof_id": "STATIC_RWX_SECTION",
                "severity": "MEDIUM",
                "location": ", ".join(rwx_secs),
                "evidence": f"PE section header flags WRITE+EXECUTE on {', '.join(rwx_secs)}",
                "verified_by": "PE Section Characteristics",
            })
            findings.append(f"RWX_SECTION: {', '.join(rwx_secs)}")
            beginner_reasons.append(
                f"Memiliki area section RWX ({', '.join(rwx_secs)}); perlu diawasi apakah dipakai packer/DRM atau self-modifying code."
            )

        # 2. Validate IAT imports against actual .text FF 15 / FF 25 xrefs and hard hostile combinations
        hard_inj_names = {
            "writeprocessmemory", "createremotethread", "ntwritevirtualmemory",
            "virtualallocex", "queueuserapc", "setthreadcontext", "ntcreatethreadex",
        }
        inj_apis = flagged_iat.get("Process_Injection", [])
        inj_verified = [a for a in inj_apis if iat_xrefs.get(a, {}).get("callsite_count", 0) > 0]
        inj_hard_verified = [a for a in inj_verified if a.split("!", 1)[-1].lower() in hard_inj_names]
        inj_hard_imported = [a for a in inj_apis if a.split("!", 1)[-1].lower() in hard_inj_names]

        if not has_sig and len(inj_hard_verified) >= 2:
            score += 36
            sample_locs = []
            for a in inj_hard_verified[:2]:
                cs = iat_xrefs.get(a, {}).get("sample_callsites", [])
                sample_locs.append(f"{a.split('!')[-1]}@{cs[0] if cs else '?'}")
            verified_threats.append({
                "proof_id": "VERIFIED_INJECTION_CODE_XREF",
                "severity": "HIGH",
                "location": "Code (.text FF 15/25)",
                "evidence": ", ".join(sample_locs),
                "verified_by": "Static IAT cross-reference verification",
            })
            findings.append(f"VERIFIED_INJECTION_XREF: {', '.join(sample_locs)}")
            beginner_reasons.append(
                f"Pemanggilan fungsi injeksi antar-proses lintas-aplikasi terverifikasi langsung di kode mesin ({', '.join(sample_locs)})."
            )
        elif inj_hard_imported and not has_sig:
            score += 12
            unverified_heuristics.append({
                "signal": "IAT_CROSS_PROC_IMPORT",
                "status": "UNVERIFIED_USAGE",
                "reason": f"Imports {', '.join(inj_hard_imported[:3])} without verified multi-callsite injection proof or hostile payload.",
            })
            findings.append(f"IAT_MEM_OR_PROC_API ({len(inj_hard_imported)} imported)")
        elif inj_apis:
            # Generic VirtualAlloc / VirtualProtect / OpenProcess / CreateThread are standard in almost all benign software.
            unverified_heuristics.append({
                "signal": "STANDARD_WIN32_MEM_THREAD_API",
                "status": "BENIGN_OR_COMMON",
                "reason": f"Common APIs ({', '.join(a.split('!')[-1] for a in inj_apis[:3])}) downgraded from threat weight to prevent false CRITICAL.",
            })

        # Ransomware / Crypto APIs: separate real shadow-wipe/stealer chains from normal TLS/CRC/hash usage
        crypto_apis = flagged_iat.get("Ransomware_Crypto_File", [])
        if crypto_apis:
            has_hostile_wipe = any(p.get("proof_id") == "HOSTILE_CMD_STRING_PROOF" for p in crit_proofs)
            if has_hostile_wipe:
                verified_threats.append({
                    "proof_id": "CRYPTO_PLUS_WIPE_CHAIN",
                    "severity": "CRITICAL",
                    "location": "IAT + Embedded Command",
                    "evidence": ", ".join(crypto_apis[:3]),
                    "verified_by": "Crypto IAT corroborated by shadow/recovery delete command bytes",
                })
                findings.append(f"VERIFIED_RANSOM_CHAIN ({len(crypto_apis)} Crypto APIs + destructive command)")
            else:
                score += 6 if not has_sig else 0
                unverified_heuristics.append({
                    "signal": "STANDARD_CRYPTO_API",
                    "status": "DOWNGRADED_NO_WIPE_PROOF",
                    "reason": f"Imports crypto APIs ({', '.join(a.split('!')[-1] for a in crypto_apis[:3])}) with zero shadow-delete/ransom-note strings.",
                })

        # Network & Credential APIs
        net_apis = flagged_iat.get("Credential_Phishing_Network", [])
        if net_apis:
            strong_cred = [
                a for a in net_apis
                if any(k in a.lower() for k in ("cryptunprotect", "credenumerate"))
            ]
            if strong_cred and not has_sig:
                verified_calls = [a for a in strong_cred if iat_xrefs.get(a, {}).get("callsite_count", 0) > 0]
                if verified_calls:
                    score += 22
                    findings.append(f"CREDENTIAL_API_XREF ({', '.join(a.split('!')[-1] for a in verified_calls[:2])})")
                else:
                    score += 8
                    unverified_heuristics.append({
                        "signal": "CREDENTIAL_API_IMPORT",
                        "status": "UNVERIFIED_USAGE",
                        "reason": "DPAPI/CredEnumerate imported without verified stealer path strings.",
                    })
            else:
                unverified_heuristics.append({
                    "signal": "STANDARD_NETWORK_API",
                    "status": "BENIGN_OR_COMMON",
                    "reason": f"Network/HTTP imports ({', '.join(a.split('!')[-1] for a in net_apis[:3])}) downgraded; no Discord/Telegram/C2 exfil proof.",
                })

        # Evasion, TLS callbacks, non-standard EP, packed entropy, overlay
        if non_standard_secs and not has_sig:
            score += 12
            findings.append(f"NON_STANDARD_SECTION: {', '.join(non_standard_secs)}")
        if tls_callbacks and not has_sig:
            unverified_heuristics.append({
                "signal": f"TLS_CALLBACKS ({len(tls_callbacks)})",
                "status": "COMMON_IN_CRT_OR_DRM",
                "reason": "TLS callbacks occur in standard MSVC/Qt CRT init as well as DRM; not counted as malware proof.",
            })
        if ep_sec not in (".text", "CODE") and not has_sig:
            score += 5
            unverified_heuristics.append({
                "signal": f"EP_NON_TEXT ({ep_sec})",
                "status": "PACKER_OR_CUSTOM_STUB",
                "reason": "Non-.text EntryPoint can come from packers/UPX/DRM; not proof of malware alone.",
            })
        if packed_secs and not has_sig:
            score += 10
            findings.append(f"HIGH_ENTROPY_SECTIONS: {', '.join(packed_secs)}")
        if file_size < 15 * 1024 * 1024 and overlay_size > 1024 * 1024 and overlay_entropy > 7.1 and not has_sig:
            score += 16
            unverified_heuristics.append({
                "signal": f"LARGE_OVERLAY ({overlay_size:,} B, H={overlay_entropy})",
                "status": "INSTALLER_OR_PACKER_POSSIBLE",
                "reason": "Unsigned installer/SFX archives (NSIS/Inno) also use compressed overlays; kept below CRITICAL without payload proof.",
            })
            findings.append(f"OVERLAY_DATA: {overlay_size:,} B (H={overlay_entropy})")

        if drm_vm_secs or high_entropy_gt75_bytes >= 20 * 1024 * 1024:
            vm_desc = ", ".join(drm_vm_secs) if drm_vm_secs else f"{round(high_entropy_gt75_bytes / (1024 * 1024), 2)} MB >=7.5"
            findings.append(f"DRM_VM_CANDIDATE: {vm_desc}")
            beginner_reasons.append(
                f"Blok kode berentropi tinggi >=7.5 ({round(high_entropy_gt75_bytes / (1024 * 1024), 2)} MB) khas proteksi game seperti Denuvo/VMProtect."
            )

        # Runtime system/driver escalation (when called from Layer 5 matrix)
        hv_drvs = hv_drvs or []
        unsig_drvs = unsig_drvs or []
        posture = posture or {}
        if hv_drvs or unsig_drvs or posture.get("testsigning_enabled") or posture.get("nointegritychecks_enabled"):
            score += 22
            verified_threats.append({
                "proof_id": "RING_MINUS1_POSTURE_OR_DRIVER",
                "severity": "HIGH",
                "location": "Kernel Drivers / BCD",
                "evidence": f"posture={posture.get('posture_verdict', '-')}, unsigned_sys={len(unsig_drvs)}, hv_sys={len(hv_drvs)}",
                "verified_by": "EnumDeviceDrivers + Windows Security Posture audit",
            })
            findings.append(
                f"RING_MINUS1_ALERT: posture={posture.get('posture_verdict', '-')}, unsigned_sys={len(unsig_drvs)}, hv_sys={len(hv_drvs)}"
            )
        if priv_rwx_cnt >= 5:
            score += 14
            findings.append(f"LIVE_PRIVATE_RWX_REGIONS: {priv_rwx_cnt}")
        if crack_mods:
            findings.append(f"LOADED_BYPASS_DLLS: {', '.join(m.get('module', '?') for m in crack_mods[:6])}")
        if defender_exclusions and not rwx_secs:
            findings.append(f"DEFENDER_EXCLUSIONS: {len(defender_exclusions)} entries")
        if ext_conns:
            findings.append(f"PUBLIC_SOCKETS: {len(ext_conns)}")

        # Valid Authenticode discount when no tampered digest and no critical proof
        if has_sig and not sig_tampered and not crit_proofs and not rwx_secs:
            score = max(0, score - 20)
            signer_tag = f" ({sig_info.get('signer_subject')})" if sig_info.get("signer_subject") else ""
            findings.append(f"VALID_SIGNED_BINARY{signer_tag}: Authenticode verified by Windows")

        # Critical Verification Gate: require corroborated proof to declare CRITICAL
        if sig_tampered and (rwx_secs or len(inj_hard_verified) >= 2):
            has_critical_verification = True
        if not has_sig and rwx_secs and len(inj_hard_verified) >= 2:
            has_critical_verification = True

        score = min(100, max(0, score))
        if not has_critical_verification:
            score = min(score, 58)

        if score >= 65 and has_critical_verification:
            tier = "CRITICAL"
        elif score >= 35:
            tier = "HIGH"
        elif (drm_vm_secs or high_entropy_gt75_bytes >= 20 * 1024 * 1024 or (packed_secs and not has_sig)) and score < 35:
            tier = "DRM_OR_PACKED"
        elif score >= 15:
            tier = "REVIEW"
        else:
            tier = "CLEAN"

        if tier == "CRITICAL":
            file_status_detail = "VERIFIED_MALICIOUS"
        elif sig_tampered:
            file_status_detail = "TAMPERED_BINARY"
        elif tier == "HIGH":
            file_status_detail = "EXPLOIT_SURFACE_HIGH"
        elif is_proxy_crack_name and not has_sig:
            file_status_detail = "SIDELOAD_CANDIDATE"
        elif tier == "DRM_OR_PACKED" or drm_vm_secs or high_entropy_gt75_bytes >= 20 * 1024 * 1024:
            file_status_detail = "DRM_OR_PACKER_PROTECTED"
        elif not has_sig:
            file_status_detail = "UNSIGNED_APP_NO_PROOF"
        else:
            file_status_detail = "VERIFIED_CLEAN"

        if not beginner_reasons:
            if file_status_detail == "UNSIGNED_APP_NO_PROOF":
                beginner_reasons.append(
                    "Aplikasi ini tidak memiliki tanda tangan digital penerbit (unsigned), namun TIDAK ditemukan bukti payload jahat/stealer/ransomware atau rusak sertifikat. Cek daftar VUNE (celah proteksi kompilasi) bila ingin audit kerentanan."
                )
            elif file_status_detail == "VERIFIED_CLEAN":
                beginner_reasons.append("Tidak ditemukan bukti berbahaya maupun anomali berat pada struktur file.")
            else:
                beginner_reasons.append("Status membutuhkan peninjauan teknis (lihat Evidence Proofs & VUNE di panel detail).")

        vune_counts = deep_res.get("vune_counts") or {"total": 0, "high": 0, "medium": 0, "low": 0}
        validation_ledger = {
            "validation_verdict": file_status_detail,
            "has_verified_critical_proof": has_critical_verification,
            "verified_threat_count": len(verified_threats),
            "unverified_heuristic_count": len(unverified_heuristics),
            "verified_threats": verified_threats,
            "unverified_heuristics": unverified_heuristics,
            "calibration_note": (
                "VERIFIED PROOF CONFIRMED: CRITICAL backed by exact byte/masquerade/runtime/xref proof."
                if has_critical_verification
                else f"PROOF-GATED: Score capped below CRITICAL ({score}/100, tier={tier}); no verified malicious payload bytes found."
            ),
        }

        return {
            "risk_score": score,
            "risk_tier": tier,
            "file_status_detail": file_status_detail,
            "validation_ledger": validation_ledger,
            "findings": findings or ["No static anomalies detected"],
            "beginner_note": " ".join(beginner_reasons),
            "vune_counts": vune_counts,
        }

    @staticmethod
    def build_three_way_attribution(
        static_data: Optional[Dict[str, Any]],
        header_data: Optional[Dict[str, Any]],
        pesieve_data: Optional[Dict[str, Any]] = None,
        system_data: Optional[Dict[str, Any]] = None,
        folder_report: Optional[Dict[str, Any]] = None,
        string_iocs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Split telemetry into Commercial Anti-Tamper, Crack/Bypass Regressions, and True Malware IOCs."""
        s = static_data or {}
        h = header_data or {}
        p = pesieve_data or {}
        sys_a = system_data or {}
        folder = folder_report or {}
        iocs = string_iocs or {}

        sections = s.get("sections", []) if isinstance(s, dict) else []
        die_prots = s.get("die_protections", []) if isinstance(s, dict) else []
        gt75_mb = float(s.get("high_entropy_gt75_mb", 0.0) or 0.0)
        flagged = h.get("flagged_iat", {}) if isinstance(h, dict) else {}
        tls_cbs = h.get("tls_callbacks", []) if isinstance(h, dict) else []
        ep_sec = str(h.get("entry_point_section", "") or "")
        ep_outside = bool(h.get("entry_point_outside_text", False))
        file_path = str(s.get("file_path", "") or "")
        fname = os.path.basename(file_path) if file_path else ""

        commercial_traits: List[str] = []
        oversized_secs = [
            f"{sec.get('name', '?')} ({round(max(int(sec.get('vsize', 0) or 0), int(sec.get('rsize', 0) or 0)) / (1024 * 1024), 1)} MB)"
            for sec in sections
            if max(int(sec.get("vsize", 0) or 0), int(sec.get("rsize", 0) or 0)) > 50 * 1024 * 1024
        ]
        if oversized_secs:
            commercial_traits.append(f"Oversized sections (>50 MB): {', '.join(oversized_secs)}")

        high_ent_secs = [
            f"{sec.get('name', '?')} ({sec.get('entropy', 0.0)})"
            for sec in sections
            if float(sec.get("entropy", 0.0) or 0.0) > 7.2 and str(sec.get("name", "")).lower() != ".rsrc"
        ]
        if high_ent_secs or gt75_mb >= 5.0:
            sec_desc = ", ".join(high_ent_secs[:8]) if high_ent_secs else f"{gt75_mb} MB >=7.5 bit/byte"
            commercial_traits.append(f"High-entropy encrypted/VM blocks (>7.2): {sec_desc}")

        if tls_cbs:
            commercial_traits.append(f"TLS callbacks before EntryPoint: {len(tls_cbs)} ({', '.join(str(x) for x in tls_cbs[:4])})")

        anti_debug_apis = flagged.get("Anti_Debug_DRM_Or_Evasion") or []
        if anti_debug_apis:
            commercial_traits.append(f"Anti-debug / evasion imports ({len(anti_debug_apis)}): {', '.join(anti_debug_apis[:6])}")

        if die_prots:
            commercial_traits.append(f"DIE commercial protector/packer signatures: {', '.join(str(x) for x in die_prots[:4])}")

        crack_regressions: List[str] = []
        if h:
            sig_valid = bool(h.get("authenticode_valid", False))
            sig_tampered = bool(h.get("signature_tampered", False))
            sig_status = str(h.get("signature_status") or "UNSIGNED")
            if sig_tampered:
                crack_regressions.append(f"Broken/tampered Authenticode signature ({sig_status})")
            elif not sig_valid:
                crack_regressions.append(f"Missing valid Authenticode publisher signature ({sig_status})")

            mit = h.get("mitigations") or {}
            dep_val = mit.get("DEP_NX") if "DEP_NX" in mit else mit.get("DEP")
            disabled_mits = [k for k in ("ASLR", "CFG", "ForceIntegrity") if k in mit and not mit.get(k)]
            if dep_val is False:
                disabled_mits.append("DEP")
            if disabled_mits:
                crack_regressions.append(f"Disabled exploit mitigations: {', '.join(disabled_mits)}")

            if ep_outside or (ep_sec and ep_sec.lower() not in (".text", "code")):
                crack_regressions.append(f"Non-.text EntryPoint section: {ep_sec or 'UNKNOWN'} ({h.get('entry_point_rva', '-')})")

        proxy_hits: List[str] = []
        if fname and fname.lower() in CRACK_PROXY_DLL_NAMES and not bool(h.get("authenticode_valid", False)):
            proxy_hits.append(f"{fname} ({h.get('signature_status', 'UNSIGNED')})")
        f_stats = folder.get("stats") or {}
        for p_rel in f_stats.get("crack_proxy_dlls") or []:
            if str(p_rel) not in proxy_hits:
                proxy_hits.append(str(p_rel))
        for f_item in folder.get("files") or []:
            bname = os.path.basename(str(f_item.get("file_name") or f_item.get("rel_path") or "")).lower()
            if bname in CRACK_PROXY_DLL_NAMES and not bool(f_item.get("signed")):
                lbl = str(f_item.get("rel_path") or f_item.get("file_name") or bname)
                if lbl not in proxy_hits:
                    proxy_hits.append(lbl)
        deep_proc = sys_a.get("runtime_process_deep") or {}
        for cmod in (deep_proc.get("loaded_modules_summary") or {}).get("crack_or_bypass_modules") or []:
            mlbl = f"{cmod.get('module', '-')} ({cmod.get('signature_status', 'UNSIGNED')})"
            if mlbl not in proxy_hits:
                proxy_hits.append(mlbl)
        if proxy_hits:
            crack_regressions.append(f"Unsigned sideloaded proxy/bypass DLLs ({len(proxy_hits)}): {', '.join(proxy_hits[:10])}")

        malware_iocs: List[str] = []
        ps_report = p.get("report", {}) if isinstance(p, dict) else {}
        ps_scan = ps_report.get("scan_report", ps_report).get("scanned", {}) if isinstance(ps_report, dict) else {}
        ps_mod = ps_scan.get("modified", ps_scan) if isinstance(ps_scan, dict) else {}
        replaced = int(ps_mod.get("replaced", 0) or 0) if isinstance(ps_mod, dict) else 0
        implanted = (
            (int(ps_mod.get("implanted", 0) or 0) + int(ps_mod.get("implanted_pe", 0) or 0) + int(ps_mod.get("implanted_shc", 0) or 0))
            if isinstance(ps_mod, dict) else 0
        )
        inj_apis = flagged.get("Process_Injection") or []
        xref_map = h.get("iat_xref_validation") or {}
        inj_xrefs = [api for api in inj_apis if (xref_map.get(api) or {}).get("callsite_count", 0) > 0]
        if replaced > 0 or implanted > 0:
            malware_iocs.append(
                f"Live PE-sieve memory implants detected (replaced={replaced}, implanted={implanted})"
            )
        if inj_xrefs:
            malware_iocs.append(f"Verified .text process injection xrefs: {', '.join(inj_xrefs[:6])}")
        elif inj_apis and not bool(h.get("authenticode_valid", False)):
            malware_iocs.append(f"Unsigned binary imports process injection APIs: {', '.join(inj_apis[:6])}")

        reg_cls = sys_a.get("registry_classification")
        if not isinstance(reg_cls, dict) and sys_a.get("registry_persistence"):
            reg_cls = classify_startup_and_defender_entries(sys_a.get("registry_persistence"), target_path=file_path or str(folder.get("folder_path") or ""))
        game_excls = (reg_cls or {}).get("game_or_suspicious_defender_exclusions") or []
        if game_excls:
            malware_iocs.append(
                f"Defender exclusion tampering ({len(game_excls)}): "
                + "; ".join(f"{e.get('path', '-')} [{e.get('reason', '-')}]" for e in game_excls[:5])
            )
        for f_item in folder.get("files") or []:
            f_findings = " | ".join(str(x) for x in (f_item.get("findings") or []))
            rel_n = str(f_item.get("rel_path") or f_item.get("file_name") or "-")
            if "DEFENDER_EXCLUSION_TAMPER" in f_findings:
                malware_iocs.append(f"Script attempts Windows Defender exclusion tampering: {rel_n}")
            if any(tok in f_findings for tok in ("ENCODED_OR_HIDDEN_SHELL", "REMOTE_STAGER_DOWNLOAD", "SHADOW_COPY_WIPE")):
                malware_iocs.append(f"Obfuscated PowerShell / dropper / shadow-wipe script in {rel_n}: {f_findings[:140]}")

        for pr in h.get("evidence_proofs") or []:
            pid_tag = str(pr.get("proof_id") or "")
            if pid_tag in ("HOSTILE_CMD_STRING_PROOF", "STEALER_TARGET_PROOF"):
                malware_iocs.append(f"{pid_tag} @ {pr.get('file_offset', '-')}: {pr.get('snippet', '-')}")

        for item in (iocs.get("items") or [])[:40]:
            cat = str(item.get("category") or "").lower()
            rule = str(item.get("rule") or "").lower()
            if any(tok in f"{cat} {rule}" for tok in ("powershell", "defender", "dropper", "encoded", "c2", "webhook", "shadow")):
                malware_iocs.append(f"Static IOC [{item.get('category', '-')}]: {str(item.get('value', ''))[:100]}")
                if len(malware_iocs) >= 16:
                    break

        ext_conns = sys_a.get("external_connections") or []
        if ext_conns:
            sock_str = ", ".join(f"{c.get('local', '-')}->{c.get('remote', '-')}" for c in ext_conns[:5])
            malware_iocs.append(f"External public C2/network sockets ({len(ext_conns)}): {sock_str}")

        # Deduplicate preserving order
        def _dedup(seq: List[str]) -> List[str]:
            seen_s = set()
            res_l: List[str] = []
            for entry in seq:
                if entry not in seen_s:
                    seen_s.add(entry)
                    res_l.append(entry)
            return res_l

        commercial_traits = _dedup(commercial_traits)
        crack_regressions = _dedup(crack_regressions)
        malware_iocs = _dedup(malware_iocs)

        if malware_iocs:
            dominant = "TRUE_MALWARE_IOCS"
        elif commercial_traits and crack_regressions:
            dominant = "COMMERCIAL_DRM_WITH_BYPASS_REGRESSIONS"
        elif commercial_traits:
            dominant = "COMMERCIAL_ANTI_TAMPER"
        elif crack_regressions:
            dominant = "CRACK_BYPASS_REGRESSIONS"
        else:
            dominant = "CLEAN_BASELINE"

        return {
            "commercial_anti_tamper_traits": {
                "count": len(commercial_traits),
                "items": commercial_traits or ["No oversized >50 MB sections, heavy >7.2 entropy blocks, TLS callbacks, or anti-debug traits detected."],
                "has_hits": bool(commercial_traits),
            },
            "crack_bypass_regressions": {
                "count": len(crack_regressions),
                "items": crack_regressions or ["No signature loss, disabled mitigations, non-.text EntryPoint, or unsigned proxy DLLs detected."],
                "has_hits": bool(crack_regressions),
            },
            "true_malware_iocs": {
                "count": len(malware_iocs),
                "items": malware_iocs or ["No process injection, Defender exclusion tampering, script droppers, or suspicious external C2 sockets detected."],
                "has_hits": bool(malware_iocs),
            },
            "dominant_attribution": dominant,
        }

    @staticmethod
    def build_binary_snapshot_table(
        single_report: Optional[Dict[str, Any]] = None,
        folder_report: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Compile side-by-side binary & directory snapshot metrics for IEEE research tables."""
        single = single_report or {}
        folder = folder_report or {}
        s = single.get("static") or {}
        h = single.get("headers") or {}
        sys_a = single.get("system_audit") or {}
        stats = folder.get("stats") or {}

        file_path = str(s.get("file_path") or "")
        folder_path = str(folder.get("folder_path") or "")
        size_bytes = int(s.get("file_size_bytes", 0) or 0)
        sections = s.get("sections") or []
        rwx_secs = [
            sec for sec in sections
            if "RWX" in str(sec.get("verdict", "")) or str(sec.get("perms", "")) == "RWX"
        ]
        rwx_bytes = sum(max(int(sec.get("vsize", 0) or 0), int(sec.get("rsize", 0) or 0)) for sec in rwx_secs)

        mit_raw = h.get("mitigations") or {}
        dep_val = mit_raw.get("DEP_NX") if "DEP_NX" in mit_raw else mit_raw.get("DEP")
        mit_map = {
            "ASLR": mit_raw.get("ASLR"),
            "DEP": dep_val,
            "CFG": mit_raw.get("CFG"),
            "ForceIntegrity": mit_raw.get("ForceIntegrity"),
        }
        if h:
            mit_summary = " | ".join(
                f"{k}={'ON' if mit_map[k] else ('OFF' if mit_map[k] is False else '-')}"
                for k in ("ASLR", "DEP", "CFG", "ForceIntegrity")
            )
        else:
            mit_summary = "-"

        proxy_set: List[str] = []
        for p_item in stats.get("crack_proxy_dlls") or []:
            if str(p_item) not in proxy_set:
                proxy_set.append(str(p_item))
        if file_path and os.path.basename(file_path).lower() in CRACK_PROXY_DLL_NAMES:
            bn = os.path.basename(file_path)
            if bn not in proxy_set:
                proxy_set.append(bn)
        for f_item in folder.get("files") or []:
            bn = os.path.basename(str(f_item.get("file_name") or f_item.get("rel_path") or "")).lower()
            if bn in CRACK_PROXY_DLL_NAMES:
                rel = str(f_item.get("rel_path") or f_item.get("file_name") or bn)
                if rel not in proxy_set:
                    proxy_set.append(rel)
        deep_mods = ((sys_a.get("runtime_process_deep") or {}).get("loaded_modules_summary") or {}).get("crack_or_bypass_modules") or []
        for dm in deep_mods:
            mn = str(dm.get("module") or "")
            if mn and mn not in proxy_set:
                proxy_set.append(mn)

        total_pes = int(stats.get("pe_files_scanned", 1 if s else 0) or 0)
        if "unsigned_pe_count" in stats:
            unsigned_pes = int(stats.get("unsigned_pe_count", 0) or 0)
        elif h:
            unsigned_pes = 0 if h.get("authenticode_valid") else 1
        else:
            unsigned_pes = 0

        return {
            "target_game_or_folder": folder_path or file_path or "-",
            "focused_exe_name": os.path.basename(file_path) if file_path else "-",
            "focused_exe_path": file_path or "-",
            "focused_exe_size_bytes": size_bytes,
            "focused_exe_size_mb": round(size_bytes / (1024 * 1024), 2) if size_bytes else 0.0,
            "compile_timestamp_utc": str(h.get("timestamp_utc") or "-"),
            "authenticode_status": str(h.get("signature_status") or "-"),
            "authenticode_signer": str(h.get("signer_subject") or "None"),
            "overall_entropy": float(s.get("overall_entropy", 0.0) or 0.0) if s else 0.0,
            "rwx_section_count": len(rwx_secs),
            "rwx_section_total_bytes": rwx_bytes,
            "rwx_section_total_mb": round(rwx_bytes / (1024 * 1024), 2) if rwx_bytes else 0.0,
            "exploit_mitigations": mit_map,
            "exploit_mitigations_summary": mit_summary,
            "total_pes_scanned": total_pes,
            "unsigned_pes_count": unsigned_pes,
            "detected_proxy_dlls": proxy_set,
        }

    @classmethod
    def build_export_payload(
        cls,
        single_report: Optional[Dict[str, Any]] = None,
        folder_report: Optional[Dict[str, Any]] = None,
        custody: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build a complete, privacy-sanitized JSON payload with snapshot and 3-way attribution."""
        payload: Dict[str, Any] = dict(single_report or {})
        if custody:
            payload["custody"] = dict(custody)
        if folder_report is not None:
            payload["folder_triage"] = folder_report

        s = payload.get("static") or {}
        h = payload.get("headers") or {}
        p = payload.get("pesieve") or {}
        sys_a = payload.get("system_audit") or {}
        iocs = payload.get("string_iocs") or {}

        if isinstance(p, dict) and p and not p.get("failure_classification"):
            p = dict(p)
            p["failure_classification"] = cls.classify_pesieve_result(p)
            payload["pesieve"] = p

        if isinstance(sys_a, dict) and sys_a and not sys_a.get("registry_classification"):
            sys_a = dict(sys_a)
            tpath = str(s.get("file_path") or (folder_report or {}).get("folder_path") or "")
            sys_a["registry_classification"] = classify_startup_and_defender_entries(
                sys_a.get("registry_persistence"), target_path=tpath
            )
            payload["system_audit"] = sys_a

        three_way = cls.build_three_way_attribution(
            s, h, pesieve_data=p or None, system_data=sys_a or None, folder_report=folder_report, string_iocs=iocs or None
        )
        if isinstance(payload.get("drm_vs_malware"), dict):
            drm_copy = dict(payload["drm_vs_malware"])
            drm_copy["three_way_attribution"] = three_way
            payload["drm_vs_malware"] = drm_copy
        payload["three_way_attribution"] = three_way
        payload["binary_snapshot"] = cls.build_binary_snapshot_table(payload, folder_report)
        payload["research_continuity"] = cls.build_research_continuity_summary(payload, folder_report)
        return sanitize_username_paths(payload)

    @staticmethod
    def build_drm_vs_malware_matrix(
        static_data: Dict[str, Any],
        header_data: Dict[str, Any],
        pesieve_data: Optional[Dict[str, Any]] = None,
        system_data: Optional[Dict[str, Any]] = None,
        folder_report: Optional[Dict[str, Any]] = None,
        string_iocs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        sections = static_data.get("sections", []) if static_data else []
        die_prots = static_data.get("die_protections", []) if static_data else []
        gt75_mb = float(static_data.get("high_entropy_gt75_mb", 0.0) or 0.0) if static_data else 0.0
        flagged = header_data.get("flagged_iat", {}) if header_data else {}
        tls_cbs = header_data.get("tls_callbacks", []) if header_data else []
        sig_tampered = bool(header_data.get("signature_tampered", False)) if header_data else False
        sig_valid = bool(header_data.get("authenticode_valid", False)) if header_data else False
        sig_status = str(header_data.get("signature_status", "UNSIGNED")) if header_data else "UNSIGNED"
        ep_sec = str(header_data.get("entry_point_section", ".text")) if header_data else ".text"
        file_path = str(static_data.get("file_path", "") or "")
        fname = os.path.basename(file_path) if file_path else "target.exe"
        ext = os.path.splitext(fname)[1].lower() or ".exe"
        file_size = int(static_data.get("file_size_bytes", 0) or 0) if static_data else 0
        ov_info = (static_data or {}).get("overlay") or {}
        packed_secs = [
            s["name"]
            for s in sections
            if ("PACKED_OR_ENCRYPTED" in s.get("verdict", "") or "HIGH_ENTROPY_GT_7.5" in s.get("verdict", ""))
            and s.get("name", "").lower() != ".rsrc"
        ]
        non_std_secs = list((header_data or {}).get("non_standard_sections") or [])
        if not non_std_secs:
            non_std_secs = [s["name"] for s in sections if "NON_STANDARD_SECTION" in s.get("verdict", "")]

        deep_res = {
            "binary_identity": (header_data or {}).get("binary_identity") or {},
            "iat_xref_validation": (header_data or {}).get("iat_xref_validation") or {},
            "vulnerabilities": (header_data or {}).get("vulnerabilities") or [],
            "vune_counts": (header_data or {}).get("vune_counts") or {"total": 0, "high": 0, "medium": 0, "low": 0},
            "evidence_proofs": (header_data or {}).get("evidence_proofs") or [],
            "critical_proof_count": int((header_data or {}).get("critical_proof_count", 0) or 0),
            "high_proof_count": int((header_data or {}).get("high_proof_count", 0) or 0),
            "detected_urls": (header_data or {}).get("detected_urls") or [],
        }
        sig_info = {
            "trusted_valid": sig_valid,
            "status": sig_status,
            "tampered": sig_tampered,
            "signer_subject": (header_data or {}).get("signer_subject"),
            "winerror_hex": (header_data or {}).get("signature_winerror", "0x0"),
        }

        rwx_secs = [s["name"] for s in sections if "RWX" in s.get("verdict", "") or s.get("perms") == "RWX"]
        drm_vm_secs = [s["name"] for s in sections if "DRM_VM_CANDIDATE" in s.get("verdict", "")]
        high_ent_secs = [
            s["name"] for s in sections if s.get("entropy", 0.0) > 7.2 and s.get("name", "").lower() != ".rsrc"
        ]

        ps_status = str(pesieve_data.get("status", "")) if isinstance(pesieve_data, dict) else ""
        ps_report = pesieve_data.get("report", {}) if isinstance(pesieve_data, dict) else {}
        ps_scan = ps_report.get("scan_report", ps_report).get("scanned", {}) if isinstance(ps_report, dict) else {}
        ps_mod = ps_scan.get("modified", ps_scan) if isinstance(ps_scan, dict) else {}
        replaced = int(ps_mod.get("replaced", 0) or 0) if isinstance(ps_mod, dict) else 0
        implanted = (
            (int(ps_mod.get("implanted", 0) or 0) + int(ps_mod.get("implanted_pe", 0) or 0) + int(ps_mod.get("implanted_shc", 0) or 0))
            if isinstance(ps_mod, dict) else 0
        )

        reg_map = system_data.get("registry_persistence", {}) if isinstance(system_data, dict) else {}
        defender_exclusions = [
            f"{k}:{val_k}"
            for k in ("Defender_Exclusions", "Defender_Active_Exclusions")
            for val_k in (reg_map.get(k) or {}).keys()
            if val_k != "_access"
        ]

        deep_proc = (system_data or {}).get("runtime_process_deep") or {}
        priv_rwx_cnt = int((deep_proc.get("rwx_memory_summary") or {}).get("private_rwx_count", 0) or 0)
        crack_mods = (deep_proc.get("loaded_modules_summary") or {}).get("crack_or_bypass_modules", [])
        k_drv = (system_data or {}).get("kernel_drivers") or {}
        hv_drvs = k_drv.get("hypervisor_suspect_drivers", [])
        unsig_drvs = k_drv.get("unsigned_or_tampered_drivers", [])
        posture = (system_data or {}).get("security_posture") or {}
        ext_conns = (system_data or {}).get("external_connections") or []

        ledger_eval = BinarySecurityAuditor._evaluate_pe_validation_ledger(
            fname=fname,
            ext=ext,
            file_size=file_size,
            has_sig=sig_valid,
            sig_info=sig_info,
            flagged_iat=flagged,
            tls_callbacks=tls_cbs,
            ep_sec=ep_sec,
            rwx_secs=rwx_secs,
            packed_secs=packed_secs,
            non_standard_secs=non_std_secs,
            drm_vm_secs=drm_vm_secs,
            high_entropy_gt75_bytes=int(static_data.get("high_entropy_gt75_bytes", 0) or 0) if static_data else 0,
            overlay_size=int(ov_info.get("size", 0) or 0),
            overlay_entropy=float(ov_info.get("entropy", 0.0) or 0.0),
            is_proxy_crack_name=fname.lower() in CRACK_PROXY_DLL_NAMES,
            has_double_ext=BinarySecurityAuditor._has_double_extension(fname),
            deep_res=deep_res,
            replaced_count=replaced,
            implanted_count=implanted,
            priv_rwx_cnt=priv_rwx_cnt,
            crack_mods=crack_mods,
            ext_conns=ext_conns,
            hv_drvs=hv_drvs,
            unsig_drvs=unsig_drvs,
            posture=posture,
            defender_exclusions=defender_exclusions,
        )

        drm_score = 0
        drm_notes: List[str] = []

        if die_prots:
            drm_score += 45
            drm_notes.append(f"DIE Protection detected: {', '.join(die_prots[:4])}")
        if drm_vm_secs:
            drm_score += 40
            drm_notes.append(f"Large high-entropy VM section(s): {', '.join(drm_vm_secs)} (Typical of Denuvo / VMProtect)")
        elif gt75_mb >= 10.0:
            drm_score += 30
            drm_notes.append(f"Heavy >=7.5 bit/byte blocks present ({gt75_mb} MB) indicating encrypted VM/Denuvo payload")
        if tls_cbs:
            drm_score += 20
            drm_notes.append(f"{len(tls_cbs)} TLS callback(s) registered before EntryPoint")
        if "Anti_Debug_DRM_Or_Evasion" in flagged:
            drm_score += 15
            drm_notes.append(f"Anti-debug/profiler imports ({len(flagged['Anti_Debug_DRM_Or_Evasion'])} APIs)")

        drm_score = min(100, drm_score)
        malware_score = int(ledger_eval["risk_score"])
        val_ledger = ledger_eval["validation_ledger"]
        file_status_detail = ledger_eval["file_status_detail"]
        malware_notes: List[str] = []
        for vt in val_ledger["verified_threats"]:
            malware_notes.append(f"[VERIFIED] {vt['proof_id']} @ {vt['location']}: {vt['evidence']}")
        for ftxt in ledger_eval["findings"]:
            if not any(ftxt.startswith(pfx) for pfx in ("VALID_SIGNED_BINARY", "DRM_VM_CANDIDATE", "UNSIGNED_EXE")):
                if ftxt not in malware_notes:
                    malware_notes.append(ftxt)
        if defender_exclusions and rwx_secs:
            malware_notes.append(f"System hosts {len(defender_exclusions)} Defender exclusion entries")

        if file_status_detail == "VERIFIED_MALICIOUS":
            plain_summary = (
                "VERIFIED MALICIOUS PROOF: Exact byte offsets, code xrefs, or live PE-sieve implants confirmed high-risk payload. "
                "Do NOT run on host OS; inspect inside isolated VM/Sandbox."
            )
        elif file_status_detail == "TAMPERED_BINARY":
            plain_summary = (
                "TAMPERED / MODIFIED BINARY: Authenticode hash is broken after compilation (crack/patch or trojanized file). "
                "Verify SHA-256 and runtime modules before execution."
            )
        elif file_status_detail == "EXPLOIT_SURFACE_HIGH":
            plain_summary = (
                "ELEVATED RISK / EXPLOIT SURFACE: RWX memory, verified injection chain, or unsigned Ring-0/1 anomaly observed. "
                "Inspect verified proofs & VUNEs below."
            )
        elif drm_score >= 40 and malware_score < 35:
            plain_summary = (
                "LIKELY COMMERCIAL DRM / PACKER: Large >7.5 bit/byte encrypted/Denuvo blocks or TLS/anti-debug traits "
                "with zero verified malicious payload proofs."
            )
        elif file_status_detail == "UNSIGNED_APP_NO_PROOF":
            plain_summary = (
                "UNSIGNED APP (NO MALICIOUS PROOF): Binary lacks publisher signature and may contain compiler VUNEs, "
                "but zero malware/ransomware/stealer proofs were verified."
            )
        else:
            plain_summary = (
                "VERIFIED CLEAN / LOW ANOMALY: Signed or clean profile with no heavy DRM VM sections and zero verified threats."
            )

        three_way_attribution = BinarySecurityAuditor.build_three_way_attribution(
            static_data=static_data,
            header_data=header_data,
            pesieve_data=pesieve_data,
            system_data=system_data,
            folder_report=folder_report,
            string_iocs=string_iocs,
        )

        return {
            "drm_confidence_score": drm_score,
            "malware_risk_score": malware_score,
            "risk_tier": ledger_eval["risk_tier"],
            "file_status_detail": file_status_detail,
            "plain_summary": plain_summary,
            "drm_indicators": drm_notes or ["No heavy DRM virtualization signatures detected."],
            "malware_indicators": malware_notes or ["No verified malicious threats detected (heuristics calibrated against false positives)."],
            "three_way_attribution": three_way_attribution,
            "high_entropy_sections": high_ent_secs,
            "pesieve_status": ps_status or "not_run",
            "pesieve_failure_classification": BinarySecurityAuditor.classify_pesieve_result(pesieve_data),
            "denuvo_residual_blocks_mb": gt75_mb,
            "validation_ledger": val_ledger,
            "binary_identity": deep_res["binary_identity"],
            "iat_xref_validation": deep_res["iat_xref_validation"],
            "vulnerabilities": deep_res["vulnerabilities"],
            "vune_counts": deep_res["vune_counts"],
            "evidence_proofs": deep_res["evidence_proofs"],
            "critical_proof_count": deep_res["critical_proof_count"],
            "high_proof_count": deep_res["high_proof_count"],
            "detected_urls": deep_res["detected_urls"],
        }

    @staticmethod
    def build_research_continuity_summary(
        single_report: Optional[Dict[str, Any]] = None,
        folder_report: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Compile a 4-stage research schema tracking static, Ring-3 runtime, Ring-1 posture, IOCs & next steps."""
        single_report = single_report or {}
        folder_report = folder_report or {}
        s = single_report.get("static") or {}
        h = single_report.get("headers") or {}
        p = single_report.get("pesieve") or {}
        sys_a = single_report.get("system_audit") or {}

        ps_status = str(p.get("status", "not_run"))
        ps_report = p.get("report", {}) if isinstance(p, dict) else {}
        ps_scanned = ps_report.get("scan_report", ps_report).get("scanned", {}) if isinstance(ps_report, dict) else {}
        ps_mod = ps_scanned.get("modified", {}) if isinstance(ps_scanned, dict) else {}

        deep_proc = sys_a.get("runtime_process_deep") or {}
        mod_sum = deep_proc.get("loaded_modules_summary") or {}
        rwx_sum = deep_proc.get("rwx_memory_summary") or {}
        posture = sys_a.get("security_posture") or {}
        k_drv = sys_a.get("kernel_drivers") or {}

        stage_coverage = {
            "stage_1_static_die_headers": "COMPLETE" if (s and h) else ("FOLDER_ONLY" if folder_report else "NOT_RUN"),
            "stage_2_ring3_pesieve": (
                "COMPLETE" if ps_status in ("ok", "ok_partial_timeout")
                else f"INCOMPLETE ({ps_status.upper()})" if ps_status != "not_run" else "NOT_RUN"
            ),
            "stage_3_ring3_modules_rwx_and_ring1_drivers": (
                "COMPLETE" if (deep_proc and k_drv and posture)
                else "POSTURE_ONLY" if (k_drv or posture) else "NOT_RUN"
            ),
            "stage_4_startup_configs_network_registry": (
                "COMPLETE" if (sys_a and folder_report)
                else "PARTIAL" if (sys_a or folder_report) else "NOT_RUN"
            ),
        }

        target_hashes: List[Dict[str, str]] = []
        if s.get("file_path") and s.get("sha256"):
            target_hashes.append({
                "file": os.path.basename(s["file_path"]),
                "sha256": s["sha256"],
                "signature_status": h.get("signature_status", "-"),
            })
        for fitem in (folder_report.get("files") or [])[:40]:
            if fitem.get("risk_tier") != "CLEAN":
                target_hashes.append({
                    "file": fitem.get("rel_path", fitem.get("file_name", "-")),
                    "sha256": fitem.get("sha256", "-"),
                    "tier": fitem.get("risk_tier", "-"),
                    "signature_status": fitem.get("signature_status", "-"),
                })

        next_steps: List[str] = []
        if ps_status in ("timeout", "error", "not_run"):
            next_steps.append(
                "Run or re-verify Ring-3 PE-sieve against active game PID (if giant game timed out, run elevated: "
                "pe-sieve64.exe /pid <PID> /data 0 /shellc 1 /iat 1 /dir D:\\RM\\scan_game /json)."
            )
        if not deep_proc:
            next_steps.append(
                "Launch target inside isolated VM/Sandbox, click [PICK PROC] on live game PID, then run Layer 4 "
                "to capture loaded bypass DLLs & live VirtualQueryEx RWX regions."
            )
        exe_name = os.path.basename(s.get("file_path", "") or "") or "<Game>.exe"
        next_steps.append(
            f"Run Sysinternals ProcMon during cold startup with filter [Process Name is {exe_name}] to capture "
            ".ini config reads, Registry writes, and offline activation blocks (save .PML alongside this JSON)."
        )
        if target_hashes:
            next_steps.append("Check SHA-256 values of CRITICAL/HIGH/REVIEW and tampered-signature files on VirusTotal.")

        return {
            "schema_version": "vexa_research_v2",
            "generated_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            "methodology_coverage": stage_coverage,
            "denuvo_entropy_proof": {
                "file_path": s.get("file_path", "-"),
                "file_size_bytes": s.get("file_size_bytes", 0),
                "overall_entropy": s.get("overall_entropy", 0.0),
                "entropy_sparkline": (s.get("entropy_profile") or {}).get("sparkline", ""),
                "sections_gt_7_5_bit_per_byte": s.get("sections_gt_75", []),
                "bytes_gt_7_5": s.get("high_entropy_gt75_bytes", 0),
                "mb_gt_7_5": s.get("high_entropy_gt75_mb", 0.0),
                "die_protections": s.get("die_protections", []),
                "denuvo_residual_likely": s.get("denuvo_residual_likely", False),
            },
            "signature_and_tamper_status": {
                "directory_present": h.get("authenticode_present", False),
                "trusted_valid": h.get("authenticode_valid", False),
                "signature_status": h.get("signature_status", "-"),
                "signature_tampered": h.get("signature_tampered", False),
                "signer_subject": h.get("signer_subject"),
            },
            "ring3_runtime_audit": {
                "pesieve_status": ps_status,
                "pesieve_failure_classification": BinarySecurityAuditor.classify_pesieve_result(p),
                "pesieve_scan_duration_seconds": p.get("scan_duration_seconds") if isinstance(p, dict) else None,
                "pesieve_total_scanned": int(ps_scanned.get("total", 0) or 0) if isinstance(ps_scanned, dict) else 0,
                "pesieve_patched": int(ps_mod.get("patched", 0) or 0) if isinstance(ps_mod, dict) else 0,
                "pesieve_replaced": int(ps_mod.get("replaced", 0) or 0) if isinstance(ps_mod, dict) else 0,
                "pesieve_iat_hooked": int(ps_mod.get("iat_hooked", 0) or 0) if isinstance(ps_mod, dict) else 0,
                "pesieve_implanted_pe": int(ps_mod.get("implanted_pe", 0) or 0) if isinstance(ps_mod, dict) else 0,
                "pesieve_implanted_shc": int(ps_mod.get("implanted_shc", 0) or 0) if isinstance(ps_mod, dict) else 0,
                "loaded_total_modules": mod_sum.get("total_modules", 0),
                "loaded_bypass_or_game_dlls": mod_sum.get("crack_or_bypass_modules", []),
                "live_rwx_regions_total": rwx_sum.get("rwx_region_count", 0),
                "live_private_rwx_regions": rwx_sum.get("private_rwx_count", 0),
                "live_private_rwx_bytes": rwx_sum.get("private_rwx_bytes", 0),
            },
            "ring_minus1_hypervisor_and_drivers": {
                "posture_verdict": posture.get("posture_verdict", "UNKNOWN"),
                "secure_boot_enabled": posture.get("secure_boot_enabled"),
                "secure_boot_source": posture.get("secure_boot_source", "Unavailable"),
                "hvci_memory_integrity_enabled": posture.get("hvci_memory_integrity_enabled"),
                "vbs_enabled": posture.get("vbs_enabled"),
                "testsigning_enabled": posture.get("testsigning_enabled", False),
                "nointegritychecks_enabled": posture.get("nointegritychecks_enabled", False),
                "system_start_options": posture.get("system_start_options", ""),
                "hypervisor_bypass_warnings": posture.get("hypervisor_bypass_warnings", []),
                "total_running_drivers": k_drv.get("total_loaded_drivers", 0),
                "anti_cheat_drivers": k_drv.get("anti_cheat_drivers", []),
                "outside_system32_drivers": k_drv.get("outside_system32_drivers", []),
                "unsigned_or_tampered_drivers": k_drv.get("unsigned_or_tampered_drivers", []),
                "hypervisor_suspect_drivers": k_drv.get("hypervisor_suspect_drivers", []),
            },
            "iocs": {
                "priority_sha256_targets": target_hashes,
                "external_public_sockets": sys_a.get("external_connections", []),
                "hosts_file_entries": sys_a.get("hosts_file_entries", []),
                "startup_config_handles": deep_proc.get("config_and_startup_handles", []),
                "crack_config_files": (folder_report.get("stats") or {}).get("crack_config_files", []),
            },
            "recommended_next_steps": next_steps,
        }

    def launch_pebear(self_or_target: Any = None, target_path: Optional[str] = None) -> bool:
        """Launch external PE-bear.exe against loaded/given PE or standalone with cwd=os.path.dirname(pebear)."""
        from vexa.core.orchestrator import launch_pebear_process

        resolved_target: Optional[str] = target_path
        if resolved_target is None:
            if isinstance(self_or_target, BinarySecurityAuditor):
                resolved_target = self_or_target.target_pe_path
            elif isinstance(self_or_target, str):
                resolved_target = self_or_target
        res = launch_pebear_process(resolved_target)
        return bool(res.get("ok"))

    @staticmethod
    def _stream_digest(file_path: str, algo: str) -> str:
        """Compute a cryptographic digest in 4MB chunks without loading the file into RAM."""
        hasher = hashlib.new(algo)
        with open(file_path, "rb") as f:
            while chunk := f.read(4 * 1024 * 1024):
                hasher.update(chunk)
        return hasher.hexdigest()

    @classmethod
    def stream_sha256(cls, file_path: str) -> str:
        """Compute file SHA-256 in 4MB chunks without loading the file into RAM."""
        return cls._stream_digest(file_path, "sha256")

    @classmethod
    def stream_md5(cls, file_path: str) -> str:
        """Compute file MD5 in 4MB chunks without loading the file into RAM."""
        return cls._stream_digest(file_path, "md5")

    @staticmethod
    def _has_double_extension(filename: str) -> bool:
        parts = filename.lower().split(".")
        if len(parts) < 3:
            return False
        lure_exts = {"txt", "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "zip", "rar", "nfo", "mp4", "ini"}
        return parts[-2] in lure_exts

    @staticmethod
    def scan_script_text(content: str, file_name: str = "") -> Dict[str, Any]:
        """Evaluate script text against command/ransomware/evasion IOC rules."""
        hits: List[Dict[str, Any]] = []
        score = 0
        for rule_id, weight, severity, desc, pattern in SCRIPT_THREAT_RULES:
            m = pattern.search(content)
            if m:
                score += weight
                hits.append({
                    "rule_id": rule_id,
                    "severity": severity,
                    "description": desc,
                    "match_sample": m.group(0)[:80].strip(),
                })

        if file_name and BinarySecurityAuditor._has_double_extension(file_name):
            score += 35
            hits.append({
                "rule_id": "DOUBLE_EXTENSION_LURE",
                "severity": "HIGH",
                "description": "Double extension filename attempts to disguise an executable/script.",
                "match_sample": file_name,
            })

        score = min(100, score)
        tier = "CRITICAL" if score >= 50 else "HIGH" if score >= 30 else "REVIEW" if score >= 15 else "CLEAN"
        return {"risk_score": score, "risk_tier": tier, "hits": hits}

    @classmethod
    def audit_pe_fast_triage(cls, file_path: str, run_die: bool = False) -> Dict[str, Any]:
        """Lightweight single-pass PE triage suitable for scanning whole game/crack folders."""
        abs_p = os.path.abspath(file_path)
        fname = os.path.basename(abs_p)
        ext = os.path.splitext(fname)[1].lower()
        file_size = os.path.getsize(abs_p)
        sha256_hash = cls.stream_sha256(abs_p)

        is_proxy_crack_name = fname.lower() in CRACK_PROXY_DLL_NAMES
        has_double_ext = cls._has_double_extension(fname)

        pe = None
        try:
            with open(abs_p, "rb") as f:
                magic = f.read(2)
                if magic != b"MZ":
                    return {
                        "file_path": abs_p,
                        "file_name": fname,
                        "kind": "NON_PE_EXE_EXT",
                        "extension": ext,
                        "size_bytes": file_size,
                        "sha256": sha256_hash,
                        "signed": False,
                        "signature_status": "INVALID_PE",
                        "overall_entropy": 0.0,
                        "risk_score": 25,
                        "risk_tier": "REVIEW",
                        "file_status_detail": "INVALID_PE_HEADER",
                        "vulnerabilities": [{
                            "vuln_id": "VUNE-NON-MZ-EXEC",
                            "severity": "MEDIUM",
                            "title": "Executable Extension Without Valid MZ Header",
                            "location": "Offset 0x0",
                            "proof": f"magic={magic!r}",
                            "explanation": "File has PE extension (.exe/.dll/.sys) but is not a valid Windows PE image.",
                        }],
                        "vune_counts": {"total": 1, "high": 0, "medium": 1, "low": 0},
                        "evidence_proofs": [],
                        "critical_proof_count": 0,
                        "high_proof_count": 0,
                        "binary_identity": {},
                        "iat_xref_validation": {},
                        "detected_urls": [],
                        "validation_ledger": {
                            "validation_verdict": "INVALID_PE_HEADER",
                            "has_verified_critical_proof": False,
                            "verified_threat_count": 0,
                            "unverified_heuristic_count": 1,
                            "verified_threats": [],
                            "unverified_heuristics": [{"signal": "INVALID_PE_HEADER", "status": "FORMAT_MISMATCH", "reason": "Non-MZ bytes"}],
                            "calibration_note": "Non-MZ PE extension flagged for manual inspection.",
                        },
                        "findings": ["INVALID_PE_HEADER: Executable extension does not start with MZ"],
                        "beginner_note": "File berekstensi program (.exe/.dll) tetapi strukturnya tidak valid/rusak.",
                    }

            pe = pefile.PE(abs_p, fast_load=True)
            dirs = [
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            ]
            pe.parse_data_directories(directories=dirs)

            has_sec_dir = cls._check_authenticode_present(pe, file_size)
            sig_info = verify_authenticode_signature(
                abs_p, has_sec_dir_hint=has_sec_dir, check_catalog_if_unsigned=(ext == ".sys")
            )
            has_sig = sig_info["trusted_valid"]
            sig_status = sig_info["status"]
            tls_cbs = cls._extract_tls_callbacks(pe)
            imported_dlls, flagged_iat = cls._extract_flagged_iat(pe)

            opt = pe.OPTIONAL_HEADER
            ep_rva = opt.AddressOfEntryPoint
            ep_sec = "OUTSIDE_SECTIONS"
            for sec in pe.sections:
                span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
                if sec.VirtualAddress <= ep_rva < (sec.VirtualAddress + span):
                    ep_sec = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
                    break

            rwx_secs: List[str] = []
            packed_secs: List[str] = []
            drm_vm_secs: List[str] = []
            non_standard_secs: List[str] = []
            sections_gt_75: List[Dict[str, Any]] = []
            high_entropy_gt75_bytes = 0
            overall_entropy = 0.0
            entropy_sparkline = ""
            overlay_size = 0
            overlay_entropy = 0.0
            deep_res: Dict[str, Any] = {
                "binary_identity": {},
                "iat_xref_validation": {},
                "vulnerabilities": [],
                "vune_counts": {"total": 0, "high": 0, "medium": 0, "low": 0},
                "evidence_proofs": [],
                "critical_proof_count": 0,
                "high_proof_count": 0,
                "detected_urls": [],
            }

            if file_size > 0:
                with open(abs_p, "rb") as f:
                    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                        with memoryview(mm) as root_mv:
                            overall_entropy = cls.calculate_shannon_entropy(root_mv)
                            entropy_sparkline = cls.compute_entropy_profile(root_mv, windows=12).get("sparkline", "")
                            for idx, sec in enumerate(pe.sections):
                                sname = sec.Name.decode("utf-8", errors="ignore").strip("\x00") or f"SEC_{idx}"
                                sname_low = sname.lower()
                                raw_ptr = sec.PointerToRawData
                                raw_sz = sec.SizeOfRawData
                                slice_end = min(raw_ptr + raw_sz, file_size)
                                if raw_sz > 0 and 0 <= raw_ptr < file_size and slice_end > raw_ptr:
                                    with root_mv[raw_ptr:slice_end] as sec_mv:
                                        sec_h = cls.calculate_shannon_entropy(sec_mv)
                                else:
                                    sec_h = 0.0
                                perms, verdict = cls._classify_section_flags(
                                    sec_h, raw_sz, sec.Misc_VirtualSize, sec.Characteristics, sec_name=sname
                                )
                                if perms == "RWX":
                                    rwx_secs.append(sname)
                                if "DRM_VM_CANDIDATE" in verdict:
                                    drm_vm_secs.append(sname)
                                elif ("PACKED_OR_ENCRYPTED" in verdict or "HIGH_ENTROPY_GT_7.5" in verdict) and sname_low != ".rsrc":
                                    packed_secs.append(sname)
                                if "NON_STANDARD_SECTION" in verdict:
                                    non_standard_secs.append(sname)
                                if sec_h >= 7.5 and sname_low != ".rsrc" and raw_sz > 0:
                                    high_entropy_gt75_bytes += raw_sz
                                    sections_gt_75.append({"name": sname, "rsize": raw_sz, "entropy": sec_h})

                            ov_off = pe.get_overlay_data_start_offset()
                            if ov_off is not None and 0 <= ov_off < file_size:
                                with root_mv[ov_off:] as ov_mv:
                                    overlay_size = len(ov_mv)
                                    overlay_entropy = cls.calculate_shannon_entropy(ov_mv)

                            deep_res = analyze_pe_vunes_and_proofs(
                                pe=pe,
                                root_mv=root_mv,
                                file_path=abs_p,
                                file_size=file_size,
                                has_sig=has_sig,
                                sig_info=sig_info,
                                flagged_iat=flagged_iat,
                                imported_dlls=imported_dlls,
                                rwx_sections=rwx_secs,
                                deep_string_scan=True,
                            )

            ledger_eval = cls._evaluate_pe_validation_ledger(
                fname=fname,
                ext=ext,
                file_size=file_size,
                has_sig=has_sig,
                sig_info=sig_info,
                flagged_iat=flagged_iat,
                tls_callbacks=tls_cbs,
                ep_sec=ep_sec,
                rwx_secs=rwx_secs,
                packed_secs=packed_secs,
                non_standard_secs=non_standard_secs,
                drm_vm_secs=drm_vm_secs,
                high_entropy_gt75_bytes=high_entropy_gt75_bytes,
                overlay_size=overlay_size,
                overlay_entropy=overlay_entropy,
                is_proxy_crack_name=is_proxy_crack_name,
                has_double_ext=has_double_ext,
                deep_res=deep_res,
            )

            die_result: Optional[Dict[str, Any]] = None
            if run_die:
                die_result = cls.run_diec_for_path(abs_p)

            return {
                "file_path": abs_p,
                "file_name": fname,
                "kind": f"PE ({ext.lstrip('.').upper()})",
                "extension": ext,
                "size_bytes": file_size,
                "sha256": sha256_hash,
                "signed": has_sig,
                "authenticode_dir_present": has_sec_dir,
                "signature_status": sig_status,
                "signature_tampered": sig_info["tampered"],
                "signer_subject": sig_info.get("signer_subject"),
                "overall_entropy": overall_entropy,
                "entropy_sparkline": entropy_sparkline,
                "high_entropy_gt75_bytes": high_entropy_gt75_bytes,
                "high_entropy_gt75_mb": round(high_entropy_gt75_bytes / (1024 * 1024), 2),
                "sections_gt_75": sections_gt_75,
                "overlay_size": overlay_size,
                "overlay_entropy": overlay_entropy,
                "rwx_sections": rwx_secs,
                "packed_sections": packed_secs,
                "non_standard_sections": non_standard_secs,
                "drm_vm_sections": drm_vm_secs,
                "tls_callbacks": len(tls_cbs),
                "flagged_iat": flagged_iat,
                "is_proxy_crack_name": is_proxy_crack_name,
                "die_scan": die_result,
                "risk_score": ledger_eval["risk_score"],
                "risk_tier": ledger_eval["risk_tier"],
                "file_status_detail": ledger_eval["file_status_detail"],
                "validation_ledger": ledger_eval["validation_ledger"],
                "binary_identity": deep_res["binary_identity"],
                "iat_xref_validation": deep_res["iat_xref_validation"],
                "vulnerabilities": deep_res["vulnerabilities"],
                "vune_counts": deep_res["vune_counts"],
                "evidence_proofs": deep_res["evidence_proofs"],
                "critical_proof_count": deep_res["critical_proof_count"],
                "high_proof_count": deep_res["high_proof_count"],
                "detected_urls": deep_res["detected_urls"],
                "findings": ledger_eval["findings"],
                "beginner_note": ledger_eval["beginner_note"],
            }
        except Exception as exc:
            return {
                "file_path": abs_p,
                "file_name": fname,
                "kind": f"PE_ERROR ({ext.lstrip('.').upper()})",
                "extension": ext,
                "size_bytes": file_size,
                "sha256": sha256_hash,
                "signed": False,
                "signature_status": "PARSE_ERROR",
                "overall_entropy": 0.0,
                "risk_score": 20,
                "risk_tier": "REVIEW",
                "file_status_detail": "PE_PARSE_ERROR",
                "vulnerabilities": [{
                    "vuln_id": "VUNE-PE-CORRUPT",
                    "severity": "LOW",
                    "title": "PE Structure Failed Standard Parse",
                    "location": "PE Headers",
                    "proof": str(exc)[:120],
                    "explanation": "Corrupted headers or custom packer obfuscates PE directories.",
                }],
                "vune_counts": {"total": 1, "high": 0, "medium": 0, "low": 1},
                "evidence_proofs": [],
                "critical_proof_count": 0,
                "high_proof_count": 0,
                "binary_identity": {},
                "iat_xref_validation": {},
                "detected_urls": [],
                "validation_ledger": {
                    "validation_verdict": "PE_PARSE_ERROR",
                    "has_verified_critical_proof": False,
                    "verified_threat_count": 0,
                    "unverified_heuristic_count": 1,
                    "verified_threats": [],
                    "unverified_heuristics": [{"signal": "PE_PARSE_ERROR", "status": "OBFUSCATED_OR_CORRUPT", "reason": str(exc)[:120]}],
                    "calibration_note": "PE parse exception raised; manual DIE/PE-bear inspection recommended.",
                },
                "findings": [f"PE_PARSE_ERROR: {exc}"],
                "beginner_note": f"Gagal membaca struktur PE secara normal ({exc}); file mungkin rusak atau terproteksi.",
            }
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass

    @staticmethod
    def _inspect_text_vunes_and_proofs(text: str, ext: str, hits: Sequence[Dict[str, Any]], ext_urls: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Extract VUNEs and line-anchored byte/pattern proofs for scripts, shortcuts, and configs."""
        vunes: List[Dict[str, Any]] = []
        proofs: List[Dict[str, Any]] = []

        cleartext_urls = [
            u for u in ext_urls
            if not is_benign_pki_or_schema_http(u)
        ]
        if cleartext_urls:
            vunes.append({
                "vuln_id": "VUNE-CLEARTEXT-HTTP",
                "severity": "LOW",
                "title": f"Cleartext HTTP Endpoint in {ext.upper() or 'TEXT'}",
                "location": f"Text ({len(cleartext_urls)} URL(s))",
                "proof": cleartext_urls[0][:120],
                "explanation": "Unencrypted HTTP URL in script/config can be intercepted or tampered over MITM.",
            })

        secret_re = re.compile(
            r"(?:-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|(?:password|api_key|secret_key|token)\s*[:=]\s*['\"][^'\"\r\n]{6,}['\"])",
            re.IGNORECASE,
        )
        for sm in itertools.islice(secret_re.finditer(text), 4):
            line_no = text.count("\n", 0, sm.start()) + 1
            raw_s = sm.group(0).strip()
            redacted = raw_s[:24] + "..." if len(raw_s) > 28 else raw_s
            vunes.append({
                "vuln_id": "VUNE-HARDCODED-SECRET",
                "severity": "HIGH",
                "title": "Hardcoded Credential / Token in Text File",
                "location": f"Line {line_no}",
                "proof": redacted,
                "explanation": "Plaintext token or secret stored inside readable script/config.",
            })
            proofs.append({
                "proof_id": "TEXT_SECRET_PROOF",
                "severity": "HIGH",
                "category": "SECRET_EXPOSURE",
                "section": f"Line {line_no}",
                "file_offset": hex(sm.start()),
                "rva": "-",
                "snippet": redacted,
                "verified_by": "Exact script/config regex line match",
            })

        if ext in (".ps1", ".bat", ".cmd") and re.search(r"-ExecutionPolicy\s+Bypass", text, re.IGNORECASE):
            vunes.append({
                "vuln_id": "VUNE-EXECUTION-POLICY-BYPASS",
                "severity": "MEDIUM",
                "title": "PowerShell ExecutionPolicy Bypass Flag",
                "location": "Command Arguments",
                "proof": "-ExecutionPolicy Bypass",
                "explanation": "Weakens local script execution policy controls.",
            })

        for h in hits:
            sample = str(h.get("match_sample", "") or "")
            pos = text.find(sample) if sample else -1
            line_no = (text.count("\n", 0, pos) + 1) if pos >= 0 else 1
            sev = str(h.get("severity", "HIGH")).upper()
            proofs.append({
                "proof_id": f"SCRIPT_RULE_{h.get('rule_id', 'HIT')}",
                "severity": sev,
                "category": "SCRIPT_PAYLOAD",
                "section": f"Line {line_no}",
                "file_offset": hex(max(0, pos)),
                "rva": "-",
                "snippet": sample[:120],
                "verified_by": "Script IOC exact pattern match",
            })

        return vunes, proofs

    @classmethod
    def _inspect_script_file(cls, file_path: str) -> Dict[str, Any]:
        abs_p = os.path.abspath(file_path)
        fname = os.path.basename(abs_p)
        ext = os.path.splitext(fname)[1].lower()
        size_bytes = os.path.getsize(abs_p)
        sha256_hash = cls.stream_sha256(abs_p)
        with open(abs_p, "rb") as f:
            raw = f.read(256 * 1024)
        text = raw.decode("utf-8", errors="ignore")
        scan = cls.scan_script_text(text, fname)
        hits = scan["hits"]
        urls = re.findall(r"https?://[^\s\"'<>]{6,120}", text, re.IGNORECASE)
        ext_urls = [u for u in urls if not any(loc in u.lower() for loc in ("127.0.0.1", "localhost", "0.0.0.0"))]
        vunes, proofs = cls._inspect_text_vunes_and_proofs(text, ext, hits, ext_urls)
        vune_counts = {
            "total": len(vunes),
            "high": sum(1 for v in vunes if v["severity"] == "HIGH"),
            "medium": sum(1 for v in vunes if v["severity"] == "MEDIUM"),
            "low": sum(1 for v in vunes if v["severity"] == "LOW"),
        }
        crit_p = sum(1 for p in proofs if p["severity"] == "CRITICAL")
        high_p = sum(1 for p in proofs if p["severity"] == "HIGH")
        risk_tier = scan["risk_tier"]
        file_status = "VERIFIED_MALICIOUS" if risk_tier == "CRITICAL" else ("EXPLOIT_SURFACE_HIGH" if risk_tier == "HIGH" else "VERIFIED_CLEAN")
        findings = [f"{h['rule_id']}: {h['match_sample']}" for h in hits] or ["No dangerous script commands found"]
        beginner_note = (
            " ".join(h["description"] for h in hits)
            if hits else "Script teks biasa tanpa perintah unduh payload, penghapusan backup, atau mematikan Defender."
        )
        return {
            "file_path": abs_p,
            "file_name": fname,
            "kind": f"SCRIPT ({ext.lstrip('.').upper()})",
            "extension": ext,
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
            "signed": False,
            "signature_status": "SCRIPT_TEXT",
            "overall_entropy": cls.calculate_shannon_entropy(raw),
            "risk_score": scan["risk_score"],
            "risk_tier": risk_tier,
            "file_status_detail": file_status,
            "vulnerabilities": vunes,
            "vune_counts": vune_counts,
            "evidence_proofs": proofs,
            "critical_proof_count": crit_p,
            "high_proof_count": high_p,
            "detected_urls": [{"url": u, "section": "TEXT", "file_offset": "-", "rva": "-"} for u in ext_urls[:10]],
            "validation_ledger": {
                "validation_verdict": file_status,
                "has_verified_critical_proof": risk_tier == "CRITICAL",
                "verified_threat_count": len(proofs),
                "unverified_heuristic_count": 0,
                "verified_threats": [
                    {
                        "proof_id": p["proof_id"],
                        "severity": p["severity"],
                        "location": p["section"],
                        "evidence": p["snippet"],
                        "verified_by": p["verified_by"],
                    }
                    for p in proofs
                ],
                "unverified_heuristics": [],
                "calibration_note": "Script inspected line-by-line for payload commands, secrets, and cleartext URLs.",
            },
            "findings": findings,
            "script_hits": hits,
            "beginner_note": beginner_note,
        }

    @classmethod
    def _inspect_lnk_file(cls, file_path: str) -> Dict[str, Any]:
        abs_p = os.path.abspath(file_path)
        fname = os.path.basename(abs_p)
        size_bytes = os.path.getsize(abs_p)
        sha256_hash = cls.stream_sha256(abs_p)
        with open(abs_p, "rb") as f:
            raw = f.read(512 * 1024)
        ascii_txt = raw.decode("latin-1", errors="ignore")
        utf16_txt = raw.decode("utf-16-le", errors="ignore")
        combined = f"{ascii_txt}\n{utf16_txt}"
        scan = cls.scan_script_text(combined, fname)
        suspicious_shell = re.search(r"(powershell\.exe|cmd\.exe|mshta\.exe|wscript\.exe|cscript\.exe)", combined, re.IGNORECASE)
        hits = list(scan["hits"])
        score = scan["risk_score"]
        if suspicious_shell and score < 30:
            score += 25
            hits.append({
                "rule_id": "LNK_SHELL_TARGET",
                "severity": "MEDIUM",
                "description": "Windows shortcut launches a script/command shell instead of directly opening a game executable.",
                "match_sample": suspicious_shell.group(0),
            })
        score = min(100, score)
        tier = "CRITICAL" if score >= 50 else "HIGH" if score >= 30 else "REVIEW" if score >= 15 else "CLEAN"
        urls = re.findall(r"https?://[^\s\"'<>]{6,120}", combined, re.IGNORECASE)
        vunes, proofs = cls._inspect_text_vunes_and_proofs(combined, ".lnk", hits, urls)
        if suspicious_shell:
            vunes.append({
                "vuln_id": "VUNE-LNK-SHELL-INDIRECTION",
                "severity": "MEDIUM",
                "title": "Shortcut Invokes Command/Script Interpreter",
                "location": "LNK Target/Arguments",
                "proof": suspicious_shell.group(0),
                "explanation": "LNK shortcuts delegating to cmd/powershell/mshta can hide command-line payloads.",
            })
        vune_counts = {
            "total": len(vunes),
            "high": sum(1 for v in vunes if v["severity"] == "HIGH"),
            "medium": sum(1 for v in vunes if v["severity"] == "MEDIUM"),
            "low": sum(1 for v in vunes if v["severity"] == "LOW"),
        }
        ext = os.path.splitext(fname)[1].lower()
        file_status = "VERIFIED_MALICIOUS" if tier == "CRITICAL" else ("EXPLOIT_SURFACE_HIGH" if tier == "HIGH" else "VERIFIED_CLEAN")
        if hits:
            findings = [f"{h['rule_id']}: {h['match_sample']}" for h in hits]
            beginner_note = " ".join(h["description"] for h in hits)
        elif ext == ".url" and urls:
            findings = [f"URL_SHORTCUT_TARGET: {urls[0][:100]}"]
            beginner_note = "Windows Internet Shortcut (.url) mengarah ke tautan web eksternal; periksa domain sebelum membuka."
        else:
            findings = ["Standard shortcut target"]
            beginner_note = "Shortcut standar tanpa argumen command shell berbahaya."
        return {
            "file_path": abs_p,
            "file_name": fname,
            "kind": "SHORTCUT",
            "extension": os.path.splitext(fname)[1].lower(),
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
            "signed": False,
            "signature_status": "LNK_SHORTCUT",
            "overall_entropy": cls.calculate_shannon_entropy(raw),
            "risk_score": score,
            "risk_tier": tier,
            "file_status_detail": file_status,
            "vulnerabilities": vunes,
            "vune_counts": vune_counts,
            "evidence_proofs": proofs,
            "critical_proof_count": sum(1 for p in proofs if p["severity"] == "CRITICAL"),
            "high_proof_count": sum(1 for p in proofs if p["severity"] == "HIGH"),
            "detected_urls": [{"url": u, "section": "LNK", "file_offset": "-", "rva": "-"} for u in urls[:10]],
            "validation_ledger": {
                "validation_verdict": file_status,
                "has_verified_critical_proof": tier == "CRITICAL",
                "verified_threat_count": len(proofs),
                "unverified_heuristic_count": 0,
                "verified_threats": [
                    {
                        "proof_id": p["proof_id"],
                        "severity": p["severity"],
                        "location": p["section"],
                        "evidence": p["snippet"],
                        "verified_by": p["verified_by"],
                    }
                    for p in proofs
                ],
                "unverified_heuristics": [],
                "calibration_note": "LNK binary strings scanned across ASCII and UTF-16LE.",
            },
            "findings": findings,
            "beginner_note": beginner_note,
        }

    @classmethod
    def _inspect_config_file(cls, file_path: str) -> Optional[Dict[str, Any]]:
        """Inspect .ini/.cfg/.toml crack/emulator configs for external C2 URLs, hooks, secrets, or injector keys."""
        abs_p = os.path.abspath(file_path)
        fname = os.path.basename(abs_p)
        fname_low = fname.lower()
        size_bytes = os.path.getsize(abs_p)
        is_crack_cfg = fname_low in CRACK_CONFIG_FILENAMES
        if size_bytes == 0 or size_bytes > 512 * 1024:
            return None

        with open(abs_p, "rb") as f:
            raw = f.read(256 * 1024)
        text = raw.decode("utf-8", errors="ignore")

        findings: List[str] = []
        score = 0
        beginner_reasons: List[str] = []

        urls = re.findall(r"https?://[^\s\"'<>]{6,120}", text, re.IGNORECASE)
        ext_urls = [u for u in urls if not any(loc in u.lower() for loc in ("127.0.0.1", "localhost", "0.0.0.0"))]
        hook_hits = re.findall(r"(?im)^[ \t]*(?:InjectDll|ForceDll|CustomDll|Loader|Bypass|Exe|TargetExe)\s*=\s*([^\r\n]+)", text)

        if is_crack_cfg:
            score += 15
            findings.append(f"CRACK_CONFIG: Emulator/Bypass config ({fname})")
            beginner_reasons.append(f"Konfigurasi emulator crack ({fname}); periksa apakah memuat DLL tambahan atau mengarahkan koneksi.")
        if hook_hits:
            score += 15
            findings.append(f"CONFIG_HOOK_DIRECTIVE: {', '.join(h.strip()[:40] for h in hook_hits[:3])}")
            beginner_reasons.append("Konfigurasi mendefinisikan penyuntikan/pemuatan modul atau target executable khusus.")
        if ext_urls:
            score += 20
            findings.append(f"CONFIG_EXTERNAL_URL: {', '.join(ext_urls[:3])}")
            beginner_reasons.append("Konfigurasi memuat URL eksternal (pastikan bukan telemetri/auto-updater/C2 mencurigakan).")

        vunes, proofs = cls._inspect_text_vunes_and_proofs(text, os.path.splitext(fname)[1].lower(), [], ext_urls)
        if hook_hits:
            vunes.append({
                "vuln_id": "VUNE-CONFIG-DLL-INJECT",
                "severity": "HIGH",
                "title": "DLL Injection / Bypass Hook Directive in Config",
                "location": fname,
                "proof": f"Hook={hook_hits[0].strip()[:80]}",
                "explanation": "Startup config explicitly directs external DLL injection or executable redirection.",
            })
        if score < 15 and not vunes:
            return None

        vune_counts = {
            "total": len(vunes),
            "high": sum(1 for v in vunes if v["severity"] == "HIGH"),
            "medium": sum(1 for v in vunes if v["severity"] == "MEDIUM"),
            "low": sum(1 for v in vunes if v["severity"] == "LOW"),
        }
        tier = "HIGH" if score >= 35 else ("REVIEW" if score >= 15 else "CLEAN")
        file_status = "EXPLOIT_SURFACE_HIGH" if tier == "HIGH" else "VERIFIED_CLEAN"
        return {
            "file_path": abs_p,
            "file_name": fname,
            "kind": f"CONFIG ({os.path.splitext(fname)[1].lstrip('.').upper()})",
            "extension": os.path.splitext(fname)[1].lower(),
            "size_bytes": size_bytes,
            "sha256": cls.stream_sha256(abs_p),
            "signed": False,
            "signature_status": "CONFIG_TEXT",
            "overall_entropy": cls.calculate_shannon_entropy(raw),
            "risk_score": min(100, score),
            "risk_tier": tier,
            "file_status_detail": file_status,
            "vulnerabilities": vunes,
            "vune_counts": vune_counts,
            "evidence_proofs": proofs,
            "critical_proof_count": sum(1 for p in proofs if p["severity"] == "CRITICAL"),
            "high_proof_count": sum(1 for p in proofs if p["severity"] == "HIGH"),
            "detected_urls": [{"url": u, "section": "CONFIG", "file_offset": "-", "rva": "-"} for u in ext_urls[:10]],
            "validation_ledger": {
                "validation_verdict": file_status,
                "has_verified_critical_proof": False,
                "verified_threat_count": len(proofs),
                "unverified_heuristic_count": 0,
                "verified_threats": [],
                "unverified_heuristics": [],
                "calibration_note": "Config audited for crack hooks, cleartext URLs, and hardcoded secrets.",
            },
            "findings": findings or [v["vuln_id"] for v in vunes],
            "config_urls": ext_urls[:10],
            "beginner_note": " ".join(beginner_reasons) or "Config mengandung endpoint cleartext atau token yang perlu diperiksa.",
        }

    @classmethod
    def scan_game_folder(
        cls,
        folder_path: str,
        progress_cb: Optional[Callable[[str], None]] = None,
        max_files: int = 1500,
        max_die_scans: int = 18,
        detail_progress_cb: Optional[Callable[[float, str, str], None]] = None,
        deep_die: bool = False,
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict[str, Any]:
        """Recursively triage a directory in parallel with MZ pre-filter, VUNE validation, and optional DIE."""
        from vexa.core.folder_scanner import scan_directory_parallel

        return scan_directory_parallel(
            folder_path,
            progress_cb=progress_cb,
            max_files=max_files,
            max_die_scans=max_die_scans,
            detail_progress_cb=detail_progress_cb,
            deep_die=deep_die,
            cancel_event=cancel_event,
        )

    @classmethod
    def _scan_game_folder_legacy(
        cls,
        folder_path: str,
        progress_cb: Optional[Callable[[str], None]] = None,
        max_files: int = 1500,
        max_die_scans: int = 18,
        detail_progress_cb: Optional[Callable[[float, str, str], None]] = None,
    ) -> Dict[str, Any]:
        """Recursively triage an entire game/crack folder across PEs, scripts, configs, and shortcuts with VUNE + REA validation."""
        abs_root = os.path.abspath(folder_path)
        if not os.path.isdir(abs_root):
            raise FileNotFoundError(f"Target folder not found: {folder_path}")

        def emit_prog(pct: float, phase: str, msg: str) -> None:
            clamped = round(max(0.0, min(100.0, pct)), 1)
            if progress_cb:
                progress_cb(msg)
            if detail_progress_cb:
                detail_progress_cb(clamped, phase, msg)

        emit_prog(1.0, "DISCOVERY", f"DISCOVERING FILES // Walking directory tree {os.path.basename(abs_root)}...")

        candidates: List[Tuple[str, str]] = []
        config_candidates: List[str] = []
        total_files_seen = 0
        asset_files_skipped = 0
        total_folder_bytes = 0
        walk_errors: List[str] = []

        for dirpath, _dirnames, filenames in os.walk(abs_root):
            for fname in filenames:
                total_files_seen += 1
                fpath = os.path.join(dirpath, fname)
                try:
                    total_folder_bytes += os.path.getsize(fpath)
                except OSError:
                    pass
                ext = os.path.splitext(fname)[1].lower()
                if ext in PE_EXTENSIONS:
                    candidates.append(("pe", fpath))
                elif ext in SCRIPT_EXTENSIONS:
                    candidates.append(("script", fpath))
                elif ext in SHORTCUT_EXTENSIONS:
                    candidates.append(("lnk", fpath))
                elif ext in CONFIG_EXTENSIONS and len(config_candidates) < 400:
                    config_candidates.append(fpath)
                else:
                    asset_files_skipped += 1
                if total_files_seen % 60 == 0:
                    walk_pct = min(9.5, 1.5 + (total_files_seen / 800.0) * 8.0)
                    emit_prog(walk_pct, "DISCOVERY", f"DISCOVERY // Indexed {total_files_seen} files ({len(candidates)} executable/script candidates)...")

        truncated = len(candidates) > max_files
        scan_queue = candidates[:max_files]
        total_to_scan = len(scan_queue)
        emit_prog(10.0, "PE_TRIAGE", f"TRIAGE QUEUE READY // {total_to_scan} executables/scripts, {len(config_candidates)} configs.")

        results: List[Dict[str, Any]] = []
        pe_scanned = 0
        script_scanned = 0
        lnk_scanned = 0
        config_flagged: List[str] = []

        for idx, (kind, fpath) in enumerate(scan_queue, start=1):
            rel_path = os.path.relpath(fpath, abs_root)
            pct = 10.0 + ((idx / max(1, total_to_scan)) * 62.0)
            emit_prog(pct, "PE_TRIAGE", f"TRIAGE & VUNE [{idx}/{total_to_scan}] // {rel_path}")
            try:
                if kind == "pe":
                    entry = cls.audit_pe_fast_triage(fpath, run_die=False)
                    pe_scanned += 1
                elif kind == "script":
                    entry = cls._inspect_script_file(fpath)
                    script_scanned += 1
                else:
                    entry = cls._inspect_lnk_file(fpath)
                    lnk_scanned += 1
            except (OSError, PermissionError) as exc:
                entry = {
                    "file_path": fpath,
                    "file_name": os.path.basename(fpath),
                    "kind": kind.upper(),
                    "extension": os.path.splitext(fpath)[1].lower(),
                    "size_bytes": 0,
                    "sha256": "-",
                    "signed": False,
                    "signature_status": "ACCESS_ERROR",
                    "overall_entropy": 0.0,
                    "risk_score": 15,
                    "risk_tier": "REVIEW",
                    "file_status_detail": "ACCESS_ERROR",
                    "vulnerabilities": [],
                    "vune_counts": {"total": 0, "high": 0, "medium": 0, "low": 0},
                    "evidence_proofs": [],
                    "critical_proof_count": 0,
                    "high_proof_count": 0,
                    "detected_urls": [],
                    "validation_ledger": {
                        "validation_verdict": "ACCESS_ERROR",
                        "has_verified_critical_proof": False,
                        "verified_threat_count": 0,
                        "unverified_heuristic_count": 0,
                        "verified_threats": [],
                        "unverified_heuristics": [],
                        "calibration_note": f"File read blocked: {exc}",
                    },
                    "findings": [f"ACCESS_ERROR: {exc}"],
                    "beginner_note": f"File tidak dapat dibaca ({exc}).",
                }
            entry["rel_path"] = rel_path
            results.append(entry)

        total_cfg = len(config_candidates)
        for cidx, cfg_path in enumerate(config_candidates, start=1):
            if cidx == 1 or cidx % 10 == 0 or cidx == total_cfg:
                pct = 72.0 + ((cidx / max(1, total_cfg)) * 6.0)
                emit_prog(pct, "CFG_AUDIT", f"CONFIG AUDIT [{cidx}/{total_cfg}] // {os.path.basename(cfg_path)}")
            try:
                cfg_entry = cls._inspect_config_file(cfg_path)
                if cfg_entry is not None:
                    rel_p = os.path.relpath(cfg_path, abs_root)
                    cfg_entry["rel_path"] = rel_p
                    results.append(cfg_entry)
                    if cfg_entry.get("risk_score", 0) >= 15:
                        config_flagged.append(rel_p)
            except OSError:
                pass

        # Prioritize worst risks + EXEs + .sys drivers + tampered/non-standard DLLs for DIE inspection.
        results.sort(key=lambda item: (-int(item.get("risk_score", 0)), -int((item.get("vune_counts") or {}).get("total", 0)), item.get("rel_path", "").lower()))

        die_candidates = [
            item for item in results
            if item.get("extension") in PE_EXTENSIONS
            and (
                item.get("risk_score", 0) >= 15
                or item.get("extension") in (".exe", ".sys")
                or item.get("signature_tampered")
                or bool(item.get("non_standard_sections"))
                or (item.get("is_proxy_crack_name") and not item.get("signed"))
            )
        ][:max_die_scans]

        die_count = 0
        total_die = len(die_candidates)
        for item in die_candidates:
            die_count += 1
            pct = 78.0 + ((die_count / max(1, total_die)) * 17.0)
            emit_prog(pct, "DIE_SCAN", f"DIE SIGNATURE CHECK [{die_count}/{total_die}] // {item['rel_path']}")
            die_res = cls.run_diec_for_path(item["file_path"])
            item["die_scan"] = die_res

            prots = cls._extract_die_protections(die_res)
            if prots:
                item["protection_detected"] = prots
                item["findings"].append(f"DIE_PROTECTION: {', '.join(prots[:3])}")
                if any("denuvo" in p.lower() for p in prots):
                    gt75_mb = item.get("high_entropy_gt75_mb", 0.0)
                    item["beginner_note"] = (
                        f"[DIE: {', '.join(prots[:2])} | >=7.5 bit/byte blocks: {gt75_mb} MB] "
                        + item.get("beginner_note", "")
                    )

        emit_prog(96.0, "LEDGER_AGG", "CORRELATING PROOF LEDGER & VUNE SUMMARY...")

        tier_counts = {"CRITICAL": 0, "HIGH": 0, "DRM_OR_PACKED": 0, "REVIEW": 0, "CLEAN": 0}
        val_verdict_counts: Dict[str, int] = {}
        unsigned_pes: List[str] = []
        unsigned_no_proof: List[str] = []
        tampered_pes: List[str] = []
        verified_malicious_pes: List[str] = []
        proxy_crack_dlls: List[str] = []
        total_vunes_found = 0
        high_vune_files = 0

        for item in results:
            tier = item.get("risk_tier", "CLEAN")
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
            fsd = str(item.get("file_status_detail") or tier)
            val_verdict_counts[fsd] = val_verdict_counts.get(fsd, 0) + 1
            if item.get("extension") in PE_EXTENSIONS and not item.get("signed"):
                unsigned_pes.append(item["rel_path"])
            if fsd == "UNSIGNED_APP_NO_PROOF":
                unsigned_no_proof.append(item["rel_path"])
            if fsd == "VERIFIED_MALICIOUS":
                verified_malicious_pes.append(item["rel_path"])
            if item.get("signature_tampered"):
                tampered_pes.append(item["rel_path"])
            if item.get("is_proxy_crack_name") and not item.get("signed"):
                proxy_crack_dlls.append(item["rel_path"])
            vc = item.get("vune_counts") or {}
            total_vunes_found += int(vc.get("total", 0) or 0)
            if int(vc.get("high", 0) or 0) > 0:
                high_vune_files += 1

        max_score = max((int(r.get("risk_score", 0)) for r in results), default=0)
        if tier_counts["CRITICAL"] > 0:
            overall_verdict = "CRITICAL // VERIFIED MALICIOUS PROOF DETECTED"
            beginner_summary = (
                f"TERVERIFIKASI {tier_counts['CRITICAL']} file CRITICAL dengan bukti nyata (offset string jahat, stealer webhook, "
                f"masquerade, atau RWX + xrefs injeksi). Jangan jalankan di OS utama; uji hanya di VM/Sandbox."
            )
        elif tier_counts["HIGH"] > 0:
            overall_verdict = "HIGH RISK // TAMPERED SIGNATURE, RWX EXPLOIT SURFACE OR SIDELOAD"
            beginner_summary = (
                f"Ditemukan {tier_counts['HIGH']} file berisiko HIGH (tanda tangan dirusak/tampered, driver .sys, atau hook injeksi). "
                f"Terdapat {len(unsigned_no_proof)} aplikasi unsigned yang tervalidasi BEBAS payload jahat (hanya catatan VUNE kompilasi)."
            )
        elif tier_counts["DRM_OR_PACKED"] > 0 or tier_counts["REVIEW"] > 0:
            overall_verdict = "CAUTION // UNSIGNED APPS (NO MALICIOUS PROOF), PROXY DLL OR DRM PACKING"
            beginner_summary = (
                f"Tidak ditemukan bukti malware CRITICAL. Terdapat {len(unsigned_no_proof)} binary unsigned tanpa bukti payload berbahaya, "
                f"serta {total_vunes_found} temuan VUNE (celah proteksi ASLR/DEP/CFG/CRT) pada seluruh file yang dipindai."
            )
        else:
            overall_verdict = "CLEAN // NO VERIFIED MALICIOUS INDICATORS IN FOLDER"
            beginner_summary = (
                f"Seluruh {len(results)} file lolos validasi tanpa bukti malware/ransomware; "
                f"tercatat {total_vunes_found} temuan VUNE kompilasi untuk audit keamanan mendalam."
            )

        emit_prog(100.0, "COMPLETE", f"FOLDER AUDIT DONE // {len(results)} items, {total_vunes_found} VUNEs, CRITICAL={tier_counts['CRITICAL']}")

        return {
            "folder_path": abs_root,
            "scan_timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            "overall_verdict": overall_verdict,
            "overall_risk_score": max_score,
            "beginner_summary": beginner_summary,
            "stats": {
                "total_files_seen": total_files_seen,
                "total_folder_bytes": total_folder_bytes,
                "executables_and_scripts_found": len(candidates),
                "pe_files_scanned": pe_scanned,
                "script_files_scanned": script_scanned,
                "shortcut_files_scanned": lnk_scanned,
                "config_files_inspected": len(config_candidates),
                "crack_config_files": config_flagged,
                "asset_files_skipped": asset_files_skipped,
                "truncated_scan_limit": truncated,
                "tier_counts": tier_counts,
                "validation_verdict_counts": val_verdict_counts,
                "verified_malicious_pes": verified_malicious_pes,
                "unsigned_pe_count": len(unsigned_pes),
                "unsigned_no_proof_count": len(unsigned_no_proof),
                "tampered_signature_pes": tampered_pes,
                "crack_proxy_dlls": proxy_crack_dlls,
                "total_vunes_found": total_vunes_found,
                "high_vune_files": high_vune_files,
                "die_inspected_count": die_count,
                "walk_errors": walk_errors,
            },
            "files": results,
        }

import csv
import ctypes
from ctypes import wintypes
import importlib.util
import io
import os
import re
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import winreg
except ImportError:
    winreg = None

import psutil

HAS_PYWIN32 = importlib.util.find_spec("win32security") is not None


# Win32 status / trust constants
WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x00000200
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000

CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
MAX_PATH_W = 520


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(GUID)),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", ctypes.c_void_p),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class SYSTEM_CODEINTEGRITY_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("CodeIntegrityOptions", wintypes.ULONG),
    ]


WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)
DRIVER_ACTION_VERIFY = GUID(
    0xF750E6C3, 0x38EE, 0x11D1, (ctypes.c_ubyte * 8)(0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)

HYPERVISOR_SUSPECT_DRIVER_TOKENS = (
    "hyper", "hv", "vmm", "vmx", "svm", "bypass", "kdmap", "dbk",
    "iqvw", "rtcore", "ene", "winring", "gdrv", "amifldrv", "zam",
)

ANTI_CHEAT_DRIVER_SIGNATURES = (
    ("eaanticheat", "EA Javelin Anti-Cheat"),
    ("javelin", "EA Javelin Anti-Cheat"),
    ("vgk", "Riot Vanguard"),
    ("easyanticheat", "Easy Anti-Cheat"),
    ("bedaisy", "BattlEye"),
    ("randgrid", "Activision Ricochet"),
    ("faceit", "FACEIT Anti-Cheat"),
    ("mhyprot", "HoYoverse Anti-Cheat"),
    ("hoyokprotect", "HoYoverse Anti-Cheat"),
    ("xhunter", "XIGNCODE3"),
    ("xigncode", "XIGNCODE3"),
    ("npggnt", "nProtect GameGuard"),
    ("gameguard", "nProtect GameGuard"),
    ("ace-base", "Tencent ACE"),
    ("ace-game", "Tencent ACE"),
)

_SYSTEM_USER_FOLDERS = {"public", "default", "default user", "all users", "<user>", "&lt;user&gt;"}
_GENERIC_USERS_PATH_RE = re.compile(
    r"([A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))([^\\/\r\n\"'<>|`()\[\],;]+)(?=(?:\\\\|\\|/|$|[\s\"'`,;\)\]\}<>]))",
    re.IGNORECASE,
)

BENIGN_STARTUP_TOKENS = (
    "onedrive", "discord", "steam", "epicgameslauncher", "securityhealth",
    "rtkauduservice", "realtek", "microsoftedgeautolaunch", "msedge",
    "spotify", "nvidia", "nvbackend", "igfx", "intel", "amd", "radeon",
    "logitech", "lghub", "razer", "corsair", "icue", "steelseries",
    "obs", "dropbox", "googledrive", "teams", "slack", "zoom",
    "powertoys", "sharex", "riotclient", "eadesktop", "ea desktop",
    "ubisoft", "battle.net", "gog galaxy", "itunes", "wallpaper32",
    "wallpaper64", "translucenttb", "vanguard", "vgtray",
)

SUSPICIOUS_STARTUP_TOKENS = (
    "powershell", "pwsh", "cmd.exe", "cmd /c", "wscript", "cscript",
    "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
    "-enc", "-encodedcommand", "\\temp\\", "\\appdata\\roaming\\",
    "\\programdata\\", "http://", "https://",
)

BROAD_OR_RISKY_EXCLUSION_TOKENS = (
    "\\downloads", "\\temp", "\\appdata", "\\games", "\\desktop",
)


def _sanitize_user_string(text: str) -> str:
    """Redact local Windows usernames inside C:\\Users\\<Username> paths without altering system folders."""
    if not text or "users" not in text.lower():
        return text

    out = text
    active_user = (os.environ.get("USERNAME") or "").strip()
    if active_user and active_user.lower() not in _SYSTEM_USER_FOLDERS:
        user_re = re.compile(
            r"([A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))"
            + re.escape(active_user)
            + r"(?=(?:\\\\|\\|/|$|[\s\"'`,;\)\]\}<>]))",
            re.IGNORECASE,
        )
        out = user_re.sub(r"\1<USER>", out)

    def _repl_generic(match: re.Match[str]) -> str:
        prefix, user_seg = match.group(1), match.group(2)
        tail_low = out[match.start(2):].lower()
        if user_seg.strip().lower() in _SYSTEM_USER_FOLDERS or tail_low.startswith("&lt;user&gt;"):
            return match.group(0)
        return f"{prefix}<USER>"

    return _GENERIC_USERS_PATH_RE.sub(_repl_generic, out)


def sanitize_username_paths(obj: Any) -> Any:
    """Recursively redact local Windows usernames in strings, lists, tuples, and dicts (keys & values)."""
    if isinstance(obj, str):
        return _sanitize_user_string(obj)
    if isinstance(obj, list):
        return [sanitize_username_paths(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(sanitize_username_paths(item) for item in obj)
    if isinstance(obj, dict):
        return {
            (_sanitize_user_string(k) if isinstance(k, str) else k): sanitize_username_paths(v)
            for k, v in obj.items()
        }
    return obj


def classify_startup_and_defender_entries(
    reg_map: Optional[Dict[str, Any]],
    target_path: str = "",
) -> Dict[str, Any]:
    """Separate benign standard startup/Defender noise from suspicious or game-path persistence entries."""
    reg_map = reg_map or {}
    benign_startup: List[Dict[str, str]] = []
    suspicious_startup: List[Dict[str, str]] = []
    suspicious_exclusions: List[Dict[str, str]] = []
    other_exclusions: List[Dict[str, str]] = []

    target_tokens: List[str] = []
    clean_target = (target_path or "").strip()
    if clean_target:
        norm_target = os.path.normpath(clean_target).lower()
        target_dir = norm_target if os.path.isdir(clean_target) else os.path.dirname(norm_target)
        for cand in (norm_target, target_dir, os.path.basename(target_dir)):
            if cand and len(cand) >= 4 and cand not in target_tokens:
                target_tokens.append(cand)

    for hive_label in ("HKCU_Run", "HKLM_Run"):
        entries = reg_map.get(hive_label) or {}
        if not isinstance(entries, dict):
            continue
        for name, val in entries.items():
            if name == "_access":
                continue
            val_str = str(val)
            combined_low = f"{name} {val_str}".lower()
            entry_obj = {"hive": hive_label, "name": str(name), "value": val_str}
            if target_tokens and any(tok in combined_low for tok in target_tokens):
                suspicious_startup.append({**entry_obj, "reason": "GAME_PATH_MATCH"})
            elif any(tok in combined_low for tok in SUSPICIOUS_STARTUP_TOKENS):
                suspicious_startup.append({**entry_obj, "reason": "SUSPICIOUS_CMD_OR_LOCATION"})
            elif any(tok in combined_low for tok in BENIGN_STARTUP_TOKENS):
                benign_startup.append({**entry_obj, "reason": "BENIGN_STANDARD_APP"})
            else:
                suspicious_startup.append({**entry_obj, "reason": "UNCLASSIFIED_STARTUP_REVIEW"})

    for hive_label in ("Defender_Exclusions", "Defender_Active_Exclusions"):
        entries = reg_map.get(hive_label) or {}
        if not isinstance(entries, dict):
            continue
        for path_key, val in entries.items():
            if path_key == "_access":
                continue
            key_str = str(path_key).strip()
            key_low = key_str.lower()
            norm_key = key_low.rstrip("\\/")
            excl_obj = {"hive": hive_label, "path": key_str, "value": str(val)}
            if target_tokens and any(tok in key_low for tok in target_tokens):
                suspicious_exclusions.append({**excl_obj, "reason": "GAME_PATH_DEFENDER_EXCLUSION"})
            elif (
                (len(norm_key) <= 3 and norm_key.endswith(":"))
                or norm_key.endswith(":\\users")
                or any(tok in key_low for tok in BROAD_OR_RISKY_EXCLUSION_TOKENS)
            ):
                suspicious_exclusions.append({**excl_obj, "reason": "BROAD_OR_RISKY_EXCLUSION"})
            else:
                other_exclusions.append({**excl_obj, "reason": "OTHER_SYSTEM_EXCLUSION"})

    return {
        "benign_standard_startup": benign_startup,
        "suspicious_or_game_related_startup": suspicious_startup,
        "game_or_suspicious_defender_exclusions": suspicious_exclusions,
        "other_defender_exclusions": other_exclusions,
        "counts": {
            "benign_startup": len(benign_startup),
            "suspicious_or_game_startup": len(suspicious_startup),
            "game_or_suspicious_exclusions": len(suspicious_exclusions),
            "other_exclusions": len(other_exclusions),
        },
    }

_WINTRUST_INIT_LOCK = threading.Lock()
_WINTRUST_FUNCS_READY = False
_SIG_CACHE: Dict[Tuple[str, float, int], Dict[str, Any]] = {}
_SIG_CACHE_LOCK = threading.Lock()

_wintrust = None
_crypt32 = None
_kernel32 = None
_psapi = None
_ntdll = None


def _ensure_win32_apis() -> bool:
    """Bind 64-bit-safe ctypes signatures for wintrust, crypt32, kernel32, psapi, and ntdll."""
    global _WINTRUST_FUNCS_READY, _wintrust, _crypt32, _kernel32, _psapi, _ntdll
    if os.name != "nt":
        return False
    if _WINTRUST_FUNCS_READY:
        return True
    with _WINTRUST_INIT_LOCK:
        if _WINTRUST_FUNCS_READY:
            return True
        try:
            _wintrust = ctypes.windll.wintrust
            _crypt32 = ctypes.windll.crypt32
            _kernel32 = ctypes.windll.kernel32
            _psapi = ctypes.windll.psapi
            _ntdll = ctypes.windll.ntdll

            _wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
            _wintrust.WinVerifyTrust.restype = wintypes.LONG

            _wintrust.CryptCATAdminAcquireContext2.argtypes = [
                ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(GUID), wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD
            ]
            _wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
            _wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
                ctypes.c_void_p, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD
            ]
            _wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
            _wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p
            ]
            _wintrust.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
            _wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            _wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
            _wintrust.CryptCATAdminReleaseContext.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            _wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

            _crypt32.CryptQueryObject.argtypes = [
                wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
            ]
            _crypt32.CryptQueryObject.restype = wintypes.BOOL
            _crypt32.CertEnumCertificatesInStore.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            _crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p
            _crypt32.CertGetNameStringW.argtypes = [
                ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD
            ]
            _crypt32.CertGetNameStringW.restype = wintypes.DWORD
            _crypt32.CertCloseStore.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            _crypt32.CertCloseStore.restype = wintypes.BOOL
            _crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]
            _crypt32.CryptMsgClose.restype = wintypes.BOOL

            _kernel32.CreateFileW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
            ]
            _kernel32.CreateFileW.restype = wintypes.HANDLE
            _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            _kernel32.OpenProcess.restype = wintypes.HANDLE
            _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            _kernel32.CloseHandle.restype = wintypes.BOOL
            _kernel32.VirtualQueryEx.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t
            ]
            _kernel32.VirtualQueryEx.restype = ctypes.c_size_t

            _psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
            _psapi.EnumDeviceDrivers.restype = wintypes.BOOL
            _psapi.GetDeviceDriverFileNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
            _psapi.GetDeviceDriverFileNameW.restype = wintypes.DWORD
            _psapi.GetMappedFileNameW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
            _psapi.GetMappedFileNameW.restype = wintypes.DWORD

            _ntdll.NtQuerySystemInformation.argtypes = [
                wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)
            ]
            _ntdll.NtQuerySystemInformation.restype = wintypes.LONG

            _WINTRUST_FUNCS_READY = True
            return True
        except Exception:
            return False


def _extract_embedded_signer_subject(file_path: str) -> Optional[str]:
    """Read leaf signer display name from embedded Authenticode PKCS#7 store via crypt32."""
    if not _ensure_win32_apis():
        return None
    dw_encoding = wintypes.DWORD(0)
    dw_content = wintypes.DWORD(0)
    dw_format = wintypes.DWORD(0)
    h_store = wintypes.HANDLE()
    h_msg = ctypes.c_void_p()
    try:
        ok = _crypt32.CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            ctypes.c_wchar_p(file_path),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            ctypes.byref(dw_encoding),
            ctypes.byref(dw_content),
            ctypes.byref(dw_format),
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if not ok or not h_store:
            return None
        candidates: List[str] = []
        p_cert = _crypt32.CertEnumCertificatesInStore(h_store, None)
        while p_cert:
            buf = ctypes.create_unicode_buffer(256)
            _crypt32.CertGetNameStringW(p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 256)
            if buf.value:
                candidates.append(buf.value)
            p_cert = _crypt32.CertEnumCertificatesInStore(h_store, p_cert)

        # Prefer leaf publisher over intermediate/root/timestamp CAs.
        ca_tokens = ("authority", "root ca", "pca", "intermediate", "timestamp", "time stamping", "eoc ca", "assurance")
        for sub in candidates:
            low = sub.lower()
            if not any(tok in low for tok in ca_tokens):
                return sub
        return candidates[0] if candidates else None
    except Exception:
        return None
    finally:
        if h_store:
            _crypt32.CertCloseStore(h_store, 0)
        if h_msg:
            _crypt32.CryptMsgClose(h_msg)


def _check_catalog_signature(file_path: str) -> bool:
    """Fallback catalog lookup for inbox OS binaries/drivers signed via Windows .cat catalogs."""
    if not _ensure_win32_apis():
        return False
    invalid_handle = ctypes.c_void_p(-1).value
    # GENERIC_READ = 0x80000000, FILE_SHARE_READ|WRITE|DELETE = 7, OPEN_EXISTING = 3
    h_file = _kernel32.CreateFileW(file_path, 0x80000000, 7, None, 3, 0x80, None)
    if not h_file or h_file == invalid_handle:
        return False
    h_cat_admin = ctypes.c_void_p()
    h_cat_info = None
    try:
        if not _wintrust.CryptCATAdminAcquireContext2(
            ctypes.byref(h_cat_admin), ctypes.byref(DRIVER_ACTION_VERIFY), "SHA256", None, 0
        ):
            return False
        hash_len = wintypes.DWORD(64)
        hash_buf = (ctypes.c_ubyte * 64)()
        if not _wintrust.CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin, h_file, ctypes.byref(hash_len), hash_buf, 0
        ):
            return False
        h_cat_info = _wintrust.CryptCATAdminEnumCatalogFromHash(
            h_cat_admin, hash_buf, hash_len.value, 0, None
        )
        return bool(h_cat_info)
    except Exception:
        return False
    finally:
        if h_cat_info and h_cat_admin:
            _wintrust.CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0)
        if h_cat_admin:
            _wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
        _kernel32.CloseHandle(h_file)


def verify_authenticode_signature(
    file_path: str,
    has_sec_dir_hint: Optional[bool] = None,
    check_catalog_if_unsigned: bool = False,
) -> Dict[str, Any]:
    """Verify PE digital signature using offline Windows WinVerifyTrust and detect post-sign tampering.

    Crucially distinguishes a missing signature from a present-but-corrupted SECURITY
    directory (common when cracked/patched binaries retain the original signature bytes).
    """
    abs_p = os.path.abspath(file_path)
    if not os.path.isfile(abs_p):
        return {
            "status": "MISSING_FILE",
            "trusted_valid": False,
            "directory_present": bool(has_sec_dir_hint),
            "tampered": False,
            "signer_subject": None,
            "winerror_hex": "0x0",
        }

    try:
        st = os.stat(abs_p)
        cache_key = (abs_p.lower(), st.st_mtime, st.st_size)
    except OSError:
        cache_key = (abs_p.lower(), 0.0, 0)

    with _SIG_CACHE_LOCK:
        cached = _SIG_CACHE.get(cache_key)
        if cached is not None and (has_sec_dir_hint is None or cached["directory_present"] == has_sec_dir_hint):
            return dict(cached)

    # Fast path for non-system user folder PEs confirmed to have zero SECURITY table
    if has_sec_dir_hint is False and not check_catalog_if_unsigned:
        out = {
            "status": "UNSIGNED",
            "trusted_valid": False,
            "directory_present": False,
            "tampered": False,
            "signer_subject": None,
            "winerror_hex": "0x800b0100",
        }
        with _SIG_CACHE_LOCK:
            if len(_SIG_CACHE) > 2048:
                _SIG_CACHE.clear()
            _SIG_CACHE[cache_key] = out
        return dict(out)

    if not _ensure_win32_apis():
        out = {
            "status": "UNSIGNED" if not has_sec_dir_hint else "UNVERIFIED",
            "trusted_valid": False,
            "directory_present": bool(has_sec_dir_hint),
            "tampered": False,
            "signer_subject": None,
            "winerror_hex": "0x0",
        }
        return out

    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), abs_p, None, None)
    wd = WINTRUST_DATA(
        cbStruct=ctypes.sizeof(WINTRUST_DATA),
        dwUIChoice=WTD_UI_NONE,
        fdwRevocationChecks=WTD_REVOKE_NONE,
        dwUnionChoice=WTD_CHOICE_FILE,
        pFile=ctypes.pointer(fi),
        dwStateAction=WTD_STATEACTION_VERIFY,
        dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
    )
    res_code = 0x800B0100
    try:
        res_code = _wintrust.WinVerifyTrust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wd)) & 0xFFFFFFFF
    finally:
        wd.dwStateAction = WTD_STATEACTION_CLOSE
        _wintrust.WinVerifyTrust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wd))

    signer = _extract_embedded_signer_subject(abs_p) if (res_code == 0 or has_sec_dir_hint) else None

    if res_code == 0:
        status = "VALID"
        trusted = True
        tampered = False
    elif res_code in (0x80096010, 0x80092002, 0x80092003, 0x8009200D):
        status = "HASH_MISMATCH_OR_CORRUPT"
        trusted = False
        tampered = True
    elif res_code == 0x800B0100:  # TRUST_E_NOSIGNATURE
        if has_sec_dir_hint:
            # Security directory exists inside the PE header yet SIP/hash rejected it -> altered binary
            status = "HASH_MISMATCH_OR_CORRUPT"
            trusted = False
            tampered = True
        elif check_catalog_if_unsigned and _check_catalog_signature(abs_p):
            status = "VALID_CATALOG"
            trusted = True
            tampered = False
            signer = signer or "Microsoft Windows Catalog"
        else:
            status = "UNSIGNED"
            trusted = False
            tampered = False
    elif res_code in (0x800B0109, 0x800B010A, 0x800B0111, 0x800B010B):
        status = "UNTRUSTED_OR_SELF_SIGNED"
        trusted = False
        tampered = False
    elif res_code == 0x800B0101:
        status = "EXPIRED"
        trusted = False
        tampered = False
    elif res_code in (0x800B010C, 0x80092010):
        status = "REVOKED"
        trusted = False
        tampered = False
    else:
        status = "INVALID_SIGNATURE"
        trusted = False
        tampered = bool(has_sec_dir_hint)

    out = {
        "status": status,
        "trusted_valid": trusted,
        "directory_present": bool(has_sec_dir_hint) or status != "UNSIGNED",
        "tampered": tampered,
        "signer_subject": signer,
        "winerror_hex": hex(res_code),
    }
    with _SIG_CACHE_LOCK:
        if len(_SIG_CACHE) > 2048:
            _SIG_CACHE.clear()
        _SIG_CACHE[cache_key] = out
    return dict(out)


def _read_reg_dword(root: Any, subkey: str, value_name: str) -> Optional[int]:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return int(val)
    except OSError:
        return None


def _read_reg_str(root: Any, subkey: str, value_name: str) -> Optional[str]:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return str(val).strip()
    except OSError:
        return None


def _query_secure_boot_powershell() -> Optional[bool]:
    """Query UEFI Secure Boot state via PowerShell Confirm-SecureBootUEFI with fast timeout."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", "Confirm-SecureBootUEFI"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            creationflags=0x08000000,
        )
        if proc.returncode == 0:
            val = proc.stdout.strip().lower()
            if val == "true":
                return True
            if val == "false":
                return False
    except Exception:
        pass
    return None


def _bool_status_label(val: Optional[bool]) -> str:
    if val is True:
        return "ENABLED"
    if val is False:
        return "DISABLED"
    return "UNKNOWN"


def audit_windows_security_posture() -> Dict[str, Any]:
    """Inspect Windows Secure Boot, HVCI Memory Integrity, VBS, TestSigning, and CI posture."""
    posture: Dict[str, Any] = {
        "secure_boot_enabled": None,
        "secure_boot_source": "Unavailable",
        "secure_boot_status": "UNKNOWN",
        "hvci_memory_integrity_enabled": None,
        "hvci_status": "UNKNOWN",
        "vbs_enabled": None,
        "vbs_status": "UNKNOWN",
        "vulnerable_driver_blocklist": None,
        "system_start_options": "",
        "code_integrity_options_hex": "0x0",
        "code_integrity_flags": [],
        "testsigning_enabled": False,
        "nointegritychecks_enabled": False,
        "debug_mode_enabled": False,
        "hypervisor_bypass_warnings": [],
        "posture_verdict": "HARDENED",
    }
    if winreg is None:
        return posture

    ps_sb = _query_secure_boot_powershell()
    sb = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if ps_sb is not None:
        posture["secure_boot_enabled"] = ps_sb
        posture["secure_boot_source"] = "Confirm-SecureBootUEFI"
    elif sb is not None:
        posture["secure_boot_enabled"] = bool(sb)
        posture["secure_boot_source"] = "Registry:UEFISecureBootEnabled"

    hvci = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    vbs = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity")
    blk = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable")
    start_opts = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control", "SystemStartOptions") or ""

    posture["hvci_memory_integrity_enabled"] = None if hvci is None else bool(hvci)
    posture["vbs_enabled"] = None if vbs is None else bool(vbs)
    posture["secure_boot_status"] = _bool_status_label(posture["secure_boot_enabled"])
    posture["hvci_status"] = _bool_status_label(posture["hvci_memory_integrity_enabled"])
    posture["vbs_status"] = _bool_status_label(posture["vbs_enabled"])
    posture["vulnerable_driver_blocklist"] = None if blk is None else bool(blk)
    posture["system_start_options"] = start_opts

    ci_flags: List[str] = []
    if _ensure_win32_apis():
        sci = SYSTEM_CODEINTEGRITY_INFORMATION(ctypes.sizeof(SYSTEM_CODEINTEGRITY_INFORMATION), 0)
        ret_len = wintypes.ULONG(0)
        if _ntdll.NtQuerySystemInformation(103, ctypes.byref(sci), ctypes.sizeof(sci), ctypes.byref(ret_len)) == 0:
            opts = int(sci.CodeIntegrityOptions)
            posture["code_integrity_options_hex"] = hex(opts)
            if opts & 0x01:
                ci_flags.append("CODEINTEGRITY_ENABLED")
            if opts & 0x02:
                ci_flags.append("TESTSIGN")
                posture["testsigning_enabled"] = True
            if opts & 0x04:
                ci_flags.append("UMCI_ENABLED")
            if opts & 0x08:
                ci_flags.append("UMCI_AUDITMODE")
            if opts & 0x80:
                ci_flags.append("DEBUGMODE_ENABLED")
                posture["debug_mode_enabled"] = True
            if opts & 0x400:
                ci_flags.append("HVCI_KMCI_ENABLED")
            if opts & 0x1000:
                ci_flags.append("HVCI_KMCI_STRICTMODE")
    posture["code_integrity_flags"] = ci_flags

    opts_up = start_opts.upper()
    if "TESTSIGNING" in opts_up:
        posture["testsigning_enabled"] = True
    if "NOINTEGRITYCHECKS" in opts_up or "DISABLE_INTEGRITY_CHECKS" in opts_up:
        posture["nointegritychecks_enabled"] = True
    if "DEBUG" in opts_up and "NODEBUG" not in opts_up:
        posture["debug_mode_enabled"] = True

    warnings: List[str] = []
    if posture["testsigning_enabled"]:
        warnings.append("TESTSIGNING_ON: Windows allows test-signed kernel drivers (common Ring -1/0 bypass requirement).")
    if posture["nointegritychecks_enabled"]:
        warnings.append("NOINTEGRITYCHECKS_ON: Driver Signature Enforcement (DSE) disabled at boot.")
    if posture["secure_boot_enabled"] is False:
        warnings.append("SECURE_BOOT_OFF: Secure Boot is disabled (prerequisite for unsigned hypervisor/bootkit bypasses).")
    if posture["hvci_memory_integrity_enabled"] is False:
        warnings.append("HVCI_MEMORY_INTEGRITY_OFF: Core Isolation Memory Integrity is disabled (permits unsigned kernel RWX/BYOVD mapping).")
    if posture["vulnerable_driver_blocklist"] == 0:
        warnings.append("DRIVER_BLOCKLIST_OFF: Microsoft Vulnerable Driver Blocklist is disabled.")

    posture["hypervisor_bypass_warnings"] = warnings
    if posture["testsigning_enabled"] or posture["nointegritychecks_enabled"]:
        posture["posture_verdict"] = "WEAKENED_DSE_OR_TESTSIGN"
    elif len(warnings) >= 2:
        posture["posture_verdict"] = "RELAXED_POSTURE"
    elif warnings:
        posture["posture_verdict"] = "PARTIALLY_RELAXED"
    else:
        posture["posture_verdict"] = "HARDENED"
    return posture


def _normalize_kernel_path(raw_path: str) -> str:
    p = raw_path.strip()
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    low = p.lower()
    if low.startswith("\\systemroot\\"):
        return os.path.join(windir, p[len("\\systemroot\\"):])
    if p.startswith("\\??\\"):
        return p[4:]
    if low.startswith("system32\\"):
        return os.path.join(windir, p)
    return p


def _collect_drivers_via_driverquery() -> List[Tuple[str, str]]:
    """Fallback driver enumeration via Windows `driverquery /v /fo csv` when non-Admin redacts pointers."""
    out: List[Tuple[str, str]] = []
    try:
        flags = 0x08000000 if os.name == "nt" else 0
        proc = subprocess.run(
            ["driverquery", "/v", "/fo", "csv"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            creationflags=flags,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return out
        reader = csv.reader(io.StringIO(proc.stdout))
        header = next(reader, None)
        if not header:
            return out
        col_map = {h.strip().lower(): idx for idx, h in enumerate(header)}
        idx_state = col_map.get("state", 5)
        idx_path = col_map.get("path", 13)
        for row in reader:
            if len(row) <= max(idx_state, idx_path):
                continue
            state_val = row[idx_state].strip().lower()
            raw_path = row[idx_path].strip()
            if state_val in ("running", "started", "active") and raw_path:
                out.append(("N/A(non-admin)", _normalize_kernel_path(raw_path)))
    except Exception:
        pass
    return out


def audit_loaded_kernel_drivers(max_non_ms_sig_checks: int = 80) -> Dict[str, Any]:
    """Enumerate live Ring-0 kernel drivers (EnumDeviceDrivers or driverquery fallback) and check signatures."""
    summary: Dict[str, Any] = {
        "enumeration_method": "NONE",
        "total_loaded_drivers": 0,
        "outside_system32_drivers": [],
        "third_party_or_store_drivers": [],
        "unsigned_or_tampered_drivers": [],
        "hypervisor_suspect_drivers": [],
        "anti_cheat_drivers": [],
        "sample_loaded_drivers": [],
    }
    if not _ensure_win32_apis():
        return summary

    driver_entries: List[Tuple[str, str]] = []
    needed = wintypes.DWORD(0)
    arr = (ctypes.c_void_p * 2048)()
    if _psapi.EnumDeviceDrivers(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed)):
        cnt = min(2048, needed.value // ctypes.sizeof(ctypes.c_void_p))
        buf = ctypes.create_unicode_buffer(MAX_PATH_W)
        for i in range(cnt):
            base_ptr = arr[i]
            # Windows 11 Medium-IL redacts kernel pointers to 0x0; skip null pointers here and fall back below.
            if not base_ptr:
                continue
            if _psapi.GetDeviceDriverFileNameW(base_ptr, buf, MAX_PATH_W):
                driver_entries.append((hex(int(base_ptr)), _normalize_kernel_path(buf.value)))
        if driver_entries:
            summary["enumeration_method"] = "EnumDeviceDrivers"

    if not driver_entries:
        driver_entries = _collect_drivers_via_driverquery()
        if driver_entries:
            summary["enumeration_method"] = "driverquery /v (non-admin)"

    windir_low = os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")).lower()
    sys32_drv_low = os.path.join(windir_low, "system32", "drivers")
    sys32_low = os.path.join(windir_low, "system32")

    seen_paths: Set[str] = set()
    sig_checks_done = 0
    rows: List[Dict[str, Any]] = []

    for base_label, disk_path in driver_entries:
        low = disk_path.lower()
        if low in seen_paths:
            continue
        seen_paths.add(low)

        fname = os.path.basename(disk_path)
        fname_low = fname.lower()
        in_sys32_drv = low.startswith(sys32_drv_low) or low.startswith(sys32_low)
        in_driver_store = "driverstore\\filerepository" in low
        outside_windir = not low.startswith(windir_low)

        is_hv_keyword = any(tok in fname_low for tok in HYPERVISOR_SUSPECT_DRIVER_TOKENS)
        ac_vendor = next(
            (vendor for tok, vendor in ANTI_CHEAT_DRIVER_SIGNATURES if tok in fname_low or tok in low),
            None,
        )
        sig_info: Optional[Dict[str, Any]] = None

        # Verify signatures for drivers outside core System32, anti-cheat drivers, or suspect names.
        should_verify = (
            outside_windir or in_driver_store or is_hv_keyword or bool(ac_vendor) or not os.path.isfile(disk_path)
        )
        if should_verify and sig_checks_done < max_non_ms_sig_checks and os.path.isfile(disk_path):
            sig_info = verify_authenticode_signature(disk_path, check_catalog_if_unsigned=True)
            sig_checks_done += 1

        entry: Dict[str, Any] = {
            "name": fname,
            "base": base_label,
            "path": disk_path,
            "exists_on_disk": os.path.isfile(disk_path),
            "outside_windows": outside_windir,
            "signature_status": sig_info["status"] if sig_info else ("CORE_SYSTEM32" if in_sys32_drv else "UNVERIFIED"),
            "signer": sig_info.get("signer_subject") if sig_info else None,
        }
        if ac_vendor:
            entry["anti_cheat_vendor"] = ac_vendor
            summary["anti_cheat_drivers"].append(entry)
        rows.append(entry)

        if outside_windir:
            summary["outside_system32_drivers"].append(entry)
        elif in_driver_store and sig_info:
            signer_low = (sig_info.get("signer_subject") or "").lower()
            if "microsoft" not in signer_low:
                summary["third_party_or_store_drivers"].append(entry)

        if sig_info and not sig_info.get("trusted_valid"):
            summary["unsigned_or_tampered_drivers"].append(entry)
        if is_hv_keyword and (outside_windir or (sig_info and "microsoft" not in (sig_info.get("signer_subject") or "").lower())):
            summary["hypervisor_suspect_drivers"].append(entry)

    summary["total_loaded_drivers"] = len(rows)
    deduped_samples: List[Dict[str, Any]] = []
    seen_sample_paths: Set[str] = set()
    for grp in (
        summary["anti_cheat_drivers"],
        summary["hypervisor_suspect_drivers"],
        summary["unsigned_or_tampered_drivers"],
        summary["outside_system32_drivers"],
        summary["third_party_or_store_drivers"],
    ):
        for drv_item in grp:
            key = str(drv_item.get("path") or drv_item.get("name") or "").lower()
            if key not in seen_sample_paths:
                seen_sample_paths.add(key)
                deduped_samples.append(drv_item)
                if len(deduped_samples) >= 40:
                    break
        if len(deduped_samples) >= 40:
            break
    summary["sample_loaded_drivers"] = deduped_samples
    return summary


def read_hosts_file_entries() -> List[str]:
    """Read non-comment active hostname mappings from Windows hosts file."""
    hosts_path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    entries: List[str] = []
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    entries.append(s[:180])
                    if len(entries) >= 80:
                        break
    except OSError:
        pass
    return entries


def _protect_name(protect: int) -> str:
    if protect & PAGE_EXECUTE_READWRITE:
        return "RWX (PAGE_EXECUTE_READWRITE)"
    if protect & PAGE_EXECUTE_WRITECOPY:
        return "RWX_WC (PAGE_EXECUTE_WRITECOPY)"
    return hex(protect)


def _mem_type_name(mem_type: int) -> str:
    if mem_type == MEM_PRIVATE:
        return "MEM_PRIVATE"
    if mem_type == MEM_IMAGE:
        return "MEM_IMAGE"
    if mem_type == MEM_MAPPED:
        return "MEM_MAPPED"
    return hex(mem_type)


def audit_live_process_memory_and_modules(
    pid: int,
    max_regions: int = 25000,
    max_modules_sig_check: int = 120,
    crack_dll_names: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Capture System-Informer-grade Ring 3 runtime telemetry: Modules + Authenticode + Live RWX regions."""
    out: Dict[str, Any] = {
        "pid": pid,
        "process_context": {},
        "loaded_modules_summary": {
            "total_modules": 0,
            "non_system_modules": [],
            "unsigned_or_tampered_modules": [],
            "crack_or_bypass_modules": [],
        },
        "rwx_memory_summary": {
            "total_regions_walked": 0,
            "rwx_region_count": 0,
            "private_rwx_count": 0,
            "private_rwx_bytes": 0,
            "image_rwx_count": 0,
            "mapped_rwx_count": 0,
            "top_rwx_regions": [],
        },
        "config_and_startup_handles": [],
    }

    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            try:
                ppid = proc.ppid()
                parent_name = psutil.Process(ppid).name() if ppid else "-"
            except Exception:
                ppid, parent_name = 0, "-"
            try:
                cmdline = " ".join(proc.cmdline()[:24])[:400]
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                cmdline = "[Access Denied]"
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe_path = ""
            try:
                cwd = proc.cwd()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                cwd = ""
            out["process_context"] = {
                "name": proc.name(),
                "exe": exe_path,
                "cwd": cwd,
                "ppid": ppid,
                "parent_name": parent_name,
                "cmdline": cmdline,
                "num_threads": proc.num_threads(),
                "started_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(proc.create_time())),
            }
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, OSError) as exc:
        out["error"] = str(exc)
        return out

    # Enumerate loaded DLL/EXE modules from memory maps + verify non-Windows DLL Authenticode
    windir_low = os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")).lower()
    game_dir_low = os.path.dirname(exe_path).lower() if exe_path else ""
    seen_mods: Set[str] = set()
    all_mods: List[str] = []
    try:
        for mm in proc.memory_maps(grouped=True):
            mp = getattr(mm, "path", "") or ""
            if mp and os.path.isfile(mp):
                low = os.path.abspath(mp).lower()
                if low.endswith((".dll", ".exe", ".asi", ".flt", ".pyd", ".cpl")) and low not in seen_mods:
                    seen_mods.add(low)
                    all_mods.append(mp)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError) as exc:
        out["loaded_modules_summary"]["modules_error"] = str(exc)

    non_sys_list: List[Dict[str, Any]] = []
    unsig_or_tampered: List[Dict[str, Any]] = []
    crack_mods: List[Dict[str, Any]] = []
    checked_sigs = 0

    crack_name_set: Set[str] = {str(n).lower() for n in (crack_dll_names or ())}

    for mp in all_mods:
        low = mp.lower()
        bname = os.path.basename(mp)
        bname_low = bname.lower()
        in_windir = low.startswith(windir_low)
        in_game_dir = bool(game_dir_low and low.startswith(game_dir_low))
        is_crack_name = bname_low in crack_name_set
        if not in_windir or is_crack_name or in_game_dir:
            sig_info: Optional[Dict[str, Any]] = None
            if checked_sigs < max_modules_sig_check:
                sig_info = verify_authenticode_signature(mp, check_catalog_if_unsigned=in_windir)
                checked_sigs += 1
            item = {
                "module": bname,
                "path": mp,
                "in_game_dir": in_game_dir,
                "signature_status": sig_info["status"] if sig_info else "SKIPPED_LIMIT",
                "signer": sig_info.get("signer_subject") if sig_info else None,
            }
            non_sys_list.append(item)
            if sig_info and not sig_info.get("trusted_valid"):
                unsig_or_tampered.append(item)
            if is_crack_name or (in_game_dir and sig_info and not sig_info.get("trusted_valid")):
                crack_mods.append(item)

    out["loaded_modules_summary"]["total_modules"] = len(all_mods)
    out["loaded_modules_summary"]["non_system_modules"] = non_sys_list[:100]
    out["loaded_modules_summary"]["unsigned_or_tampered_modules"] = unsig_or_tampered[:80]
    out["loaded_modules_summary"]["crack_or_bypass_modules"] = crack_mods[:60]

    # Inspect open handles for .ini/.cfg/log startup files inside game/appdata/temp dirs
    startup_exts = (".ini", ".cfg", ".toml", ".json", ".log", ".dat", ".bin")
    try:
        for f in proc.open_files()[:120]:
            fl = f.path.lower()
            if fl.endswith(startup_exts) and ("windows\\fonts" not in fl) and ("windows\\system32" not in fl):
                out["config_and_startup_handles"].append(f.path)
                if len(out["config_and_startup_handles"]) >= 40:
                    break
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        pass

    # VirtualQueryEx scan for live PAGE_EXECUTE_READWRITE (RWX) allocations (Ring 3 unbacked shellcode / JIT)
    if _ensure_win32_apis():
        h_proc = _kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_proc:
            h_proc = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h_proc:
            try:
                mbi = MEMORY_BASIC_INFORMATION()
                addr = 0
                walked = 0
                rwx_list: List[Dict[str, Any]] = []
                priv_cnt = 0
                priv_bytes = 0
                img_cnt = 0
                map_cnt = 0
                name_buf = ctypes.create_unicode_buffer(MAX_PATH_W)
                while walked < max_regions:
                    res = _kernel32.VirtualQueryEx(
                        h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
                    )
                    if not res:
                        break
                    walked += 1
                    is_rwx = bool(mbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
                    if mbi.State == MEM_COMMIT and is_rwx:
                        t_name = _mem_type_name(mbi.Type)
                        if mbi.Type == MEM_PRIVATE:
                            priv_cnt += 1
                            priv_bytes += int(mbi.RegionSize)
                        elif mbi.Type == MEM_IMAGE:
                            img_cnt += 1
                        elif mbi.Type == MEM_MAPPED:
                            map_cnt += 1

                        mapped_file = ""
                        if mbi.Type in (MEM_IMAGE, MEM_MAPPED) and len(rwx_list) < 40:
                            if _psapi.GetMappedFileNameW(h_proc, ctypes.c_void_p(mbi.BaseAddress), name_buf, MAX_PATH_W):
                                mapped_file = os.path.basename(name_buf.value)

                        if len(rwx_list) < 40:
                            rwx_list.append({
                                "base": hex(int(mbi.BaseAddress or 0)),
                                "size_bytes": int(mbi.RegionSize),
                                "protect": _protect_name(mbi.Protect),
                                "type": t_name,
                                "mapped_module": mapped_file or ("<UNBACKED_PRIVATE>" if mbi.Type == MEM_PRIVATE else "-"),
                            })
                    nxt = int(mbi.BaseAddress or 0) + int(mbi.RegionSize)
                    if nxt <= addr:
                        break
                    addr = nxt

                out["rwx_memory_summary"] = {
                    "total_regions_walked": walked,
                    "rwx_region_count": priv_cnt + img_cnt + map_cnt,
                    "private_rwx_count": priv_cnt,
                    "private_rwx_bytes": priv_bytes,
                    "image_rwx_count": img_cnt,
                    "mapped_rwx_count": map_cnt,
                    "top_rwx_regions": rwx_list,
                }
            finally:
                _kernel32.CloseHandle(h_proc)
    return out

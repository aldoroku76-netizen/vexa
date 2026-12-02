"""Zero-copy mmap static string, IOC, and single-byte XOR obfuscation scanner."""

import mmap
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_ASCII_RE = re.compile(rb"[ -~]{6,512}")
_UTF16_RE = re.compile(rb"(?:[ -~]\x00){6,256}")

_URL_RE = re.compile(r"https?://[^\s\"'<>|]{4,220}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{64,}={0,2}\b")

_RANSOM_TOKENS: Tuple[Tuple[str, str], ...] = (
    ("vssadmin", "Shadow copy deletion utility (vssadmin)"),
    ("wbadmin", "Windows backup deletion utility (wbadmin)"),
    ("bcdedit", "Boot recovery tampering (bcdedit)"),
    ("add-mppreference", "Defender exclusion injection (Add-MpPreference)"),
    ("set-mppreference", "Defender tamper command (Set-MpPreference)"),
    ("disablerealtimemonitoring", "Defender real-time disable flag"),
    ("delete shadows", "Shadow copy deletion argument"),
    ("wmic shadowcopy", "WMI shadow copy deletion"),
)

_STEALER_TOKENS: Tuple[Tuple[str, str], ...] = (
    ("login data", "Chromium saved credentials SQLite target"),
    ("local state", "Chromium DPAPI encryption key file"),
    ("\\appdata\\", "User AppData profile enumeration"),
    ("metamask", "MetaMask browser wallet artifact"),
    ("discord\\local storage", "Discord token Local Storage target"),
    ("cookies.sqlite", "Browser session cookies database"),
    ("wallet.dat", "Desktop cryptocurrency wallet target"),
    ("wallet", "Cryptocurrency wallet keyword reference"),
)

_BENIGN_URL_HOSTS = (
    "schemas.microsoft.com",
    "www.w3.org",
    "purl.org",
    "crl.microsoft.com",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "timestamp.digicert.com",
    "sectigo.com",
    "verisign.com",
)

_XOR_MARKERS: Tuple[bytes, ...] = (
    b"This program cannot be run in DOS mode",
    b"http://",
    b"https://",
    b"powershell",
    b"vssadmin",
)


def scan_single_byte_xor(
    buf: bytes | memoryview,
    base_offset: int = 0,
    section_name: str = "",
    max_bytes: int = 512 * 1024,
) -> List[Dict[str, Any]]:
    """Scan up to max_bytes for single-byte XOR keys (0x01..0xFF) hiding high-signal markers."""
    sample = bytes(buf[:max_bytes])
    if not sample:
        return []

    hits: List[Dict[str, Any]] = []
    seen_pairs = set()

    for key in range(1, 256):
        table = bytes(b ^ key for b in range(256))
        decoded = sample.translate(table)
        for marker in _XOR_MARKERS:
            idx = decoded.find(marker)
            if idx == -1:
                continue
            pair = (key, marker)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            raw_snippet = decoded[idx : idx + 84]
            preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw_snippet)
            hits.append(
                {
                    "key_hex": f"0x{key:02X}",
                    "key_int": key,
                    "marker": marker.decode("ascii"),
                    "section": section_name or "buffer",
                    "file_offset": hex(base_offset + idx),
                    "decoded_preview": preview,
                }
            )
            if len(hits) >= 24:
                return hits
    return hits


def _classify_string(val: str, encoding: str, offset: int, buckets: Dict[str, List[Dict[str, Any]]], seen_vals: set) -> None:
    low = val.lower()
    if len(val) < 6:
        return

    def push(cat: str, rule: str, clean_val: str = val) -> None:
        key = (cat, clean_val.lower())
        if key in seen_vals or len(buckets[cat]) >= 80:
            return
        seen_vals.add(key)
        buckets[cat].append(
            {
                "category": cat,
                "encoding": encoding,
                "offset": hex(offset),
                "rule": rule,
                "value": clean_val[:220],
            }
        )

    for tok, rule in _RANSOM_TOKENS:
        if tok in low:
            push("ransomware_tampering", rule)
            break

    if "discord.com/api/webhooks" in low or "discordapp.com/api/webhooks" in low:
        push("network_iocs", "Discord webhook exfiltration endpoint")
    elif "api.telegram.org/bot" in low:
        push("network_iocs", "Telegram Bot C2/exfiltration endpoint")
    else:
        for m in _URL_RE.finditer(val):
            url = m.group(0)
            url_low = url.lower()
            if any(host in url_low for host in _BENIGN_URL_HOSTS):
                continue
            push("network_iocs", "Embedded HTTP/HTTPS URL", url)
        for m in _IPV4_RE.finditer(val):
            ip = m.group(0)
            if ip.startswith(("0.", "127.", "255.")) or ip in ("1.0.0.0", "2.0.0.0"):
                continue
            push("network_iocs", "Embedded IPv4 address", ip)

    for tok, rule in _STEALER_TOKENS:
        if tok in low:
            push("credential_stealer", rule)
            break

    if "powershell" in low and (" -enc" in low or " -encodedcommand" in low):
        push("encoded_payloads", "Encoded PowerShell command invocation")
    else:
        for m in _B64_RE.finditer(val):
            blob = m.group(0)
            # Filter noisy uniform padding or hex-only runs
            if len(set(blob)) >= 10:
                push("encoded_payloads", f"Base64 blob ({len(blob)} chars)", blob[:220])


def extract_strings_and_iocs(
    file_path: str,
    sections: Optional[List[Dict[str, Any]]] = None,
    max_scan_mb: int = 24,
) -> Dict[str, Any]:
    """Extract categorized suspicious strings, IOCs, and single-byte XOR markers via zero-copy mmap."""
    categories: Dict[str, List[Dict[str, Any]]] = {
        "ransomware_tampering": [],
        "network_iocs": [],
        "credential_stealer": [],
        "encoded_payloads": [],
    }
    xor_detections: List[Dict[str, Any]] = []

    if not file_path or not os.path.isfile(file_path):
        return {
            "total_iocs": 0,
            "categories": categories,
            "items": [],
            "xor_detections": xor_detections,
            "scan_window_bytes": 0,
        }

    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return {
            "total_iocs": 0,
            "categories": categories,
            "items": [],
            "xor_detections": xor_detections,
            "scan_window_bytes": 0,
        }

    max_bytes = min(file_size, max(1, max_scan_mb) * 1024 * 1024)
    seen_vals = set()

    with open(file_path, "rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            with memoryview(mm)[:max_bytes] as mv:
                for m in _ASCII_RE.finditer(mv):
                    s = m.group(0).decode("ascii", errors="ignore").strip()
                    if s:
                        _classify_string(s, "ASCII", m.start(), categories, seen_vals)

                for m in _UTF16_RE.finditer(mv):
                    s = m.group(0).decode("utf-16-le", errors="ignore").strip()
                    if s:
                        _classify_string(s, "UTF-16LE", m.start(), categories, seen_vals)

            # Single-byte XOR scan across high-entropy sections (capped to 512KB per section)
            scanned_offsets = set()
            if sections:
                for sec in sections:
                    try:
                        ent = float(sec.get("entropy", 0.0) or 0.0)
                    except (TypeError, ValueError):
                        ent = 0.0
                    raw_off = sec.get("raw_offset")
                    rsize = int(sec.get("rsize", 0) or 0)
                    if ent >= 6.8 and isinstance(raw_off, int) and 0 <= raw_off < file_size and rsize > 0:
                        end = min(file_size, raw_off + min(rsize, 512 * 1024))
                        scanned_offsets.add((raw_off, end))
                        with memoryview(mm)[raw_off:end] as sec_mv:
                            xor_detections.extend(
                                scan_single_byte_xor(
                                    sec_mv,
                                    base_offset=raw_off,
                                    section_name=str(sec.get("name") or ""),
                                )
                            )
            if not scanned_offsets and file_size > 0:
                end = min(file_size, 512 * 1024)
                with memoryview(mm)[:end] as head_mv:
                    xor_detections.extend(scan_single_byte_xor(head_mv, base_offset=0, section_name="head"))

    flat_items: List[Dict[str, Any]] = []
    for cat in ("ransomware_tampering", "network_iocs", "credential_stealer", "encoded_payloads"):
        flat_items.extend(categories[cat])

    return {
        "total_iocs": len(flat_items) + len(xor_detections),
        "categories": categories,
        "items": flat_items,
        "xor_detections": xor_detections[:30],
        "scan_window_bytes": max_bytes,
    }

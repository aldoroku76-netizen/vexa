import os
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import pefile


UNSAFE_CRT_VUNE_APIS = {
    "strcpy", "strcpya", "strcpyw", "lstrcpy", "lstrcpya", "lstrcpyw",
    "strcat", "strcata", "strcatw", "lstrcat", "lstrcata", "lstrcatw",
    "sprintf", "swprintf", "vsprintf", "vswprintf", "wsprintf", "wsprintfa", "wsprintfw",
    "gets", "_gets", "scanf", "sscanf", "winexec",
}

STANDARD_WINDOWS_KNOWN_DLLS = {
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "advapi32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll", "comctl32.dll",
    "comdlg32.dll", "shlwapi.dll", "ws2_32.dll", "winhttp.dll", "wininet.dll",
    "crypt32.dll", "bcrypt.dll", "rpcrt4.dll", "sechost.dll", "msvcrt.dll",
    "ucrtbase.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll",
    "imm32.dll", "setupapi.dll", "version.dll", "winmm.dll", "iphlpapi.dll",
    "psapi.dll", "userenv.dll", "netapi32.dll", "wintrust.dll", "dbghelp.dll",
    "mscoree.dll", "uxtheme.dll", "dwmapi.dll", "dxgi.dll", "d3d11.dll", "d3d12.dll",
    "opengl32.dll", "xinput1_3.dll", "xinput1_4.dll", "normaliz.dll", "secur32.dll",
}

HOSTILE_CMD_BYTES_RE = re.compile(
    rb"(?:"
    rb"vssadmin(?:\.exe)?\s+delete\s+shadows|"
    rb"wmic(?:\.exe)?\s+shadowcopy\s+delete|"
    rb"wbadmin(?:\.exe)?\s+delete\s+catalog|"
    rb"bcdedit(?:\.exe)?\s+/set\s+[^\x00\r\n]{1,40}recoveryenabled\s+no|"
    rb"(?:Add|Set)-MpPreference\b|"
    rb"DisableRealtimeMonitoring|"
    rb"powershell(?:\.exe)?\s+[^\x00\r\n]{0,40}(?:-enc\b|-encodedcommand|-windowstyle\s+hidden|-w\s+hidden)|"
    rb"certutil(?:\.exe)?\s+[^\x00\r\n]{0,40}-urlcache|"
    rb"mshta(?:\.exe)?\s+https?://|"
    rb"YOUR\s+FILES\s+HAVE\s+BEEN\s+ENCRYPTED"
    rb")",
    re.IGNORECASE,
)

STEALER_PATH_BYTES_RE = re.compile(
    rb"(?:"
    rb"discord(?:app)?\.com/api/webhooks/[0-9A-Za-z_/-]{12,}|"
    rb"api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_-]{20,}|"
    rb"Google\\Chrome\\User Data[^\x00\r\n]{0,40}Login Data|"
    rb"Microsoft\\Edge\\User Data[^\x00\r\n]{0,40}Login Data|"
    rb"(?:Exodus\\exodus\.wallet|Electrum\\wallets)"
    rb")",
    re.IGNORECASE,
)

SECRET_TOKEN_BYTES_RE = re.compile(
    rb"(?:"
    rb"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----|"
    rb"\bAKIA[0-9A-Z]{16}\b|"
    rb"\bghp_[A-Za-z0-9]{36}\b|"
    rb"\bAIza[0-9A-Za-z_-]{35}\b|"
    rb"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b"
    rb")"
)

URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,140}")
WIN_SYSTEM_IMPERSONATE_NAMES = {
    "svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe",
    "winlogon.exe", "services.exe", "smss.exe", "spoolsv.exe", "taskhostw.exe",
}
_BENIGN_PKI_OR_SCHEMA_HTTP_TOKENS = (
    "127.0.0.1", "localhost", "0.0.0.0",
    "schemas.microsoft.com", "schemas.xmlsoap.org", "www.w3.org", "appsyndication.org", "purl.org",
    "/pki/", "/pkiops/", "/crl/", "/ocsp/", "/cps/", "crl.", "ocsp.", ".crl", ".crt",
    "digicert.com", "sectigo.com", "globalsign.com", "entrust.net", "thawte.com", "comodoca.com", "verisign.com",
)


def is_benign_pki_or_schema_http(url: str) -> bool:
    """Return True when a cleartext HTTP URL is an RFC 5280 CRL/AIA/OCSP endpoint, local loopback, or XML schema."""
    ul = str(url or "").lower().strip()
    if not ul.startswith("http://"):
        return True
    if re.match(r"^http://www\.microsoft\.com0?/?$", ul):
        return True
    return any(tok in ul for tok in _BENIGN_PKI_OR_SCHEMA_HTTP_TOKENS)


def _ascii_from_utf16_pattern_hits(buf: bytes, regex: re.Pattern[bytes], max_hits: int = 8) -> List[Tuple[int, str]]:
    """Scan a byte buffer for ASCII hits plus UTF-16LE variants with exact buffer offsets."""
    hits: List[Tuple[int, str]] = []
    for m in regex.finditer(buf):
        snippet = m.group(0).decode("utf-8", errors="ignore").strip()
        if snippet:
            hits.append((m.start(), snippet[:180]))
            if len(hits) >= max_hits:
                return hits

    # Fast UTF-16LE check: only run when null bytes exist (skip pure ASCII buffers).
    if b"\x00" in buf:
        chunks = re.finditer(rb"(?:[\x20-\x7e]\x00){10,200}", buf)
        for cm in chunks:
            raw_u16 = cm.group(0)
            try:
                ascii_eq = raw_u16.decode("utf-16-le", errors="ignore").encode("ascii", errors="ignore")
            except Exception:
                continue
            m2 = regex.search(ascii_eq)
            if m2:
                snippet = m2.group(0).decode("ascii", errors="ignore").strip()
                hits.append((cm.start() + m2.start() * 2, snippet[:180]))
                if len(hits) >= max_hits:
                    return hits
    return hits


def _offset_to_section_and_rva(pe: pefile.PE, file_offset: int) -> Tuple[str, str]:
    """Resolve raw PE file offset into (section_name, RVA hex)."""
    try:
        for sec in pe.sections:
            raw_ptr = int(sec.PointerToRawData)
            raw_sz = int(sec.SizeOfRawData)
            if raw_ptr <= file_offset < raw_ptr + raw_sz:
                sname = sec.Name.decode("utf-8", errors="ignore").strip("\x00") or "SEC"
                rva = int(sec.VirtualAddress) + (file_offset - raw_ptr)
                return sname, hex(rva)
        ov_off = pe.get_overlay_data_start_offset()
        if ov_off is not None and file_offset >= ov_off:
            return "OVERLAY", "N/A(Overlay)"
    except Exception:
        pass
    return "HEADER/UNMAPPED", hex(file_offset)


def _read_u16_string(buf: bytes, start: int, max_chars: int = 128) -> str:
    end = start
    limit = min(len(buf) - 1, start + max_chars * 2)
    while end < limit:
        if buf[end] == 0 and buf[end + 1] == 0:
            break
        end += 2
    try:
        return buf[start:end].decode("utf-16-le", errors="ignore").strip()
    except Exception:
        return ""


def _parse_version_info_bytes(data: bytes) -> Dict[str, str]:
    """Extract standard VS_VERSION_INFO string fields without parsing all PE icons."""
    fields = ("CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName")
    out: Dict[str, str] = {}
    for key in fields:
        marker = (key + "\x00").encode("utf-16-le")
        pos = data.find(marker)
        if pos == -1:
            continue
        val_start = pos + len(marker)
        # Skip 4-byte DWORD alignment padding between UTF-16LE key and UTF-16LE value
        while val_start < len(data) - 1 and val_start % 4 != 0:
            val_start += 1
        while val_start < len(data) - 2 and data[val_start : val_start + 2] == b"\x00\x00":
            val_start += 2
            if val_start > pos + len(marker) + 8:
                break
        val = _read_u16_string(data, val_start, max_chars=96)
        if val and all(32 <= ord(c) <= 126 or ord(c) >= 160 for c in val):
            out[key] = val
    return out


def extract_pe_identity_and_manifest(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
) -> Dict[str, Any]:
    """Fast O(1)-like extractor reading ONLY RT_VERSION (16) and RT_MANIFEST (24) plus LoadConfig & EP."""
    identity: Dict[str, Any] = {
        "company_name": None,
        "product_name": None,
        "file_description": None,
        "original_filename": None,
        "file_version": None,
        "manifest_uac_level": None,
        "manifest_ui_access": False,
        "manifest_auto_elevate": False,
        "has_gs_security_cookie": None,
        "has_safeseh_or_noseh": True,
        "entry_point_bytes_hex": "",
        "unsafe_crt_imports": [],
    }

    opt = getattr(pe, "OPTIONAL_HEADER", None)
    file_hdr = getattr(pe, "FILE_HEADER", None)
    if opt is None or file_hdr is None:
        return identity

    # 1. EntryPoint raw opcode preview (16 bytes)
    try:
        ep_rva = int(opt.AddressOfEntryPoint)
        ep_off = pe.get_offset_from_rva(ep_rva)
        if ep_off is not None and 0 <= ep_off < file_size:
            with root_mv[ep_off : min(file_size, ep_off + 16)] as ep_mv:
                identity["entry_point_bytes_hex"] = bytes(ep_mv).hex(" ").upper()
    except Exception:
        pass

    # 2. LoadConfig security cookie (/GS) & SafeSEH check
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG") and pe.DIRECTORY_ENTRY_LOAD_CONFIG:
            lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
            cookie = getattr(lc, "SecurityCookie", 0) or 0
            identity["has_gs_security_cookie"] = bool(cookie)
            if file_hdr.Machine == 0x14C:  # 32-bit x86
                no_seh = bool(opt.DllCharacteristics & 0x0400)
                seh_cnt = getattr(lc, "SEHandlerCount", 0) or 0
                seh_tbl = getattr(lc, "SEHandlerTable", 0) or 0
                identity["has_safeseh_or_noseh"] = no_seh or (seh_tbl != 0 and seh_cnt > 0)
        else:
            identity["has_gs_security_cookie"] = False
            if file_hdr.Machine == 0x14C:
                identity["has_safeseh_or_noseh"] = bool(opt.DllCharacteristics & 0x0400)
    except Exception:
        pass

    # 3. Direct mmap walk of RESOURCE root directory ONLY for ID=16 (Version) & ID=24 (Manifest)
    try:
        res_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
        if len(opt.DATA_DIRECTORY) <= res_idx:
            return identity
        res_dir_va = int(opt.DATA_DIRECTORY[res_idx].VirtualAddress)
        res_dir_sz = int(opt.DATA_DIRECTORY[res_idx].Size)
        if not res_dir_va or not res_dir_sz:
            return identity
        res_base_off = pe.get_offset_from_rva(res_dir_va)
        if res_base_off is None or res_base_off < 0 or res_base_off + 16 > file_size:
            return identity

        def _first_leaf_bytes(type_dir_rel: int, max_read: int = 32768) -> Optional[bytes]:
            abs_lang_dir = None
            lvl2_off = res_base_off + type_dir_rel
            if lvl2_off + 16 > file_size:
                return None
            n_named2, n_id2 = struct.unpack_from("<HH", root_mv, lvl2_off + 12)
            cnt2 = min(16, n_named2 + n_id2)
            for j in range(cnt2):
                e_off = lvl2_off + 16 + j * 8
                if e_off + 8 > file_size:
                    break
                _, child_off = struct.unpack_from("<II", root_mv, e_off)
                if child_off & 0x80000000:
                    abs_lang_dir = res_base_off + (child_off & 0x7FFFFFFF)
                    break
                else:
                    # Direct data leaf at level 2
                    leaf_off = res_base_off + child_off
                    if leaf_off + 16 <= file_size:
                        d_rva, d_sz, _, _ = struct.unpack_from("<IIII", root_mv, leaf_off)
                        f_off = pe.get_offset_from_rva(d_rva)
                        if f_off is not None and 0 <= f_off < file_size:
                            return bytes(root_mv[f_off : min(file_size, f_off + min(d_sz, max_read))])
            if abs_lang_dir is None or abs_lang_dir + 16 > file_size:
                return None
            n_named3, n_id3 = struct.unpack_from("<HH", root_mv, abs_lang_dir + 12)
            if (n_named3 + n_id3) == 0 or abs_lang_dir + 24 > file_size:
                return None
            _, leaf_rel = struct.unpack_from("<II", root_mv, abs_lang_dir + 16)
            if leaf_rel & 0x80000000:
                return None
            leaf_off = res_base_off + leaf_rel
            if leaf_off + 16 > file_size:
                return None
            d_rva, d_sz, _, _ = struct.unpack_from("<IIII", root_mv, leaf_off)
            f_off = pe.get_offset_from_rva(d_rva)
            if f_off is None or f_off < 0 or f_off >= file_size:
                return None
            return bytes(root_mv[f_off : min(file_size, f_off + min(d_sz, max_read))])

        n_named1, n_id1 = struct.unpack_from("<HH", root_mv, res_base_off + 12)
        total1 = min(64, n_named1 + n_id1)
        for i in range(total1):
            ent_off = res_base_off + 16 + i * 8
            if ent_off + 8 > file_size:
                break
            res_id, child_rel = struct.unpack_from("<II", root_mv, ent_off)
            if not (child_rel & 0x80000000):
                continue
            rel_off = child_rel & 0x7FFFFFFF
            if res_id == 16:  # RT_VERSION
                ver_bytes = _first_leaf_bytes(rel_off, max_read=16384)
                if ver_bytes:
                    vinfo = _parse_version_info_bytes(ver_bytes)
                    identity["company_name"] = vinfo.get("CompanyName")
                    identity["product_name"] = vinfo.get("ProductName")
                    identity["file_description"] = vinfo.get("FileDescription")
                    identity["original_filename"] = vinfo.get("OriginalFilename")
                    identity["file_version"] = vinfo.get("FileVersion")
            elif res_id == 24:  # RT_MANIFEST
                man_bytes = _first_leaf_bytes(rel_off, max_read=16384)
                if man_bytes:
                    man_txt = man_bytes.decode("utf-8", errors="ignore")
                    m_lvl = re.search(r'requestedExecutionLevel[^>]*level\s*=\s*["\']([^"\']+)["\']', man_txt, re.I)
                    if m_lvl:
                        identity["manifest_uac_level"] = m_lvl.group(1)
                    if re.search(r'uiAccess\s*=\s*["\']true["\']', man_txt, re.I):
                        identity["manifest_ui_access"] = True
                    if re.search(r'autoElevate\s*>\s*true\s*<', man_txt, re.I):
                        identity["manifest_auto_elevate"] = True
    except Exception:
        pass
    return identity


def validate_iat_callsites_in_code(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
    target_api_names: Sequence[str],
    max_code_bytes: int = 12 * 1024 * 1024,
) -> Dict[str, Any]:
    """REA-style static cross-reference verifier: find real machine-code call-sites targeting IAT slots."""
    out: Dict[str, Any] = {}
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    file_hdr = getattr(pe, "FILE_HEADER", None)
    if opt is None or file_hdr is None or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return out

    image_base = int(opt.ImageBase)
    is_pe64 = opt.Magic == 0x20B
    wanted_low = {a.lower() for a in target_api_names}

    # Build reverse map: slot_target_val -> label
    slot_to_label: Dict[int, str] = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("utf-8", errors="ignore")
        for imp in entry.imports:
            if not imp.name or not imp.address:
                continue
            fname = imp.name.decode("utf-8", errors="ignore")
            flow = fname.lower()
            if any(w in flow for w in wanted_low):
                label = f"{dll}!{fname}"
                slot_key = (int(imp.address) - image_base) if is_pe64 else int(imp.address)
                slot_to_label[slot_key] = label
                out[label] = {
                    "iat_slot_va": hex(int(imp.address)),
                    "iat_slot_rva": hex(int(imp.address) - image_base),
                    "callsite_count": 0,
                    "sample_callsites": [],
                    "status": "IAT_ONLY_NO_DIRECT_CODE_XREF",
                }

    if not slot_to_label or not file_size:
        return out

    # Walk executable PE sections using C-speed bytes.find on FF 15 / FF 25
    scanned_bytes = 0
    for sec in pe.sections:
        if scanned_bytes >= max_code_bytes:
            break
        if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        raw_ptr = int(sec.PointerToRawData)
        raw_sz = min(int(sec.SizeOfRawData), max_code_bytes - scanned_bytes)
        if raw_sz < 6 or raw_ptr < 0 or raw_ptr >= file_size:
            continue
        slice_end = min(raw_ptr + raw_sz, file_size)
        if slice_end - raw_ptr < 6:
            continue
        sec_name = sec.Name.decode("utf-8", errors="ignore").strip("\x00") or "CODE"
        sec_rva = int(sec.VirtualAddress)
        with root_mv[raw_ptr:slice_end] as mv_code:
            code_bytes = bytes(mv_code)
        scanned_bytes += len(code_bytes)

        for opcode in (b"\xFF\x15", b"\xFF\x25"):
            pos = 0
            limit = len(code_bytes) - 6
            while True:
                idx = code_bytes.find(opcode, pos, limit + 2)
                if idx == -1 or idx > limit:
                    break
                imm = struct.unpack_from("<i" if is_pe64 else "<I", code_bytes, idx + 2)[0]
                target_key = (sec_rva + idx + 6 + imm) if is_pe64 else imm
                label = slot_to_label.get(target_key)
                if label is not None:
                    rec = out[label]
                    rec["callsite_count"] += 1
                    rec["status"] = "VERIFIED_CODE_XREF"
                    if len(rec["sample_callsites"]) < 5:
                        rec["sample_callsites"].append(
                            f"{sec_name} RVA {hex(sec_rva + idx)} (file+0x{raw_ptr + idx:x})"
                        )
                pos = idx + 2
    return out


def analyze_pe_vunes_and_proofs(
    pe: pefile.PE,
    root_mv: Optional[memoryview],
    file_path: str,
    file_size: int,
    has_sig: bool,
    sig_info: Dict[str, Any],
    flagged_iat: Dict[str, List[str]],
    imported_dlls: Sequence[str],
    rwx_sections: Sequence[str],
    deep_string_scan: bool = True,
) -> Dict[str, Any]:
    """Perform REA-grade file validation, mitigation audit (VUNE), code xref & byte proof extraction."""
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    file_hdr = getattr(pe, "FILE_HEADER", None)
    dll_chars = int(opt.DllCharacteristics) if opt else 0
    is_pe64 = bool(opt and opt.Magic == 0x20B)
    is_dll = bool(file_hdr and (file_hdr.Characteristics & 0x2000))
    fname = os.path.basename(file_path)

    identity = (
        extract_pe_identity_and_manifest(pe, root_mv, file_size)
        if (root_mv is not None and file_size > 0)
        else {}
    )

    # Identify unsafe CRT APIs from IAT
    unsafe_crt_found: List[str] = []
    non_os_dlls: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_n = entry.dll.decode("utf-8", errors="ignore")
            dll_low = dll_n.lower()
            if dll_low and dll_low not in STANDARD_WINDOWS_KNOWN_DLLS and not dll_low.startswith("api-ms-win-") and not dll_low.startswith("ext-ms-win-"):
                non_os_dlls.append(dll_n)
            for imp in entry.imports:
                if imp.name:
                    fn = imp.name.decode("utf-8", errors="ignore")
                    if fn.lower() in UNSAFE_CRT_VUNE_APIS:
                        unsafe_crt_found.append(f"{dll_n}!{fn}")
    identity["unsafe_crt_imports"] = unsafe_crt_found[:20]

    # Collect target API names for .text FF 15 / FF 25 xref verification
    xref_targets: Set[str] = set()
    for api_list in flagged_iat.values():
        for full in api_list:
            xref_targets.add(full.split("!", 1)[-1])
    for full in unsafe_crt_found[:10]:
        xref_targets.add(full.split("!", 1)[-1])

    iat_xrefs = (
        validate_iat_callsites_in_code(pe, root_mv, file_size, sorted(xref_targets))
        if (root_mv is not None and xref_targets)
        else {}
    )

    vulnerabilities: List[Dict[str, Any]] = []
    evidence_proofs: List[Dict[str, Any]] = []

    # --- 1. Per-file Binary Hardening Vulnerabilities ("VUNE") ---
    if not (dll_chars & 0x0100):  # NX_COMPAT
        vulnerabilities.append({
            "vuln_id": "VUNE-DEP-OFF",
            "severity": "HIGH",
            "title": "DEP / NX Compat Disabled",
            "location": "OPTIONAL_HEADER.DllCharacteristics",
            "proof": f"DllCharacteristics={hex(dll_chars)} (bit 0x0100 NX_COMPAT missing)",
            "explanation": "Stack and heap memory pages may remain executable, raising memory-corruption exploitability.",
        })
    if not (dll_chars & 0x0040):  # DYNAMIC_BASE
        vulnerabilities.append({
            "vuln_id": "VUNE-ASLR-OFF",
            "severity": "HIGH",
            "title": "ASLR Disabled (Fixed ImageBase)",
            "location": "OPTIONAL_HEADER.DllCharacteristics",
            "proof": f"DllCharacteristics={hex(dll_chars)}, ImageBase={hex(opt.ImageBase) if opt else '-'}",
            "explanation": "Executable loads at a fixed base address, simplifying ROP chain construction.",
        })
    elif is_pe64 and not (dll_chars & 0x0020):  # HIGH_ENTROPY_VA
        vulnerabilities.append({
            "vuln_id": "VUNE-NO-HIGH-ENTROPY-VA",
            "severity": "LOW",
            "title": "64-Bit HighEntropyVA Disabled",
            "location": "OPTIONAL_HEADER.DllCharacteristics",
            "proof": f"DllCharacteristics={hex(dll_chars)} (64-bit bit 0x0020 unset)",
            "explanation": "64-bit ASLR entropy is weaker than full High-Entropy ASLR.",
        })
    if not (dll_chars & 0x4000):  # GUARD_CF
        vulnerabilities.append({
            "vuln_id": "VUNE-CFG-OFF",
            "severity": "MEDIUM",
            "title": "Control Flow Guard (CFG) Disabled",
            "location": "OPTIONAL_HEADER.DllCharacteristics",
            "proof": f"DllCharacteristics={hex(dll_chars)} (bit 0x4000 GUARD_CF unset)",
            "explanation": "Indirect calls are not validated by Windows CFG against jump-target hijacking.",
        })
    if identity.get("has_gs_security_cookie") is False:
        vulnerabilities.append({
            "vuln_id": "VUNE-NO-GS-COOKIE",
            "severity": "MEDIUM",
            "title": "Missing /GS Stack Security Cookie",
            "location": "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG",
            "proof": "LoadConfig SecurityCookie is absent or 0x0",
            "explanation": "No compiler /GS canary verified in LoadConfig directory against stack buffer overflows.",
        })
    if not is_pe64 and identity.get("has_safeseh_or_noseh") is False:
        vulnerabilities.append({
            "vuln_id": "VUNE-NO-SAFESEH",
            "severity": "MEDIUM",
            "title": "32-bit Binary Lacks SafeSEH / NO_SEH",
            "location": "LoadConfig / DllCharacteristics",
            "proof": "SEHandlerTable missing and NO_SEH (0x0400) bit unset",
            "explanation": "Exception handler frames may be exposed to SEH overwrite exploits on 32-bit x86.",
        })
    if rwx_sections:
        for sec in pe.sections:
            sn = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
            if sn in rwx_sections:
                vulnerabilities.append({
                    "vuln_id": "VUNE-RWX-SECTION",
                    "severity": "HIGH",
                    "title": f"Writable + Executable PE Section ({sn})",
                    "location": f"Section {sn} @ VA {hex(sec.VirtualAddress)}",
                    "proof": f"Characteristics={hex(sec.Characteristics)} RawOffset={hex(sec.PointerToRawData)} Size={sec.SizeOfRawData:,} B",
                    "explanation": "W^X violation: section is simultaneously writable and executable (self-modifying or shellcode buffer).",
                })
                evidence_proofs.append({
                    "proof_id": "STATIC_RWX_SECTION",
                    "severity": "MEDIUM",
                    "category": "MEMORY_PROTECTION",
                    "section": sn,
                    "file_offset": hex(sec.PointerToRawData),
                    "rva": hex(sec.VirtualAddress),
                    "snippet": f"{sn} perms=RWX rsize={sec.SizeOfRawData}",
                    "verified_by": "PE Section Header Flags (0x80000000 | 0x20000000)",
                })
    if unsafe_crt_found:
        verified_crt = [a for a in unsafe_crt_found if iat_xrefs.get(a, {}).get("callsite_count", 0) > 0]
        vulnerabilities.append({
            "vuln_id": "VUNE-UNSAFE-CRT-API",
            "severity": "MEDIUM",
            "title": f"Unchecked C Memory/Format/Exec APIs ({len(unsafe_crt_found)})",
            "location": "IAT / Code References",
            "proof": f"APIs: {', '.join(unsafe_crt_found[:5])} (verified .text call-sites: {len(verified_crt)})",
            "explanation": "Imports legacy functions prone to buffer overflow or command injection if bounds are unchecked.",
        })
    uac_lvl = (identity.get("manifest_uac_level") or "").lower()
    if (uac_lvl in ("requireadministrator", "highestavailable") or identity.get("manifest_auto_elevate") or identity.get("manifest_ui_access")) and not has_sig:
        vulnerabilities.append({
            "vuln_id": "VUNE-UAC-UNSIGNED-ELEVATION",
            "severity": "HIGH",
            "title": "Unsigned/Unverified Admin Elevation Manifest",
            "location": "RT_MANIFEST (Resource ID 24)",
            "proof": f"level={identity.get('manifest_uac_level')}, uiAccess={identity.get('manifest_ui_access')}, sig={sig_info.get('status')}",
            "explanation": "Requests elevated Windows privilege or UI access without a valid publisher Authenticode signature.",
        })
    if not is_dll and non_os_dlls and not (dll_chars & 0x0080):  # not ForceIntegrity
        vulnerabilities.append({
            "vuln_id": "VUNE-DLL-HIJACK-SURFACE",
            "severity": "MEDIUM",
            "title": f"Non-System DLL Dependency Sideload Surface ({len(non_os_dlls)} DLLs)",
            "location": "DIRECTORY_ENTRY_IMPORT",
            "proof": f"Non-OS imports without ForceIntegrity: {', '.join(non_os_dlls[:6])}",
            "explanation": "Binary loads external/third-party DLLs by name without ForceIntegrity, allowing side-by-side DLL hijacking.",
        })

    # --- 2. Authenticode Tamper & Masquerade Verification ---
    if sig_info.get("tampered"):
        evidence_proofs.append({
            "proof_id": "AUTHENTICODE_TAMPER_PROOF",
            "severity": "HIGH",
            "category": "SIGNATURE_INTEGRITY",
            "section": "SECURITY_DIR",
            "file_offset": "-",
            "rva": "-",
            "snippet": f"status={sig_info.get('status')} winerror={sig_info.get('winerror_hex')} signer={sig_info.get('signer_subject')}",
            "verified_by": "Windows WinVerifyTrust + CryptQueryObject",
        })

    orig_fn = (identity.get("original_filename") or "").strip().lower()
    if orig_fn and orig_fn in WIN_SYSTEM_IMPERSONATE_NAMES and fname.lower() != orig_fn and not has_sig:
        evidence_proofs.append({
            "proof_id": "IDENTITY_MASQUERADE_PROOF",
            "severity": "CRITICAL",
            "category": "MASQUERADE",
            "section": "RT_VERSION",
            "file_offset": "-",
            "rva": "-",
            "snippet": f"OriginalFilename={orig_fn} vs File={fname} (Unsigned)",
            "verified_by": "VS_VERSION_INFO OriginalFilename mismatch",
        })

    # --- 3. Verified Code Xrefs for High-Risk IAT Imports ---
    for full_api, xinfo in iat_xrefs.items():
        if xinfo["callsite_count"] > 0 and any(
            full_api in apis for apis in flagged_iat.values()
        ):
            evidence_proofs.append({
                "proof_id": "VERIFIED_IAT_CODE_XREF",
                "severity": "MEDIUM",
                "category": "CODE_XREF",
                "section": "CODE",
                "file_offset": xinfo["sample_callsites"][0],
                "rva": xinfo["iat_slot_rva"],
                "snippet": f"{full_api} called {xinfo['callsite_count']}x at {', '.join(xinfo['sample_callsites'][:2])}",
                "verified_by": "Static x86/x64 FF 15 / FF 25 IAT cross-reference",
            })

    # --- 4. Byte-Level Bounded mmap String, Secret, URL & Hostile Payload Proof Scan ---
    detected_urls: List[Dict[str, str]] = []
    if deep_string_scan and root_mv is not None and file_size > 0:
        max_scan_total = 12 * 1024 * 1024
        bytes_scanned = 0
        seen_slices: List[Tuple[int, int]] = []
        for sec in pe.sections:
            if bytes_scanned >= max_scan_total:
                break
            sn = sec.Name.decode("utf-8", errors="ignore").strip("\x00").lower()
            if sn in (".rsrc", ".reloc"):
                continue
            rp = int(sec.PointerToRawData)
            rs = int(sec.SizeOfRawData)
            if rs <= 0 or rp < 0 or rp >= file_size:
                continue
            take = min(rs, 4 * 1024 * 1024, max_scan_total - bytes_scanned)
            seen_slices.append((rp, min(file_size, rp + take)))
            bytes_scanned += take

        sec_dir_va = 0
        try:
            sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            sec_dir_va = int(pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx].VirtualAddress)
        except Exception:
            sec_dir_va = 0

        ov_off = pe.get_overlay_data_start_offset()
        # Skip raw overlay scan when it starts directly at the Authenticode PKCS#7 certificate table.
        if ov_off is not None and 0 <= ov_off < file_size and ov_off != sec_dir_va and bytes_scanned < max_scan_total:
            ov_limit = sec_dir_va if (sec_dir_va > ov_off) else file_size
            take = min(ov_limit - ov_off, 2 * 1024 * 1024, max_scan_total - bytes_scanned)
            if take > 12:
                seen_slices.append((ov_off, min(file_size, ov_off + take)))

        seen_url_strs: Set[str] = set()
        for start_off, end_off in seen_slices:
            if end_off - start_off < 12:
                continue
            with root_mv[start_off:end_off] as slice_mv:
                chunk_b = bytes(slice_mv)

            for rel_off, snippet in _ascii_from_utf16_pattern_hits(chunk_b, HOSTILE_CMD_BYTES_RE, max_hits=6):
                abs_off = start_off + rel_off
                sname, rva_s = _offset_to_section_and_rva(pe, abs_off)
                evidence_proofs.append({
                    "proof_id": "HOSTILE_CMD_STRING_PROOF",
                    "severity": "CRITICAL",
                    "category": "MALICIOUS_PAYLOAD",
                    "section": sname,
                    "file_offset": hex(abs_off),
                    "rva": rva_s,
                    "snippet": snippet,
                    "verified_by": "Exact PE mmap ASCII/UTF-16LE byte match",
                })

            for rel_off, snippet in _ascii_from_utf16_pattern_hits(chunk_b, STEALER_PATH_BYTES_RE, max_hits=6):
                abs_off = start_off + rel_off
                sname, rva_s = _offset_to_section_and_rva(pe, abs_off)
                evidence_proofs.append({
                    "proof_id": "STEALER_TARGET_PROOF",
                    "severity": "CRITICAL",
                    "category": "INFOSTEALER",
                    "section": sname,
                    "file_offset": hex(abs_off),
                    "rva": rva_s,
                    "snippet": snippet,
                    "verified_by": "Exact PE mmap stealer/exfil artifact match",
                })

            for rel_off, snippet in _ascii_from_utf16_pattern_hits(chunk_b, SECRET_TOKEN_BYTES_RE, max_hits=5):
                abs_off = start_off + rel_off
                sname, rva_s = _offset_to_section_and_rva(pe, abs_off)
                redacted = snippet[:22] + "..." if len(snippet) > 26 else snippet
                vulnerabilities.append({
                    "vuln_id": "VUNE-HARDCODED-SECRET",
                    "severity": "HIGH",
                    "title": "Hardcoded Cryptographic Key or API Token in Binary",
                    "location": f"{sname} @ Offset {hex(abs_off)} (RVA {rva_s})",
                    "proof": redacted,
                    "explanation": "Embedded secret/token inside compiled PE strings can be extracted directly from disk.",
                })
                evidence_proofs.append({
                    "proof_id": "HARDCODED_SECRET_PROOF",
                    "severity": "HIGH",
                    "category": "SECRET_EXPOSURE",
                    "section": sname,
                    "file_offset": hex(abs_off),
                    "rva": rva_s,
                    "snippet": redacted,
                    "verified_by": "Exact PE mmap credential/key pattern",
                })

            for rel_off, url_str in _ascii_from_utf16_pattern_hits(chunk_b, URL_BYTES_RE, max_hits=12):
                ul = url_str.lower()
                if url_str in seen_url_strs:
                    continue
                seen_url_strs.add(url_str)
                abs_off = start_off + rel_off
                sname, rva_s = _offset_to_section_and_rva(pe, abs_off)
                detected_urls.append({
                    "url": url_str,
                    "section": sname,
                    "file_offset": hex(abs_off),
                    "rva": rva_s,
                })
                if not is_benign_pki_or_schema_http(ul):
                    if len([v for v in vulnerabilities if v["vuln_id"] == "VUNE-CLEARTEXT-HTTP"]) < 2:
                        vulnerabilities.append({
                            "vuln_id": "VUNE-CLEARTEXT-HTTP",
                            "severity": "LOW",
                            "title": "Hardcoded Cleartext HTTP Endpoint",
                            "location": f"{sname} @ Offset {hex(abs_off)}",
                            "proof": url_str[:120],
                            "explanation": "Plaintext HTTP URL is vulnerable to MitM interception/downgrade.",
                        })

    crit_proofs = [p for p in evidence_proofs if p["severity"] == "CRITICAL"]
    high_proofs = [p for p in evidence_proofs if p["severity"] == "HIGH"]
    vune_counts = {
        "total": len(vulnerabilities),
        "high": sum(1 for v in vulnerabilities if v["severity"] == "HIGH"),
        "medium": sum(1 for v in vulnerabilities if v["severity"] == "MEDIUM"),
        "low": sum(1 for v in vulnerabilities if v["severity"] == "LOW"),
    }

    return {
        "binary_identity": identity,
        "iat_xref_validation": iat_xrefs,
        "vulnerabilities": vulnerabilities,
        "vune_counts": vune_counts,
        "evidence_proofs": evidence_proofs,
        "critical_proof_count": len(crit_proofs),
        "high_proof_count": len(high_proofs),
        "detected_urls": detected_urls[:15],
    }

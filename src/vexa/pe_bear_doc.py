import json
import mmap
import os
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pefile

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    capstone = None
    HAS_CAPSTONE = False

from vexa.pe_deep_auditor import STANDARD_WINDOWS_KNOWN_DLLS
from vexa.utils.paths import get_external_bin_path

PEBEAR_SIG_CANDIDATES = (
    os.path.join("bin", "PE - Bear", "SIG.txt"),
    os.path.join("bin", "pe-bear", "SIG.txt"),
)

_MACHINE_NAMES = {
    0x014C: "x86 (I386 / 32-bit)",
    0x8664: "x64 (AMD64 / 64-bit)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 Thumb-2",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

_SUBSYSTEM_NAMES = {
    0: "UNKNOWN",
    1: "NATIVE (Kernel Driver / Boot)",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI (Console)",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

_FILE_CHAR_FLAGS = (
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
)

_DLL_CHAR_FLAGS = (
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE (ASLR)"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT (DEP)"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF (CFG)"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
)

_DATA_DIR_NAMES = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR (.NET)",
    "RESERVED",
)

_STANDARD_SECS_LOWER = {
    ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".bss",
    ".idata", ".edata", ".tls", ".xdata", "_rdata", ".didata", ".rodata",
    ".gfids", ".00cfg", ".crt", ".bss", "code", "data", "init", "page",
}

_SIG_CACHE: Optional[Tuple[Dict[int, List[Tuple[str, Tuple[int, ...]]]], List[Tuple[str, Tuple[int, ...]]]]] = None


def _decode_flags(value: int, table: Sequence[Tuple[int, str]]) -> List[str]:
    return [label for bit, label in table if value & bit]


def _resolve_sig_path() -> Optional[str]:
    from vexa.core.orchestrator import resolve_engine

    pebear_exe = resolve_engine("pe-bear")
    if pebear_exe:
        sig_beside_exe = os.path.join(os.path.dirname(pebear_exe), "SIG.txt")
        if os.path.isfile(sig_beside_exe):
            return sig_beside_exe
    for rel in PEBEAR_SIG_CANDIDATES:
        candidate = get_external_bin_path(rel)
        if os.path.isfile(candidate):
            return candidate
    return None


def _load_pebear_sig_index() -> Tuple[Dict[int, List[Tuple[str, Tuple[int, ...]]]], List[Tuple[str, Tuple[int, ...]]]]:
    """Parse and cache PE-bear's SIG.txt byte-pattern database keyed by first byte."""
    global _SIG_CACHE
    if _SIG_CACHE is not None:
        return _SIG_CACHE

    indexed: Dict[int, List[Tuple[str, Tuple[int, ...]]]] = {}
    wildcard: List[Tuple[str, Tuple[int, ...]]] = []
    sig_path = _resolve_sig_path()
    if not sig_path:
        _SIG_CACHE = (indexed, wildcard)
        return _SIG_CACHE

    try:
        with open(sig_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
        i = 0
        n = len(lines)
        while i + 2 < n:
            name = lines[i].strip()
            if not name:
                i += 1
                continue
            sz_line = lines[i + 1].strip()
            if not sz_line.isdigit():
                i += 1
                continue
            i += 2
            tokens: List[int] = []
            while i < n and lines[i].strip():
                for tok in lines[i].strip().split():
                    if len(tokens) >= 64:
                        break
                    if tok == "??":
                        tokens.append(-1)
                    else:
                        try:
                            tokens.append(int(tok, 16))
                        except ValueError:
                            tokens.append(-1)
                i += 1
            if tokens and any(t >= 0 for t in tokens):
                pat = tuple(tokens)
                if pat[0] >= 0:
                    indexed.setdefault(pat[0], []).append((name, pat))
                else:
                    wildcard.append((name, pat))
    except Exception:
        pass

    _SIG_CACHE = (indexed, wildcard)
    return _SIG_CACHE


def match_pebear_ep_signatures(ep_bytes: bytes, max_hits: int = 8) -> List[str]:
    """Match EntryPoint opcodes against PE-bear's bundled SIG.txt signatures."""
    if not ep_bytes:
        return []
    indexed, wildcard = _load_pebear_sig_index()
    if not indexed and not wildcard:
        return []

    hits: List[str] = []
    seen: set = set()
    candidates = indexed.get(ep_bytes[0], []) + wildcard
    buf_len = len(ep_bytes)
    for name, pat in candidates:
        plen = len(pat)
        if buf_len < plen:
            continue
        matched = True
        for idx in range(plen):
            expected = pat[idx]
            if expected != -1 and ep_bytes[idx] != expected:
                matched = False
                break
        if matched and name not in seen:
            seen.add(name)
            hits.append(name)
            if len(hits) >= max_hits:
                break
    return hits


def _is_windows_os_dll(dll_name: str) -> bool:
    low = (dll_name or "").strip().lower()
    return (
        low in STANDARD_WINDOWS_KNOWN_DLLS
        or low.startswith(("api-ms-win-", "ext-ms-win-"))
        or low in ("mfplat.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll")
    )


def _detect_virtual_memory_dump(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
    hint_virtual: Optional[bool] = None,
) -> bool:
    """Detect whether a PE file is laid out at VirtualAddress offsets (PE-sieve VIRTUAL dump)."""
    if hint_virtual is not None:
        return bool(hint_virtual)
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    if opt is None or not pe.sections:
        return False
    size_of_image = int(getattr(opt, "SizeOfImage", 0) or 0)
    if size_of_image <= 0 or abs(file_size - size_of_image) > 8192:
        return False

    any_diff = any(int(s.VirtualAddress) != int(s.PointerToRawData) for s in pe.sections)
    if not any_diff:
        return False

    try:
        imp_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
        imp_va = int(opt.DATA_DIRECTORY[imp_idx].VirtualAddress)
        if 0 < imp_va <= file_size - 20:
            desc_virt = bytes(root_mv[imp_va : imp_va + 20])
            _, _, _, name_rva, ft = struct.unpack_from("<IIIII", desc_virt, 0)
            if 0 < name_rva < file_size and ft > 0:
                raw_name = bytes(root_mv[name_rva : min(file_size, name_rva + 48)]).split(b"\x00", 1)[0]
                if len(raw_name) >= 3 and all(32 <= b < 127 for b in raw_name):
                    return True
    except Exception:
        pass
    return False


def _read_cstr(root_mv: memoryview, offset: int, file_size: int, max_len: int = 128) -> str:
    if offset < 0 or offset >= file_size:
        return ""
    end = min(file_size, offset + max_len)
    with root_mv[offset:end] as sl:
        raw = bytes(sl).split(b"\x00", 1)[0]
    return raw.decode("utf-8", errors="ignore")


def _rva_to_offset(pe: pefile.PE, rva: int, file_size: int, is_virtual: bool) -> Optional[int]:
    if rva <= 0 or rva >= file_size and is_virtual:
        if is_virtual and 0 <= rva < file_size:
            return rva
        return None
    if is_virtual:
        return rva if 0 <= rva < file_size else None
    try:
        off = pe.get_offset_from_rva(rva)
        if off is not None and 0 <= int(off) < file_size:
            return int(off)
    except Exception:
        pass
    return None


def _rva_section_name(pe: pefile.PE, rva: int) -> str:
    if rva == 0:
        return "-"
    for idx, sec in enumerate(pe.sections):
        va = int(sec.VirtualAddress)
        span = max(int(sec.Misc_VirtualSize), int(sec.SizeOfRawData))
        if va <= rva < va + span:
            return sec.Name.decode("utf-8", errors="ignore").strip("\x00") or f"SEC_{idx}"
    return "HEADER/OUTSIDE"


def _parse_virtual_imports(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
    imp_va: int,
    is_pe64: bool,
) -> List[Dict[str, Any]]:
    """Direct RVA-mapped Import Address Table walker for PE-sieve VIRTUAL memory dumps."""
    per_dll: List[Dict[str, Any]] = []
    if imp_va <= 0 or imp_va + 20 > file_size:
        return per_dll

    thunk_fmt = "<Q" if is_pe64 else "<I"
    thunk_sz = 8 if is_pe64 else 4
    ord_mask = 0x8000000000000000 if is_pe64 else 0x80000000

    for idx in range(160):
        off = imp_va + idx * 20
        if off + 20 > file_size:
            break
        with root_mv[off : off + 20] as d_mv:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", d_mv, 0)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        if name_rva <= 0 or name_rva >= file_size:
            continue
        dll_name = _read_cstr(root_mv, name_rva, file_size, 96) or f"DLL_{idx}"
        thunk_rva = oft if oft > 0 else ft
        apis: List[str] = []
        api_total = 0
        if 0 < thunk_rva < file_size:
            for ti in range(400):
                toff = thunk_rva + ti * thunk_sz
                if toff + thunk_sz > file_size:
                    break
                with root_mv[toff : toff + thunk_sz] as t_mv:
                    val = struct.unpack_from(thunk_fmt, t_mv, 0)[0]
                if val == 0:
                    break
                api_total += 1
                if val & ord_mask:
                    if len(apis) < 20:
                        apis.append(f"Ordinal#{val & 0xFFFF}")
                else:
                    hint_name_rva = int(val & 0x7FFFFFFF)
                    if 0 < hint_name_rva + 2 < file_size:
                        aname = _read_cstr(root_mv, hint_name_rva + 2, file_size, 80)
                        if aname and len(apis) < 20:
                            apis.append(aname)
                    elif len(apis) < 20:
                        apis.append(f"BoundVA({hex(val)})")
        per_dll.append({
            "dll": dll_name,
            "is_system_dll": _is_windows_os_dll(dll_name),
            "api_count": api_total,
            "sample_apis": apis,
        })
    return per_dll


def _extract_exports(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
    is_virtual: bool,
) -> Dict[str, Any]:
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    if opt is None:
        return {"present": False, "dll_name": None, "total_functions": 0, "total_names": 0, "symbols": []}

    exp_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]
    if len(opt.DATA_DIRECTORY) <= exp_idx:
        return {"present": False, "dll_name": None, "total_functions": 0, "total_names": 0, "symbols": []}

    exp_va = int(opt.DATA_DIRECTORY[exp_idx].VirtualAddress)
    exp_sz = int(opt.DATA_DIRECTORY[exp_idx].Size)
    if exp_va == 0 or exp_sz == 0:
        return {"present": False, "dll_name": None, "total_functions": 0, "total_names": 0, "symbols": []}

    if not is_virtual and hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        ed = pe.DIRECTORY_ENTRY_EXPORT
        dll_name = ed.name.decode("utf-8", errors="ignore") if getattr(ed, "name", None) else None
        syms = []
        for sym in getattr(ed, "symbols", [])[:40]:
            sname = sym.name.decode("utf-8", errors="ignore") if sym.name else f"Ordinal#{sym.ordinal}"
            fwd = sym.forwarder.decode("utf-8", errors="ignore") if getattr(sym, "forwarder", None) else None
            syms.append({
                "ordinal": int(sym.ordinal),
                "name": sname,
                "rva": hex(int(sym.address or 0)),
                "forwarder": fwd,
            })
        return {
            "present": True,
            "dll_name": dll_name,
            "total_functions": int(getattr(ed.struct, "NumberOfFunctions", len(syms)) or 0),
            "total_names": int(getattr(ed.struct, "NumberOfNames", 0) or 0),
            "symbols": syms,
        }

    dir_off = _rva_to_offset(pe, exp_va, file_size, is_virtual)
    if dir_off is None or dir_off + 40 > file_size:
        return {"present": True, "dll_name": None, "total_functions": 0, "total_names": 0, "symbols": []}

    with root_mv[dir_off : dir_off + 40] as emv:
        _, _, _, _, name_rva, ord_base, num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from(
            "<IIHHIIIIIII", emv, 0
        )
    dll_off = _rva_to_offset(pe, name_rva, file_size, is_virtual)
    dll_name = _read_cstr(root_mv, dll_off, file_size, 96) if dll_off is not None else None

    names_off = _rva_to_offset(pe, addr_names_rva, file_size, is_virtual)
    ords_off = _rva_to_offset(pe, addr_ords_rva, file_size, is_virtual)
    funcs_off = _rva_to_offset(pe, addr_funcs_rva, file_size, is_virtual)
    syms: List[Dict[str, Any]] = []
    cap_names = min(int(num_names or 0), 40)
    if names_off is not None and ords_off is not None and funcs_off is not None:
        for i in range(cap_names):
            no = names_off + i * 4
            oo = ords_off + i * 2
            if no + 4 > file_size or oo + 2 > file_size:
                break
            nrva = struct.unpack_from("<I", root_mv, no)[0]
            ord_idx = struct.unpack_from("<H", root_mv, oo)[0]
            fo = funcs_off + ord_idx * 4
            frva = struct.unpack_from("<I", root_mv, fo)[0] if fo + 4 <= file_size else 0
            soff = _rva_to_offset(pe, nrva, file_size, is_virtual)
            sname = _read_cstr(root_mv, soff, file_size, 96) if soff is not None else f"Ord#{ord_base + ord_idx}"
            fwd = None
            if exp_va <= frva < exp_va + exp_sz:
                fw_off = _rva_to_offset(pe, frva, file_size, is_virtual)
                if fw_off is not None:
                    fwd = _read_cstr(root_mv, fw_off, file_size, 96)
            syms.append({
                "ordinal": int(ord_base + ord_idx),
                "name": sname,
                "rva": hex(frva),
                "forwarder": fwd,
            })

    return {
        "present": True,
        "dll_name": dll_name,
        "total_functions": int(num_funcs or 0),
        "total_names": int(num_names or 0),
        "symbols": syms,
    }


def _extract_debug_and_tls(
    pe: pefile.PE,
    root_mv: memoryview,
    file_size: int,
    is_virtual: bool,
    tls_callbacks: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    pdb_paths: List[str] = []
    debug_types: List[str] = []
    opt = getattr(pe, "OPTIONAL_HEADER", None)

    if not is_virtual and hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG[:8]:
            d_type = getattr(dbg.struct, "Type", 0)
            debug_types.append(f"Type#{d_type}")
            entry = getattr(dbg, "entry", None)
            pdb_b = getattr(entry, "PdbFileName", None)
            if isinstance(pdb_b, bytes):
                p_str = pdb_b.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                if p_str and p_str not in pdb_paths:
                    pdb_paths.append(p_str)
    elif opt is not None:
        dbg_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]
        if len(opt.DATA_DIRECTORY) > dbg_idx:
            d_va = int(opt.DATA_DIRECTORY[dbg_idx].VirtualAddress)
            d_sz = int(opt.DATA_DIRECTORY[dbg_idx].Size)
            d_off = _rva_to_offset(pe, d_va, file_size, is_virtual)
            if d_off is not None and d_sz >= 28:
                count = min(6, d_sz // 28)
                for i in range(count):
                    eo = d_off + i * 28
                    if eo + 28 > file_size:
                        break
                    _, _, _, _, dtype, size_data, addr_raw, ptr_raw = struct.unpack_from("<IIHHIIII", root_mv, eo)
                    debug_types.append(f"Type#{dtype}")
                    if dtype == 2 and size_data >= 24:
                        cv_off = _rva_to_offset(pe, addr_raw if is_virtual else ptr_raw, file_size, is_virtual)
                        if cv_off is not None and cv_off + 24 < file_size and bytes(root_mv[cv_off : cv_off + 4]) == b"RSDS":
                            pdb_s = _read_cstr(root_mv, cv_off + 24, file_size, 200)
                            if pdb_s and pdb_s not in pdb_paths:
                                pdb_paths.append(pdb_s)

    return {
        "debug_types": debug_types,
        "pdb_paths": pdb_paths,
        "tls_callbacks": list(tls_callbacks or []),
    }


def _disassemble_entrypoint(
    ep_bytes: bytes,
    ep_va: int,
    is_pe64: bool,
    max_insns: int = 12,
) -> Dict[str, Any]:
    """Disassemble EntryPoint machine code with Capstone (same engine as PE-bear)."""
    if not HAS_CAPSTONE:
        return {"available": False, "engine": "capstone_unavailable", "instructions": []}
    if not ep_bytes:
        return {"available": True, "engine": "capstone", "instructions": []}

    mode = capstone.CS_MODE_64 if is_pe64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    insns: List[Dict[str, str]] = []
    try:
        for ins in md.disasm(ep_bytes[:96], ep_va):
            insns.append({
                "va": hex(ins.address),
                "bytes": bytes(ins.bytes).hex(" ").upper(),
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
                "text": f"{hex(ins.address)}: {ins.bytes.hex(' ').upper():<22} {ins.mnemonic} {ins.op_str}".strip(),
            })
            if len(insns) >= max_insns:
                break
    except Exception:
        pass
    return {"available": True, "engine": f"capstone-{getattr(capstone, '__version__', '?')}", "instructions": insns}


def extract_pe_bear_dossier(
    pe: pefile.PE,
    root_mv: memoryview,
    file_path: str,
    file_size: int,
    sig_info: Dict[str, Any],
    sections_summary: Optional[Sequence[Dict[str, Any]]] = None,
    tls_callbacks: Optional[Sequence[str]] = None,
    hint_virtual: Optional[bool] = None,
) -> Dict[str, Any]:
    """Extract a complete PE-bear structural, signature, disasm & verification dossier."""
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    fh = getattr(pe, "FILE_HEADER", None)
    dos = getattr(pe, "DOS_HEADER", None)
    if opt is None or fh is None:
        return {}

    is_virtual = _detect_virtual_memory_dump(pe, root_mv, file_size, hint_virtual=hint_virtual)
    is_pe64 = int(opt.Magic) == 0x20B
    ep_rva = int(opt.AddressOfEntryPoint)
    ep_off = _rva_to_offset(pe, ep_rva, file_size, is_virtual)
    ep_sec = _rva_section_name(pe, ep_rva)
    ep_bytes = b""
    if ep_off is not None and 0 <= ep_off < file_size:
        with root_mv[ep_off : min(file_size, ep_off + 128)] as ep_mv:
            ep_bytes = bytes(ep_mv)

    sig_matches = match_pebear_ep_signatures(ep_bytes, max_hits=6)
    disasm = _disassemble_entrypoint(ep_bytes, int(opt.ImageBase) + ep_rva, is_pe64, max_insns=12)

    # Rich Header (MSVC toolchain provenance)
    rich_entries: List[Dict[str, Any]] = []
    try:
        rich = pe.parse_rich_header()
        if rich and isinstance(rich.get("values"), list):
            vals = rich["values"]
            for i in range(0, len(vals) - 1, 2):
                comp_id = int(vals[i])
                use_cnt = int(vals[i + 1])
                prod_id = (comp_id >> 16) & 0xFFFF
                build_no = comp_id & 0xFFFF
                rich_entries.append({
                    "prod_id": hex(prod_id),
                    "build": build_no,
                    "count": use_cnt,
                })
    except Exception:
        pass

    # All 16 Data Directories
    data_dirs: List[Dict[str, Any]] = []
    for idx in range(min(16, len(opt.DATA_DIRECTORY))):
        dd = opt.DATA_DIRECTORY[idx]
        dva = int(dd.VirtualAddress)
        dsz = int(dd.Size)
        dname = _DATA_DIR_NAMES[idx] if idx < len(_DATA_DIR_NAMES) else f"DIR_{idx}"
        sec_tag = "RAW_FILE_OFFSET" if idx == 4 and dva else _rva_section_name(pe, dva)
        data_dirs.append({
            "index": idx,
            "name": dname,
            "rva": hex(dva),
            "size": dsz,
            "section": sec_tag,
        })

    # Section Headers table (correlate entropy when provided)
    ent_by_idx = {int(s.get("index", i)): s for i, s in enumerate(sections_summary or [])}
    sec_rows: List[Dict[str, Any]] = []
    extra_sections: List[str] = []
    rwx_sections: List[str] = []
    for idx, sec in enumerate(pe.sections):
        sname = sec.Name.decode("utf-8", errors="ignore").strip("\x00") or f"SEC_{idx}"
        va = int(sec.VirtualAddress)
        vsz = int(sec.Misc_VirtualSize)
        ra = int(sec.PointerToRawData)
        rsz = int(sec.SizeOfRawData)
        ch = int(sec.Characteristics)
        r_flag = "R" if (ch & 0x40000000) else "-"
        w_flag = "W" if (ch & 0x80000000) else "-"
        x_flag = "X" if (ch & 0x20000000) else "-"
        perms = f"{r_flag}{w_flag}{x_flag}"
        if w_flag == "W" and x_flag == "X":
            rwx_sections.append(sname)
        if sname.lower() not in _STANDARD_SECS_LOWER:
            extra_sections.append(sname)
        anoms: List[str] = []
        if perms == "RWX" or (w_flag == "W" and x_flag == "X"):
            anoms.append("RWX")
        if rsz == 0 and vsz > 0:
            anoms.append("VIRTUAL_ONLY")
        elif rsz > 0 and vsz / rsz >= 4.0:
            anoms.append(f"VSZ_EXPAND({round(vsz / rsz, 1)}x)")
        if sname.lower() not in _STANDARD_SECS_LOWER:
            anoms.append("NON_STD_NAME")
        st_sec = ent_by_idx.get(idx, {})
        sec_rows.append({
            "index": idx,
            "name": sname,
            "raw_addr": hex(ra),
            "raw_size": rsz,
            "virtual_addr": hex(va),
            "virtual_size": vsz,
            "vr_delta": vsz - rsz,
            "characteristics_hex": hex(ch),
            "perms": perms,
            "entropy": st_sec.get("entropy", "-"),
            "anomalies": anoms or ["NORMAL"],
        })

    # Imports (disk via pefile OR virtual dump via RVA walker)
    imp_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
    imp_va = int(opt.DATA_DIRECTORY[imp_idx].VirtualAddress) if len(opt.DATA_DIRECTORY) > imp_idx else 0
    per_dll_imports: List[Dict[str, Any]] = []
    if is_virtual:
        per_dll_imports = _parse_virtual_imports(pe, root_mv, file_size, imp_va, is_pe64)
    elif imp_va > 0 and not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"],
            ])
        except Exception:
            pass
    if not per_dll_imports and hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT[:160]:
            dll_name = entry.dll.decode("utf-8", errors="ignore")
            all_imps = getattr(entry, "imports", []) or []
            sample_apis = [
                (imp.name.decode("utf-8", errors="ignore") if imp.name else f"Ordinal#{imp.ordinal}")
                for imp in all_imps[:20]
            ]
            per_dll_imports.append({
                "dll": dll_name,
                "is_system_dll": _is_windows_os_dll(dll_name),
                "api_count": len(all_imps),
                "sample_apis": sample_apis,
            })

    delay_dlls: List[str] = []
    if not is_virtual and hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        delay_dlls = [d.dll.decode("utf-8", errors="ignore") for d in pe.DIRECTORY_ENTRY_DELAY_IMPORT[:40]]

    bound_dlls: List[str] = []
    if not is_virtual and hasattr(pe, "DIRECTORY_ENTRY_BOUND_IMPORT"):
        bound_dlls = [b.name.decode("utf-8", errors="ignore") for b in pe.DIRECTORY_ENTRY_BOUND_IMPORT[:40]]

    exports = _extract_exports(pe, root_mv, file_size, is_virtual)
    debug_and_tls = _extract_debug_and_tls(pe, root_mv, file_size, is_virtual, tls_callbacks=tls_callbacks)

    # Security Tab explicit details
    sec_dir_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    sec_dir = opt.DATA_DIRECTORY[sec_dir_idx] if len(opt.DATA_DIRECTORY) > sec_dir_idx else None
    cert_off = int(sec_dir.VirtualAddress) if sec_dir else 0
    cert_sz = int(sec_dir.Size) if sec_dir else 0
    sig_status = str(sig_info.get("status", "UNSIGNED"))
    if sig_info.get("tampered"):
        sec_conclusion = "RUSAK / TAMPERED: Security Directory ada namun hash Authenticode gagal verifikasi Windows."
    elif sig_info.get("trusted_valid"):
        sec_conclusion = f"ASLI & VALID: Sertifikat digital tervalidasi oleh Windows ({sig_info.get('signer_subject')})."
    elif cert_off == 0 or cert_sz == 0:
        sec_conclusion = "HILANG / UNSIGNED: Entry IMAGE_DIRECTORY_ENTRY_SECURITY bernilai 0x0 (Size=0)."
    else:
        sec_conclusion = f"TIDAK TERVERIFIKASI ({sig_status}): Sertifikat ada @ {hex(cert_off)} ({cert_sz} B) namun rantai kepercayaan tidak valid."

    machine_val = int(fh.Machine)
    subsystem_val = int(opt.Subsystem)
    file_chars_val = int(fh.Characteristics)
    dll_chars_val = int(opt.DllCharacteristics)
    non_sys_dlls = [d["dll"] for d in per_dll_imports if not d["is_system_dll"]]
    total_api_count = sum(int(d["api_count"]) for d in per_dll_imports)

    checklist = [
        f"Tab [Section Hdrs]: Verifikasi {len(sec_rows)} section; perhatikan section non-standar ({', '.join(extra_sections) or 'Tidak ada'}) & RWX ({', '.join(rwx_sections) or 'Tidak ada'}).",
        f"Tab [Imports]: Periksa {len(per_dll_imports)} DLL ({total_api_count} API); fokus pada {len(non_sys_dlls)} pustaka non-OS ({', '.join(non_sys_dlls[:6]) or 'None'}).",
        f"Tab [Security]: CertOffset={hex(cert_off)}, Size={cert_sz:,} B -> {sec_conclusion}",
        f"Tab [Disasm @ EP]: AddressOfEntryPoint={hex(ep_rva)} ({ep_sec}), opcodes awal: {' '.join(f'{b:02X}' for b in ep_bytes[:12]) or '-'}.",
    ]
    if is_virtual:
        checklist.append(
            "CATATAN DUMP MEMORI: Berkas ini adalah dump memori PE-sieve mode VIRTUAL (section berada pada RVA, bukan PointerToRawData disk)."
        )

    return {
        "general": {
            "file_name": os.path.basename(file_path),
            "layout_mode": "VIRTUAL_MEMORY_DUMP" if is_virtual else "DISK_RAW_PE",
            "e_lfanew": hex(int(dos.e_lfanew)) if dos else "-",
            "machine": hex(machine_val),
            "machine_name": _MACHINE_NAMES.get(machine_val, f"Machine({hex(machine_val)})"),
            "number_of_sections": int(fh.NumberOfSections),
            "timestamp_hex": hex(int(fh.TimeDateStamp)),
            "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(fh.TimeDateStamp))),
            "file_characteristics_hex": hex(file_chars_val),
            "file_characteristics_flags": _decode_flags(file_chars_val, _FILE_CHAR_FLAGS),
            "magic": "PE32+ (64-bit)" if is_pe64 else "PE32 (32-bit)",
            "subsystem": _SUBSYSTEM_NAMES.get(subsystem_val, f"Subsystem({subsystem_val})"),
            "image_base": hex(int(opt.ImageBase)),
            "entry_point_rva": hex(ep_rva),
            "entry_point_raw_offset": hex(ep_off) if ep_off is not None else "-",
            "entry_point_section": ep_sec,
            "size_of_image": int(opt.SizeOfImage),
            "size_of_headers": int(opt.SizeOfHeaders),
            "section_alignment": hex(int(opt.SectionAlignment)),
            "file_alignment": hex(int(opt.FileAlignment)),
            "checksum_header": hex(int(opt.CheckSum)),
            "dll_characteristics_hex": hex(dll_chars_val),
            "dll_characteristics_flags": _decode_flags(dll_chars_val, _DLL_CHAR_FLAGS),
            "sig_txt_matches": sig_matches,
        },
        "rich_header": {
            "present": bool(rich_entries),
            "entry_count": len(rich_entries),
            "entries": rich_entries[:16],
        },
        "data_directories": data_dirs,
        "section_headers": sec_rows,
        "imports": {
            "dll_count": len(per_dll_imports),
            "total_apis": total_api_count,
            "non_system_dlls": non_sys_dlls,
            "per_dll": per_dll_imports[:60],
            "delay_import_dlls": delay_dlls,
            "bound_import_dlls": bound_dlls,
        },
        "exports": exports,
        "debug_and_tls": debug_and_tls,
        "security_tab": {
            "cert_table_offset": hex(cert_off),
            "cert_table_size": cert_sz,
            "authenticode_present": bool(cert_off and cert_sz),
            "status": sig_status,
            "trusted_valid": bool(sig_info.get("trusted_valid")),
            "tampered": bool(sig_info.get("tampered")),
            "signer_subject": sig_info.get("signer_subject") or "None",
            "winerror_hex": sig_info.get("winerror_hex") or "-",
            "conclusion": sec_conclusion,
        },
        "disasm_at_ep": disasm,
        "researcher_checklist": checklist,
    }


def _classify_hook_api(api_name: str) -> str:
    low = api_name.lower()
    if any(k in low for k in ("regopen", "regquery", "regset", "regclose", "regenum")):
        return "Registry_Access_Hook"
    if any(k in low for k in ("crypt", "bcrypt", "cert", "winverifytrust")):
        return "Signature_Crypto_Bypass_Hook"
    if any(k in low for k in ("connect", "send", "recv", "wsa", "winhttp", "internet", "getaddrinfo")):
        return "Network_Activation_Hook"
    if any(k in low for k in ("bitblt", "stretchblt", "gdialpha", "plgblt", "maskblt", "glreadpixels", "present")):
        return "Render_Screenshot_Hook"
    if any(k in low for k in ("process32", "terminateprocess", "openprocess", "ntquery", "virtualalloc", "writeprocess")):
        return "Process_AntiDebug_Hook"
    return "Other_Detour_Hook"


def _parse_pesieve_tag_file(tag_path: str) -> Dict[str, Any]:
    """Summarize a PE-sieve .tag file into inline/API hooks vs raw patch counts."""
    hooks: List[Dict[str, str]] = []
    categories: Dict[str, int] = {}
    total_lines = 0
    raw_patch_count = 0
    breakpoint_count = 0

    try:
        with open(tag_path, "r", encoding="utf-8", errors="ignore") as tf:
            for line in tf:
                s = line.strip()
                if not s:
                    continue
                total_lines += 1
                parts = s.split(";")
                rva = parts[0] if parts else "-"
                detail = parts[1] if len(parts) > 1 else ""
                sz = parts[2] if len(parts) > 2 else "-"
                if "->" in detail:
                    api, target = detail.split("->", 1)
                    cat = _classify_hook_api(api)
                    categories[cat] = categories.get(cat, 0) + 1
                    if len(hooks) < 35:
                        hooks.append({"rva": f"0x{rva}", "api": api.strip(), "target": f"0x{target}", "size": sz, "category": cat})
                elif detail.startswith("patch_"):
                    raw_patch_count += 1
                elif "breakpoint" in detail.lower():
                    breakpoint_count += 1
    except OSError:
        pass

    return {
        "tag_file": os.path.basename(tag_path),
        "total_records": total_lines,
        "named_hook_count": sum(categories.values()),
        "raw_code_patches": raw_patch_count,
        "breakpoint_entries": breakpoint_count,
        "hook_categories": categories,
        "named_hooks": hooks,
    }


def summarize_pesieve_dump_dir(pid_dump_dir: str) -> Dict[str, Any]:
    """Audit PE-sieve dump_report.json, all .tag hook logs, and the primary dumped PE image."""
    abs_dir = os.path.abspath(pid_dump_dir)
    if not os.path.isdir(abs_dir):
        return {"present": False, "dump_dir": abs_dir}

    dump_rep_path = os.path.join(abs_dir, "dump_report.json")
    dump_meta: Dict[str, Any] = {}
    if os.path.isfile(dump_rep_path):
        try:
            with open(dump_rep_path, "r", encoding="utf-8") as df:
                dump_meta = json.load(df)
        except Exception:
            dump_meta = {}

    dumped_modules: List[Dict[str, Any]] = []
    dumped_shellcode: List[Dict[str, Any]] = []
    hooked_dll_summaries: List[Dict[str, Any]] = []
    main_dump_file: Optional[str] = None
    main_dump_is_virtual = False

    dumps_list = dump_meta.get("dumps", []) if isinstance(dump_meta, dict) else []
    for entry in dumps_list:
        df_name = str(entry.get("dump_file", "") or "")
        tag_name = str(entry.get("tags_file", "") or "")
        is_shc = bool(entry.get("is_shellcode"))
        df_full = os.path.join(abs_dir, df_name) if df_name else ""
        df_size = os.path.getsize(df_full) if df_full and os.path.isfile(df_full) else 0
        tag_summary = None
        if tag_name:
            tag_full = os.path.join(abs_dir, tag_name)
            if os.path.isfile(tag_full):
                tag_summary = _parse_pesieve_tag_file(tag_full)
                if tag_summary.get("named_hook_count", 0) > 0:
                    hooked_dll_summaries.append({
                        "module_base": f"0x{entry.get('module', '-')}",
                        "dump_file": df_name,
                        "named_hooks": tag_summary["named_hooks"],
                        "hook_categories": tag_summary["hook_categories"],
                        "raw_code_patches": tag_summary["raw_code_patches"],
                    })

        rec = {
            "module_base": f"0x{entry.get('module', '-')}",
            "module_size_hex": f"0x{entry.get('module_size', '-')}",
            "dump_file": df_name,
            "file_size_bytes": df_size,
            "dump_mode": entry.get("dump_mode", "-"),
            "tags": tag_summary,
        }
        if is_shc:
            dumped_shellcode.append(rec)
        else:
            dumped_modules.append(rec)
            if main_dump_file is None and df_name.lower().endswith(".exe") and df_full and os.path.isfile(df_full):
                main_dump_file = df_full
                main_dump_is_virtual = str(entry.get("dump_mode", "")).upper() == "VIRTUAL"

    if not dumps_list:
        # Fallback when dump_report.json is absent: index .tag files directly
        for fname in sorted(os.listdir(abs_dir)):
            if fname.lower().endswith(".tag"):
                tag_sum = _parse_pesieve_tag_file(os.path.join(abs_dir, fname))
                if tag_sum.get("named_hook_count", 0) > 0:
                    hooked_dll_summaries.append({
                        "module_base": fname.split(".", 1)[0],
                        "dump_file": fname[:-4],
                        "named_hooks": tag_sum["named_hooks"],
                        "hook_categories": tag_sum["hook_categories"],
                        "raw_code_patches": tag_sum["raw_code_patches"],
                    })

    dumped_main_pe_bear: Optional[Dict[str, Any]] = None
    if main_dump_file and os.path.isfile(main_dump_file):
        try:
            fsize = os.path.getsize(main_dump_file)
            pe_d = pefile.PE(main_dump_file, fast_load=True)
            with open(main_dump_file, "rb") as f:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    with memoryview(mm) as rmv:
                        dumped_main_pe_bear = extract_pe_bear_dossier(
                            pe_d,
                            rmv,
                            main_dump_file,
                            fsize,
                            {"status": "VIRTUAL_DUMP_IMAGE", "trusted_valid": False, "tampered": False, "signer_subject": None, "winerror_hex": "-"},
                            hint_virtual=main_dump_is_virtual,
                        )
            pe_d.close()
        except Exception:
            dumped_main_pe_bear = None

    return {
        "present": True,
        "dump_dir": abs_dir,
        "pid": dump_meta.get("pid") if isinstance(dump_meta, dict) else None,
        "dumped_pe_count": len(dumped_modules),
        "dumped_shellcode_count": len(dumped_shellcode),
        "dumped_modules": dumped_modules[:30],
        "dumped_shellcode": dumped_shellcode[:20],
        "hooked_modules_with_api_tags": hooked_dll_summaries,
        "dumped_main_pe_path": main_dump_file,
        "dumped_main_pe_bear": dumped_main_pe_bear,
    }

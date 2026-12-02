"""Hybrid safe static UPX unpacker, embedded payload carver, and PE-sieve dynamic unpacker."""

import hashlib
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

import pefile

from vexa.core.evidence_explainer import explain_forensic_findings
from vexa.core.orchestrator import ENGINE_SPECS, resolve_engine
from vexa.core.string_ioc_extractor import extract_strings_and_iocs

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_SCRIPT_SIG_RE = re.compile(
    rb"(?:powershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop|w\s+hidden)|@echo\s+off|Invoke-Expression|Start-Process\s+)",
    re.IGNORECASE,
)


def _sha256_prefix(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()[:16]


def _sha256_full(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def get_quarantine_dir(label: str) -> str:
    """Create and return isolated quarantine directory ./forensic_dumps/unpacked/<label>."""
    safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label or "sample")
    base = os.path.join(os.getcwd(), "forensic_dumps", "unpacked", safe_label)
    try:
        os.makedirs(base, exist_ok=True)
        return os.path.abspath(base)
    except OSError:
        fallback = os.path.join(tempfile.gettempdir(), "vexa_forensic_dumps", "unpacked", safe_label)
        os.makedirs(fallback, exist_ok=True)
        return os.path.abspath(fallback)


def _find_carve_regions(pe_path: str, file_size: int) -> List[Tuple[str, int, int]]:
    """Return overlay and .rsrc byte ranges (start, end) to scan for embedded payloads."""
    regions: List[Tuple[str, int, int]] = []
    try:
        pe = pefile.PE(pe_path, fast_load=True)
        try:
            ov_start = pe.get_overlay_data_start_offset()
            if ov_start is not None and 0 < ov_start < file_size:
                regions.append(("overlay", ov_start, file_size))
            for sec in pe.sections:
                sn = sec.Name.decode("utf-8", errors="ignore").strip("\x00").lower()
                if sn == ".rsrc" and sec.SizeOfRawData > 0 and 0 < sec.PointerToRawData < file_size:
                    r_end = min(file_size, sec.PointerToRawData + sec.SizeOfRawData)
                    regions.append((".rsrc", sec.PointerToRawData, r_end))
        finally:
            pe.close()
    except Exception:
        if file_size > 1024:
            regions.append(("tail", 512, file_size))
    return regions


def _estimate_embedded_pe_end(buf: memoryview, mz_rel: int) -> Optional[int]:
    """Validate embedded MZ + e_lfanew -> PE\\0\\0 header and estimate PE payload size."""
    if mz_rel + 0x40 > len(buf):
        return None
    lfanew = struct.unpack_from("<I", buf, mz_rel + 0x3C)[0]
    if not (0x40 <= lfanew <= 0x1000) or mz_rel + lfanew + 24 > len(buf):
        return None
    if bytes(buf[mz_rel + lfanew : mz_rel + lfanew + 4]) != b"PE\x00\x00":
        return None
    try:
        num_secs = struct.unpack_from("<H", buf, mz_rel + lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", buf, mz_rel + lfanew + 20)[0]
        if num_secs == 0 or num_secs > 96 or opt_size < 0x60 or opt_size > 0x400:
            return None
        sec_table_rel = mz_rel + lfanew + 24 + opt_size
        max_end = sec_table_rel + num_secs * 40
        if max_end > len(buf):
            return None
        for idx in range(num_secs):
            entry_off = sec_table_rel + idx * 40
            raw_size, raw_ptr = struct.unpack_from("<II", buf, entry_off + 16)
            sec_end = mz_rel + raw_ptr + raw_size
            if raw_size > 0 and sec_end <= len(buf) and sec_end > max_end:
                max_end = sec_end
        return min(len(buf), max_end)
    except struct.error:
        return None


def carve_embedded_payloads(
    pe_path: str,
    sha256_prefix: Optional[str] = None,
    write_files: bool = True,
) -> Dict[str, Any]:
    """Scan overlay and .rsrc sections for embedded PEs, ZIPs, and scripts without executing anything."""
    if not pe_path or not os.path.isfile(pe_path):
        return {"ok": False, "message": "Target PE file not found.", "carved_payloads": []}

    file_size = os.path.getsize(pe_path)
    prefix = sha256_prefix or _sha256_prefix(pe_path)
    quarantine_dir = get_quarantine_dir(prefix) if write_files else ""
    regions = _find_carve_regions(pe_path, file_size)
    carved: List[Dict[str, Any]] = []
    covered_ranges: List[Tuple[int, int]] = []

    def is_covered(off: int) -> bool:
        return any(a <= off < b for a, b in covered_ranges)

    if file_size > 0 and regions:
        with open(pe_path, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                with memoryview(mm) as root_mv:
                    for region_name, start, end in regions:
                        reg_bytes = bytes(root_mv[start:end])

                        # 1. Secondary embedded PE headers (MZ + PE\0\0)
                        cursor = 0
                        while len(carved) < 20:
                            idx = reg_bytes.find(b"MZ", cursor)
                            if idx == -1:
                                break
                            abs_off = start + idx
                            if abs_off > 0 and not is_covered(abs_off):
                                pe_end_rel = _estimate_embedded_pe_end(memoryview(reg_bytes), idx)
                                if pe_end_rel and (pe_end_rel - idx) >= 256:
                                    payload = reg_bytes[idx:pe_end_rel]
                                    fname = f"carved_pe_{abs_off:#x}.bin"
                                    out_path = os.path.join(quarantine_dir, fname) if write_files else ""
                                    if write_files:
                                        with open(out_path, "wb") as out_fh:
                                            out_fh.write(payload)
                                    carved.append(
                                        {
                                            "type": "EMBEDDED_PE",
                                            "region": region_name,
                                            "offset": hex(abs_off),
                                            "size_bytes": len(payload),
                                            "sha256": hashlib.sha256(payload).hexdigest(),
                                            "filename": fname,
                                            "carved_path": out_path,
                                        }
                                    )
                                    covered_ranges.append((abs_off, abs_off + len(payload)))
                                    cursor = pe_end_rel
                                    continue
                            cursor = idx + 2

                        # 2. Embedded ZIP archives (PK\x03\x04)
                        cursor = 0
                        while len(carved) < 20:
                            idx = reg_bytes.find(b"PK\x03\x04", cursor)
                            if idx == -1:
                                break
                            abs_off = start + idx
                            if not is_covered(abs_off):
                                eocd = reg_bytes.find(b"PK\x05\x06", idx)
                                if eocd != -1 and eocd + 22 <= len(reg_bytes):
                                    comment_len = struct.unpack_from("<H", reg_bytes, eocd + 20)[0]
                                    zip_end = min(len(reg_bytes), eocd + 22 + comment_len)
                                else:
                                    zip_end = min(len(reg_bytes), idx + 4 * 1024 * 1024)
                                payload = reg_bytes[idx:zip_end]
                                if len(payload) >= 32:
                                    fname = f"carved_zip_{abs_off:#x}.bin"
                                    out_path = os.path.join(quarantine_dir, fname) if write_files else ""
                                    if write_files:
                                        with open(out_path, "wb") as out_fh:
                                            out_fh.write(payload)
                                    carved.append(
                                        {
                                            "type": "EMBEDDED_ZIP",
                                            "region": region_name,
                                            "offset": hex(abs_off),
                                            "size_bytes": len(payload),
                                            "sha256": hashlib.sha256(payload).hexdigest(),
                                            "filename": fname,
                                            "carved_path": out_path,
                                        }
                                    )
                                    covered_ranges.append((abs_off, abs_off + len(payload)))
                                    cursor = zip_end
                                    continue
                            cursor = idx + 4

                        # 3. Embedded script markers (.ps1/.bat)
                        for m in _SCRIPT_SIG_RE.finditer(reg_bytes):
                            if len(carved) >= 20:
                                break
                            abs_off = start + m.start()
                            if is_covered(abs_off):
                                continue
                            end_script = min(len(reg_bytes), m.start() + 16384)
                            slice_raw = reg_bytes[m.start() : end_script]
                            # Stop at first null terminator run
                            nul_idx = slice_raw.find(b"\x00\x00")
                            if nul_idx > 16:
                                slice_raw = slice_raw[:nul_idx]
                            fname = f"carved_script_{abs_off:#x}.bin"
                            out_path = os.path.join(quarantine_dir, fname) if write_files else ""
                            if write_files:
                                with open(out_path, "wb") as out_fh:
                                    out_fh.write(slice_raw)
                            carved.append(
                                {
                                    "type": "EMBEDDED_SCRIPT",
                                    "region": region_name,
                                    "offset": hex(abs_off),
                                    "size_bytes": len(slice_raw),
                                    "sha256": hashlib.sha256(slice_raw).hexdigest(),
                                    "filename": fname,
                                    "carved_path": out_path,
                                }
                            )
                            covered_ranges.append((abs_off, abs_off + len(slice_raw)))

    return {
        "ok": True,
        "quarantine_dir": quarantine_dir,
        "regions_scanned": [{"name": r[0], "start": hex(r[1]), "end": hex(r[2])} for r in regions],
        "carved_payloads": carved,
    }


def detect_unpack_opportunities(
    pe_path: str,
    static_res: Optional[Dict[str, Any]] = None,
    hdr_res: Optional[Dict[str, Any]] = None,
    carve_preview: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Identify UPX packing, generic high-entropy packing, or overlay payloads to drive UNPACK & RE-AUDIT."""
    s = static_res or {}
    sec_names = {str(sec.get("name") or "").lower() for sec in (s.get("sections") or [])}
    die_prots = [str(p).lower() for p in (s.get("die_protections") or [])]

    upx_detected = ("upx0" in sec_names or "upx1" in sec_names) or any("upx" in p for p in die_prots)
    high_entropy_packed = float(s.get("overall_entropy", 0.0) or 0.0) >= 7.2
    overlay_present = bool((s.get("overlay") or {}).get("present"))

    preview = carve_preview if carve_preview is not None else carve_embedded_payloads(pe_path, write_files=False)
    carved_count = len(preview.get("carved_payloads") or [])

    reasons: List[str] = []
    if upx_detected:
        reasons.append("UPX signature/sections (UPX0/UPX1) detected")
    if high_entropy_packed:
        reasons.append(f"High packed entropy ({s.get('overall_entropy')}/8.0)")
    if carved_count > 0:
        reasons.append(f"{carved_count} embedded payload(s) found in overlay/resources")
    elif overlay_present:
        reasons.append("PE overlay data present after sections")

    return {
        "recommended": bool(upx_detected or high_entropy_packed or carved_count > 0),
        "upx_detected": upx_detected,
        "high_entropy_packed": high_entropy_packed,
        "overlay_present": overlay_present,
        "carved_preview_count": carved_count,
        "reasons": reasons,
    }


def static_unpack_upx_and_diff(
    pe_path: str,
    before_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Copy packed PE to isolated quarantine, unpack with external upx.exe, re-audit, and compute diff."""
    from vexa.sec_auditor_core import BinarySecurityAuditor

    if not pe_path or not os.path.isfile(pe_path):
        return {"ok": False, "message": "Select a valid PE binary before unpacking."}

    upx_exe = resolve_engine("upx")
    if not upx_exe or not os.path.isfile(upx_exe):
        return {
            "ok": False,
            "missing": True,
            "engine": "upx",
            "message": "External upx.exe was not found in bin/upx/. Locate upx.exe or download from UPX GitHub Releases.",
            "release_url": ENGINE_SPECS["upx"]["release_url"],
        }

    sha_pref = _sha256_prefix(pe_path)
    qdir = get_quarantine_dir(sha_pref)
    packed_copy = os.path.join(qdir, "packed_input.bin")
    unpacked_out = os.path.join(qdir, "unpacked_upx.bin")
    shutil.copy2(pe_path, packed_copy)
    if os.path.exists(unpacked_out):
        os.remove(unpacked_out)

    try:
        proc = subprocess.run(
            [upx_exe, "-d", packed_copy, "-o", unpacked_out],
            cwd=os.path.dirname(upx_exe),
            capture_output=True,
            text=True,
            timeout=45,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": "UPX decompression timed out after 45s."}

    if proc.returncode != 0 or not os.path.isfile(unpacked_out):
        err_msg = (proc.stderr or proc.stdout or "UPX returned non-zero status").strip()
        return {"ok": False, "message": f"UPX unpack failed (binary may not be standard UPX): {err_msg[:220]}"}

    auditor_after = BinarySecurityAuditor(unpacked_out)
    after_static = auditor_after.analyze_static_and_entropy()
    after_hdr = auditor_after.inspect_pe_headers()
    after_iocs = extract_strings_and_iocs(unpacked_out, sections=after_static.get("sections"))
    after_findings = explain_forensic_findings(after_static, after_hdr, after_iocs, None, None, None)

    before_s = (before_report or {}).get("static") or BinarySecurityAuditor.get_cached(pe_path).analyze_static_and_entropy()
    before_h = (before_report or {}).get("headers") or BinarySecurityAuditor.get_cached(pe_path).inspect_pe_headers()
    before_iocs = (before_report or {}).get("string_iocs") or extract_strings_and_iocs(pe_path, sections=before_s.get("sections"))

    ent_before = float(before_s.get("overall_entropy", 0.0) or 0.0)
    ent_after = float(after_static.get("overall_entropy", 0.0) or 0.0)

    before_apis = set(before_h.get("imported_apis") or [])
    after_apis = set(after_hdr.get("imported_apis") or [])
    new_apis = sorted(after_apis - before_apis)

    before_ioc_vals = {str(x.get("value", "")).lower() for x in (before_iocs.get("items") or [])}
    new_iocs = [x for x in (after_iocs.get("items") or []) if str(x.get("value", "")).lower() not in before_ioc_vals]

    unpacked_report = {
        "static": after_static,
        "headers": after_hdr,
        "string_iocs": after_iocs,
        "evidence_findings": after_findings,
    }

    return {
        "ok": True,
        "engine_used": upx_exe,
        "quarantine_dir": qdir,
        "unpacked_path": unpacked_out,
        "diff": {
            "entropy_before": ent_before,
            "entropy_after": ent_after,
            "entropy_delta": round(ent_after - ent_before, 3),
            "api_count_before": len(before_apis),
            "api_count_after": len(after_apis),
            "newly_revealed_apis": new_apis[:120],
            "newly_revealed_iocs": new_iocs[:60],
            "newly_revealed_findings": [f for f in after_findings if f.get("severity") in ("CRITICAL", "HIGH")],
        },
        "unpacked_report": unpacked_report,
    }


def dynamic_unpack_and_reaudit(pid: int) -> Dict[str, Any]:
    """Run PE-sieve (/dmode 3 /imp 3) into isolated quarantine and list dumped payloads for re-audit."""
    if not isinstance(pid, int) or pid <= 0:
        return {"ok": False, "message": "PID must be a positive integer (> 0)."}

    pesieve_exe = resolve_engine("pe-sieve64")
    if not pesieve_exe or not os.path.isfile(pesieve_exe):
        return {
            "ok": False,
            "missing": True,
            "engine": "pe-sieve64",
            "message": "pe-sieve64.exe not found in bin/. Locate executable or download from hasherezade/pe-sieve releases.",
            "release_url": ENGINE_SPECS["pe-sieve64"]["release_url"],
        }

    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    dump_dir = get_quarantine_dir(f"pid_{pid}_{stamp}")

    try:
        proc = subprocess.run(
            [pesieve_exe, "/pid", str(pid), "/dmode", "3", "/imp", "3", "/dir", dump_dir, "/json"],
            cwd=os.path.dirname(pesieve_exe),
            capture_output=True,
            text=True,
            timeout=60,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": f"pe-sieve64 timed out after 60s scanning PID {pid}."}

    dumped_payloads: List[Dict[str, Any]] = []
    scan_json: Dict[str, Any] = {}
    for root, _dirs, files in os.walk(dump_dir):
        for fname in files:
            full_p = os.path.join(root, fname)
            low = fname.lower()
            if low in ("scan_report.json", "dump_report.json") and not scan_json:
                try:
                    with open(full_p, "r", encoding="utf-8", errors="ignore") as fh:
                        scan_json = json.load(fh)
                except Exception:
                    pass
            elif low.endswith((".exe", ".dll", ".sys", ".shc", ".bin")):
                try:
                    sz = os.path.getsize(full_p)
                    dumped_payloads.append(
                        {
                            "filename": fname,
                            "rel_path": os.path.relpath(full_p, dump_dir),
                            "path": full_p,
                            "size_bytes": sz,
                            "sha256": _sha256_full(full_p) if sz > 0 else "-",
                        }
                    )
                except OSError:
                    pass

    return {
        "ok": True,
        "pid": pid,
        "returncode": proc.returncode,
        "dump_dir": dump_dir,
        "scan_summary": scan_json.get("modified") if isinstance(scan_json, dict) else {},
        "dumped_payloads": dumped_payloads,
    }

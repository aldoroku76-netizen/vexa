"""High-speed recursive directory discovery and parallel PE triage scanner."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

PE_SCAN_EXTENSIONS = {".exe", ".dll", ".sys", ".ocx", ".scr"}
SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf",
    ".py", ".pyw", ".reg",
}
SHORTCUT_EXTENSIONS = {".lnk", ".url"}
CONFIG_EXTENSIONS = {".ini", ".cfg", ".toml"}


def has_mz_magic(file_path: str) -> bool:
    """Return True when file begins with the 2-byte DOS MZ signature."""
    try:
        with open(file_path, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def _triage_single_candidate(
    auditor_cls: Any,
    kind: str,
    fpath: str,
    rel_path: str,
) -> Dict[str, Any]:
    """Audit a single PE, script, or shortcut candidate safely."""
    try:
        if kind == "pe":
            entry = auditor_cls.audit_pe_fast_triage(fpath, run_die=False)
        elif kind == "script":
            entry = auditor_cls._inspect_script_file(fpath)
        else:
            entry = auditor_cls._inspect_lnk_file(fpath)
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
            "beginner_note": f"File cannot be read ({exc}).",
        }
    entry["rel_path"] = rel_path
    return entry


def scan_directory_parallel(
    folder_path: str,
    progress_cb: Optional[Callable[[str], None]] = None,
    max_files: int = 1500,
    max_die_scans: int = 18,
    detail_progress_cb: Optional[Callable[[float, str, str], None]] = None,
    deep_die: bool = False,
    cancel_event: Optional[threading.Event] = None,
    max_workers: Optional[int] = None,
) -> Dict[str, Any]:
    """Recursively triage a directory with scandir(), MZ pre-filter, ThreadPoolExecutor, and on-demand DIE."""
    from vexa.sec_auditor_core import BinarySecurityAuditor

    t_start = time.perf_counter()
    abs_root = os.path.abspath(folder_path)
    if not os.path.isdir(abs_root):
        raise FileNotFoundError(f"Target folder not found: {folder_path}")

    last_emit = 0.0
    emit_lock = threading.Lock()

    def emit_prog(pct: float, phase: str, msg: str, force: bool = False) -> None:
        nonlocal last_emit
        now = time.monotonic()
        with emit_lock:
            if not force and (now - last_emit) < 0.1:
                return
            last_emit = now
        clamped = round(max(0.0, min(100.0, pct)), 1)
        if progress_cb:
            progress_cb(msg)
        if detail_progress_cb:
            detail_progress_cb(clamped, phase, msg)

    def is_cancelled() -> bool:
        return bool(cancel_event and cancel_event.is_set())

    emit_prog(1.0, "DISCOVERY", f"DISCOVERING FILES // Walking {os.path.basename(abs_root)}...", force=True)

    candidates: List[Tuple[str, str]] = []
    config_candidates: List[str] = []
    total_files_seen = 0
    asset_files_skipped = 0
    non_mz_skipped = 0
    total_folder_bytes = 0
    walk_errors: List[str] = []
    cancelled = False

    dir_queue: deque[str] = deque([abs_root])
    while dir_queue:
        if is_cancelled():
            cancelled = True
            break
        if len(candidates) >= max_files:
            break
        cur_dir = dir_queue.popleft()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if is_cancelled():
                        cancelled = True
                        break
                    if len(candidates) >= max_files:
                        break
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            dir_queue.append(entry.path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError as exc:
                        walk_errors.append(f"{entry.path}: {exc}")
                        continue

                    total_files_seen += 1
                    try:
                        total_folder_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass

                    ext = os.path.splitext(entry.name)[1].lower()
                    if ext in PE_SCAN_EXTENSIONS:
                        if len(candidates) < max_files:
                            if has_mz_magic(entry.path):
                                candidates.append(("pe", entry.path))
                            else:
                                non_mz_skipped += 1
                    elif ext in SCRIPT_EXTENSIONS:
                        if len(candidates) < max_files:
                            candidates.append(("script", entry.path))
                    elif ext in SHORTCUT_EXTENSIONS:
                        if len(candidates) < max_files:
                            candidates.append(("lnk", entry.path))
                    elif ext in CONFIG_EXTENSIONS and len(config_candidates) < 400:
                        config_candidates.append(entry.path)
                    else:
                        asset_files_skipped += 1

                    if total_files_seen % 60 == 0:
                        walk_pct = min(9.5, 1.5 + (total_files_seen / 800.0) * 8.0)
                        emit_prog(
                            walk_pct,
                            "DISCOVERY",
                            f"DISCOVERY // Indexed {total_files_seen} files ({len(candidates)} MZ-verified/script targets)...",
                        )
        except OSError as exc:
            walk_errors.append(f"{cur_dir}: {exc}")

    truncated = len(candidates) >= max_files
    scan_queue = candidates[:max_files]
    total_to_scan = len(scan_queue)
    emit_prog(
        10.0,
        "PE_TRIAGE",
        f"PARALLEL TRIAGE READY // {total_to_scan} targets ({non_mz_skipped} non-MZ skipped).",
        force=True,
    )

    results: List[Dict[str, Any]] = []
    pe_scanned = 0
    script_scanned = 0
    lnk_scanned = 0
    config_flagged: List[str] = []

    workers = max_workers or min(8, os.cpu_count() or 4)
    if total_to_scan > 0 and not cancelled:
        completed = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {}
            for kind, fpath in scan_queue:
                if is_cancelled():
                    cancelled = True
                    break
                rel_path = os.path.relpath(fpath, abs_root)
                fut = pool.submit(_triage_single_candidate, BinarySecurityAuditor, kind, fpath, rel_path)
                future_map[fut] = (kind, rel_path)

            for fut in as_completed(future_map):
                if is_cancelled():
                    cancelled = True
                    for pending in future_map:
                        pending.cancel()
                    break
                kind, rel_path = future_map[fut]
                try:
                    item = fut.result()
                except Exception as exc:
                    walk_errors.append(f"{rel_path}: {exc}")
                    continue
                results.append(item)
                if kind == "pe":
                    pe_scanned += 1
                elif kind == "script":
                    script_scanned += 1
                else:
                    lnk_scanned += 1
                completed += 1
                pct = 10.0 + ((completed / max(1, total_to_scan)) * 62.0)
                emit_prog(pct, "PE_TRIAGE", f"PARALLEL TRIAGE [{completed}/{total_to_scan}] // {rel_path}")

    total_cfg = len(config_candidates)
    if not cancelled:
        for cidx, cfg_path in enumerate(config_candidates, start=1):
            if is_cancelled():
                cancelled = True
                break
            if cidx == 1 or cidx % 10 == 0 or cidx == total_cfg:
                pct = 72.0 + ((cidx / max(1, total_cfg)) * 6.0)
                emit_prog(pct, "CFG_AUDIT", f"CONFIG AUDIT [{cidx}/{total_cfg}] // {os.path.basename(cfg_path)}")
            try:
                cfg_entry = BinarySecurityAuditor._inspect_config_file(cfg_path)
                if cfg_entry is not None:
                    rel_p = os.path.relpath(cfg_path, abs_root)
                    cfg_entry["rel_path"] = rel_p
                    results.append(cfg_entry)
                    if cfg_entry.get("risk_score", 0) >= 15:
                        config_flagged.append(rel_p)
            except OSError:
                pass

    results.sort(
        key=lambda item: (
            -int(item.get("risk_score", 0)),
            -int((item.get("vune_counts") or {}).get("total", 0)),
            item.get("rel_path", "").lower(),
        )
    )

    die_count = 0
    if deep_die and not cancelled:
        die_candidates = [
            item
            for item in results
            if item.get("extension") in PE_SCAN_EXTENSIONS
            and (
                item.get("risk_score", 0) >= 15
                or item.get("extension") in (".exe", ".sys")
                or item.get("signature_tampered")
                or bool(item.get("non_standard_sections"))
                or (item.get("is_proxy_crack_name") and not item.get("signed"))
            )
        ][:max_die_scans]

        total_die = len(die_candidates)
        for item in die_candidates:
            if is_cancelled():
                cancelled = True
                break
            die_count += 1
            pct = 78.0 + ((die_count / max(1, total_die)) * 17.0)
            emit_prog(pct, "DIE_SCAN", f"DIE SIGNATURE CHECK [{die_count}/{total_die}] // {item['rel_path']}")
            die_res = BinarySecurityAuditor.run_diec_for_path(item["file_path"])
            item["die_scan"] = die_res
            prots = BinarySecurityAuditor._extract_die_protections(die_res)
            if prots:
                item["protection_detected"] = prots
                item["findings"].append(f"DIE_PROTECTION: {', '.join(prots[:3])}")
                if any("denuvo" in p.lower() for p in prots):
                    gt75_mb = item.get("high_entropy_gt75_mb", 0.0)
                    item["beginner_note"] = (
                        f"[DIE: {', '.join(prots[:2])} | >=7.5 bit/byte blocks: {gt75_mb} MB] "
                        + item.get("beginner_note", "")
                    )

    emit_prog(96.0, "LEDGER_AGG", "CORRELATING PROOF LEDGER & VUNE SUMMARY...", force=True)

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
        if item.get("extension") in PE_SCAN_EXTENSIONS and not item.get("signed"):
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
    if cancelled:
        overall_verdict = "CANCELLED // PARTIAL DIRECTORY TRIAGE RESULTS"
        beginner_summary = f"Directory triage cancelled early by operator ({len(results)} files processed)."
    elif tier_counts["CRITICAL"] > 0:
        overall_verdict = "CRITICAL // VERIFIED MALICIOUS PROOF DETECTED"
        beginner_summary = (
            f"VERIFIED {tier_counts['CRITICAL']} CRITICAL file(s) with concrete proof (hostile commands, stealer targets, "
            "or verified IAT/RWX injection). Inspect only inside an isolated VM/Sandbox."
        )
    elif tier_counts["HIGH"] > 0:
        overall_verdict = "HIGH RISK // TAMPERED SIGNATURE, RWX EXPLOIT SURFACE OR SIDELOAD"
        beginner_summary = (
            f"Detected {tier_counts['HIGH']} HIGH-risk file(s) (tampered signature, .sys driver, or injection hooks); "
            f"{len(unsigned_no_proof)} unsigned binary/binaries showed no verified malicious payload."
        )
    elif tier_counts["DRM_OR_PACKED"] > 0 or tier_counts["REVIEW"] > 0:
        overall_verdict = "CAUTION // UNSIGNED APPS (NO MALICIOUS PROOF), PROXY DLL OR DRM PACKING"
        beginner_summary = (
            f"No CRITICAL malware proofs detected. Observed {len(unsigned_no_proof)} unsigned binary/binaries without hostile proof "
            f"and {total_vunes_found} compiler/hardening VUNE notes across scanned targets."
        )
    else:
        overall_verdict = "CLEAN // NO VERIFIED MALICIOUS INDICATORS IN FOLDER"
        beginner_summary = (
            f"All {len(results)} scanned files passed validation without verified malware/ransomware proofs "
            f"({total_vunes_found} compiler/hardening VUNE notes recorded)."
        )

    elapsed_s = round(time.perf_counter() - t_start, 3)
    status_label = "CANCELLED" if cancelled else "COMPLETE"
    emit_prog(
        100.0,
        status_label,
        f"FOLDER AUDIT {status_label} // {len(results)} items in {elapsed_s}s, CRITICAL={tier_counts['CRITICAL']}",
        force=True,
    )

    return {
        "folder_path": abs_root,
        "scan_timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        "elapsed_seconds": elapsed_s,
        "cancelled": cancelled,
        "deep_die_enabled": bool(deep_die),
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
            "non_mz_skipped": non_mz_skipped,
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

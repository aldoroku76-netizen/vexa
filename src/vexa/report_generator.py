import html
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from vexa.win_forensics import classify_startup_and_defender_entries, sanitize_username_paths


def _extract_pesieve_metrics(pesieve_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Normalize PE-sieve summary counters and preserve incomplete/timeout/access-denied status accurately."""
    if not isinstance(pesieve_data, dict) or not pesieve_data:
        return {}
    status = str(pesieve_data.get("status", "unknown"))
    scan_profile = str(pesieve_data.get("scan_profile", "-"))
    message = str(pesieve_data.get("message", ""))
    duration_s = pesieve_data.get("scan_duration_seconds")
    timeout_lim = pesieve_data.get("timeout_limit_seconds")
    try:
        from vexa.sec_auditor_core import BinarySecurityAuditor

        failure_class = BinarySecurityAuditor.classify_pesieve_result(pesieve_data)
    except Exception:
        failure_class = str(pesieve_data.get("failure_classification") or status)

    rep = pesieve_data.get("report", {})
    if not isinstance(rep, dict):
        rep = {}
    sr = rep.get("scan_report", rep) if rep else {}
    scanned = sr.get("scanned", {}) if isinstance(sr, dict) else {}
    mod = scanned.get("modified", {}) if isinstance(scanned, dict) else {}
    has_data = bool(isinstance(scanned, dict) and ("total" in scanned or "modified" in scanned))

    total_scanned = int(scanned.get("total", 0) or 0) if has_data else 0
    modified_total = int(mod.get("total", 0) or 0) if has_data else 0

    if status == "access_denied" or "Access Denied" in failure_class:
        summary_badge = failure_class
    elif status in ("timeout", "error", "missing_binary") and not has_data:
        summary_badge = f"{status.upper()} ({failure_class})"
    elif status == "ok_partial_timeout":
        summary_badge = f"PARTIAL {modified_total}/{total_scanned} modified ({failure_class})"
    else:
        summary_badge = f"{modified_total}/{total_scanned} modified ({failure_class})"

    return {
        "status": status,
        "failure_classification": failure_class,
        "scan_duration_seconds": duration_s,
        "timeout_limit_seconds": timeout_lim,
        "scan_profile": scan_profile,
        "message": message,
        "has_report_data": has_data,
        "summary_badge": summary_badge,
        "pid": sr.get("pid", "-") if isinstance(sr, dict) else "-",
        "main_image_path": sr.get("main_image_path", "-") if isinstance(sr, dict) else "-",
        "total_scanned": total_scanned,
        "modified_total": modified_total,
        "patched": int(mod.get("patched", 0) or 0) if has_data else 0,
        "iat_hooked": int(mod.get("iat_hooked", 0) or 0) if has_data else 0,
        "replaced": int(mod.get("replaced", 0) or 0) if has_data else 0,
        "implanted_pe": int(mod.get("implanted_pe", 0) or 0) if has_data else 0,
        "implanted_shc": int(mod.get("implanted_shc", 0) or 0) if has_data else 0,
    }


def _format_sig_cell(
    sig_status: Optional[str],
    signed_flag: Optional[bool],
    tampered_flag: Optional[bool],
) -> str:
    """Format concise Authenticode verification state without treating corrupt bytes as VALID."""
    st = str(sig_status or "").strip()
    if tampered_flag or st == "HASH_MISMATCH_OR_CORRUPT":
        return "TAMPERED"
    if st in ("VALID", "VALID_CATALOG"):
        return "VALID"
    if st in ("UNTRUSTED_OR_SELF_SIGNED", "EXPIRED", "REVOKED", "INVALID_SIGNATURE"):
        return st.split("_")[0]
    if st == "UNSIGNED":
        return "NO"
    if signed_flag:
        return "VALID"
    return "NO"


def _get_research_continuity(
    single_report: Optional[Dict[str, Any]],
    folder_report: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build research continuity payload cleanly via BinarySecurityAuditor helper."""
    try:
        from vexa.sec_auditor_core import BinarySecurityAuditor
        return BinarySecurityAuditor.build_research_continuity_summary(single_report, folder_report)
    except Exception:
        return {}


def _get_snapshot_and_attribution(
    single_report: Optional[Dict[str, Any]],
    folder_report: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build Binary & Directory Snapshot Table and Three-Way Heuristic Attribution cleanly."""
    try:
        from vexa.sec_auditor_core import BinarySecurityAuditor

        s_rep = single_report or {}
        snap = BinarySecurityAuditor.build_binary_snapshot_table(s_rep, folder_report)
        attr = BinarySecurityAuditor.build_three_way_attribution(
            s_rep.get("static"),
            s_rep.get("headers"),
            pesieve_data=s_rep.get("pesieve"),
            system_data=s_rep.get("system_audit"),
            folder_report=folder_report,
            string_iocs=s_rep.get("string_iocs"),
        )
        return snap, attr
    except Exception:
        return {}, {}


def format_die_summary(die_scan: Optional[Dict[str, Any]]) -> str:
    """Extract concise human-readable compiler/packer detections from diec JSON."""
    if not isinstance(die_scan, dict) or not die_scan:
        return "Not scanned"
    if die_scan.get("status") in ("missing_binary", "error", "timeout"):
        return f"{die_scan['status'].upper()}: {die_scan.get('message', '-')}"
    if "detects" in die_scan:
        hits = [
            val.get("string", "")
            for det in die_scan.get("detects", [])
            for val in det.get("values", [])
            if val.get("string")
        ]
        return ", ".join(hits[:5]) if hits else "No packer/protector hit"
    raw = str(die_scan.get("raw", "")).strip()
    return raw[:100] if raw else "Parsed"


def _fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def _tier_label(tier: str) -> str:
    mapping = {
        "CRITICAL": "CRITICAL (MALWARE / RANSOMWARE INDICATOR)",
        "HIGH": "HIGH RISK (SUSPICIOUS LOADER / IOC)",
        "DRM_OR_PACKED": "DRM / PACKER (GAME PROTECTION PATTERN)",
        "REVIEW": "CAUTION / REVIEW (UNSIGNED OR PROXY DLL)",
        "CLEAN": "CLEAN / LOW RISK",
    }
    return mapping.get(tier, tier)


def _md_cell(val: Any) -> str:
    return str(val if val is not None else "-").replace("|", "/").replace("\r", " ").replace("\n", " ")


def _append_pebear_markdown(
    lines: List[str],
    peb: Optional[Dict[str, Any]],
    heading_prefix: str = "### PE-bear Structural & Signature Dossier",
) -> None:
    """Append complete PE-bear style structural breakdown (Headers, DataDirs, Sections, IAT/EAT, Debug, Security, Disasm)."""
    if not isinstance(peb, dict) or not peb.get("general"):
        return
    gen = peb.get("general", {})
    rich = peb.get("rich_header", {})
    sec_rows = peb.get("section_headers", [])
    ddirs = peb.get("data_directories", [])
    imps = peb.get("imports", {})
    exps = peb.get("exports", {})
    dbg = peb.get("debug_and_tls", {})
    sec_tab = peb.get("security_tab", {})
    dis = peb.get("disasm_at_ep", {})
    sigs = gen.get("sig_txt_matches") or []

    lines.extend([
        f"{heading_prefix} (`{_md_cell(gen.get('file_name', '-'))}`)",
        f"- **Image Layout Mode**: `{gen.get('layout_mode', '-')}` | **Magic**: `{gen.get('magic', '-')}` | **Arch**: `{gen.get('machine_name', '-')}` (`{gen.get('machine', '-')}`)",
        f"- **Subsystem**: `{gen.get('subsystem', '-')}` | **ImageBase**: `{gen.get('image_base', '-')}` | **SizeOfImage**: `{int(gen.get('size_of_image', 0) or 0):,} B` | **SizeOfHeaders**: `{int(gen.get('size_of_headers', 0) or 0):,} B`",
        f"- **EntryPoint (EP)**: RVA `{gen.get('entry_point_rva', '-')}` | File/Dump Offset `{gen.get('entry_point_raw_offset', '-')}` | Section `{gen.get('entry_point_section', '-')}`",
        f"- **Alignment & Checksum**: SectionAlign=`{gen.get('section_alignment', '-')}` | FileAlign=`{gen.get('file_alignment', '-')}` | PE Header CheckSum=`{gen.get('checksum_header', '-')}` | e_lfanew=`{gen.get('e_lfanew', '-')}`",
        f"- **Timestamp (UTC)**: `{gen.get('timestamp_utc', '-')}` (`{gen.get('timestamp_hex', '-')}`) | **Sections Count**: `{gen.get('number_of_sections', 0)}`",
        f"- **File Characteristics (`{gen.get('file_characteristics_hex', '-')}`)**: `{', '.join(gen.get('file_characteristics_flags') or []) or 'None'}`",
        f"- **DllCharacteristics (`{gen.get('dll_characteristics_hex', '-')}`)**: `{', '.join(gen.get('dll_characteristics_flags') or []) or 'None'}`",
        f"- **PE-bear `SIG.txt` EntryPoint Signatures**: `{', '.join(sigs) if sigs else 'No SIG.txt signature match @ EP'}`",
    ])

    if rich.get("present"):
        sample_rich = ", ".join(
            f"prod={r.get('prod_id')}:b{r.get('build')}x{r.get('count')}"
            for r in (rich.get("entries") or [])[:6]
        )
        lines.append(f"- **Rich Header**: `{rich.get('entry_count', 0)} toolchain entries` ({sample_rich})")
    else:
        lines.append("- **Rich Header**: `Absent / Stripped`")
    lines.append("")

    nonzero_dirs = [d for d in ddirs if int(d.get("size", 0) or 0) > 0 or str(d.get("rva", d.get("va", "0x0"))) != "0x0"]
    if nonzero_dirs:
        lines.extend([
            "**PE-bear Optional Header -> Data Directories (Non-Zero):**",
            "",
            "| Idx | Directory | VirtualAddress | Size (B) | Mapped Section |",
            "| :---: | :--- | :--- | ---: | :--- |",
        ])
        for d in nonzero_dirs:
            d_rva = d.get("rva", d.get("va", "0x0"))
            lines.append(
                f"| {d.get('index', '-')} | `{_md_cell(d.get('name', '-'))}` | `{d_rva}` | "
                f"{int(d.get('size', 0) or 0):,} | `{_md_cell(d.get('section', '-'))}` |"
            )
        lines.append("")

    if sec_rows:
        lines.extend([
            "**PE-bear Section Hdrs Tab (Disk vs Virtual Layout & Perms):**",
            "",
            "| # | Section | Raw Addr | Raw Size | Virt Addr | Virt Size | V/R Delta | Perms | Entropy | Anomalies |",
            "| :---: | :--- | :--- | ---: | :--- | ---: | ---: | :---: | :---: | :--- |",
        ])
        for sr in sec_rows:
            anoms = ", ".join(sr.get("anomalies") or ["NORMAL"])
            lines.append(
                f"| {sr.get('index', '-')} | `{_md_cell(sr.get('name', '-'))}` | `{sr.get('raw_addr', '-')}` | "
                f"{int(sr.get('raw_size', 0) or 0):,} | `{sr.get('virtual_addr', '-')}` | {int(sr.get('virtual_size', 0) or 0):,} | "
                f"{int(sr.get('vr_delta', 0) or 0):+,} | `{sr.get('perms', '-')}` | {sr.get('entropy', '-')} | `{_md_cell(anoms)}` |"
            )
        lines.append("")

    lines.append(
        f"**PE-bear Imports (IAT) Tab**: `{imps.get('dll_count', 0)}` DLL | `{imps.get('total_apis', 0)}` API | "
        f"Non-OS Libraries (`{len(imps.get('non_system_dlls') or [])}`): `{', '.join((imps.get('non_system_dlls') or [])[:12]) or 'None'}`"
    )
    if imps.get("delay_import_dlls"):
        lines.append(f"- **Delay-Loaded DLLs**: `{', '.join(imps['delay_import_dlls'][:15])}`")
    if imps.get("bound_import_dlls"):
        lines.append(f"- **Bound Import DLLs**: `{', '.join(imps['bound_import_dlls'][:15])}`")
    per_dll = imps.get("per_dll") or []
    if per_dll:
        lines.extend([
            "",
            "| DLL | Origin | API Count | Sample Imported Functions |",
            "| :--- | :---: | ---: | :--- |",
        ])
        for item in per_dll[:25]:
            origin = "OS_DLL" if item.get("is_system_dll") else "NON_OS / 3RD_PARTY"
            apis = ", ".join(item.get("sample_apis") or [])
            lines.append(
                f"| `{_md_cell(item.get('dll', '-'))}` | `{origin}` | {int(item.get('api_count', 0) or 0)} | `{_md_cell(apis[:140])}` |"
            )
        lines.append("")

    if exps.get("present"):
        sym_preview = ", ".join(
            f"{s.get('name', '-')}@{s.get('rva', '-')}" for s in (exps.get("symbols") or [])[:15]
        ) or "None"
        lines.append(
            f"**PE-bear Exports (EAT) Tab**: Module=`{exps.get('dll_name') or '-'}` | "
            f"Functions=`{exps.get('total_functions', 0)}` (Names=`{exps.get('total_names', 0)}`) | "
            f"Sample: `{_md_cell(sym_preview)}`"
        )
        lines.append("")

    pdb_list = dbg.get("pdb_paths") or []
    tls_list = dbg.get("tls_callbacks") or []
    if pdb_list or dbg.get("debug_types") or tls_list:
        lines.append(
            f"**PE-bear Debug & TLS Directories**: DebugTypes=`{dbg.get('debug_types') or ['None']}` | "
            f"CodeView PDB=`{pdb_list or ['None']}` | TLS Callbacks=`{tls_list or ['None']}`"
        )
        lines.append("")

    lines.append(
        f"**PE-bear Security Tab Audit**: CertTableOffset=`{sec_tab.get('cert_table_offset', '0x0')}` | "
        f"CertSize=`{int(sec_tab.get('cert_table_size', 0) or 0):,} B` | Status=`{sec_tab.get('status', '-')}` | "
        f"Signer=`{sec_tab.get('signer_subject', 'None')}` | Conclusion: {sec_tab.get('conclusion', '-')}"
    )
    lines.append("")

    insns = dis.get("instructions") or []
    if insns:
        lines.append(f"**PE-bear Disasm @ EntryPoint (Capstone `{dis.get('engine', 'capstone')}`, EP `{gen.get('entry_point_rva', '-')}`):**")
        lines.append("```asm")
        for ins in insns:
            lines.append(str(ins.get("text", "")))
        lines.append("```")
        lines.append("")

    checklist = peb.get("researcher_checklist") or []
    if checklist:
        lines.append("**Checklist Verifikasi Silang di PE-bear GUI:**")
        for chk in checklist:
            lines.append(f"- {chk}")
        lines.append("")


def _append_dump_artifacts_markdown(lines: List[str], da: Optional[Dict[str, Any]]) -> None:
    """Append PE-sieve dumped modules, .tag API detour hooks, and virtual-dumped primary PE-bear dossier."""
    if not isinstance(da, dict) or not da.get("present"):
        return
    lines.extend([
        "### Korelasi Dump PE-sieve & File `.tag` (Detour / Inline Hooks & Dumped Images)",
        f"- **Dump Directory**: `{da.get('dump_dir', '-')}` | **Target PID**: `{da.get('pid', '-')}`",
        f"- **Dumped PE Images**: `{da.get('dumped_pe_count', 0)}` | **Dumped Shellcode Blobs**: `{da.get('dumped_shellcode_count', 0)}` | **Modules with Named `.tag` API Hooks**: `{len(da.get('hooked_modules_with_api_tags') or [])}`",
        "",
    ])

    all_dumps = (da.get("dumped_modules") or []) + (da.get("dumped_shellcode") or [])
    if all_dumps:
        lines.extend([
            "| Module Base | Size (Hex) | Dump File | Bytes on Disk | Mode | `.tag` Summary |",
            "| :--- | :--- | :--- | ---: | :---: | :--- |",
        ])
        for rec in all_dumps[:25]:
            t = rec.get("tags") or {}
            t_str = (
                f"{t.get('total_records', 0)} recs ({t.get('named_hook_count', 0)} API hooks, {t.get('raw_code_patches', 0)} code patches)"
                if t else "-"
            )
            lines.append(
                f"| `{rec.get('module_base', '-')}` | `{rec.get('module_size_hex', '-')}` | `{_md_cell(rec.get('dump_file', '-'))}` | "
                f"{int(rec.get('file_size_bytes', 0) or 0):,} | `{rec.get('dump_mode', '-')}` | `{_md_cell(t_str)}` |"
            )
        lines.append("")

    hooked = da.get("hooked_modules_with_api_tags") or []
    if hooked:
        lines.extend([
            "**Rincian Named API Detour Hooks dari File `.tag` (Anti-Cheat / Crack Emulator / Bypass Telemetry):**",
            "",
            "| Module Dump | Category Breakdown | RVA | Hooked API -> Target VA | Size | Classification |",
            "| :--- | :--- | :--- | :--- | :---: | :--- |",
        ])
        for mod in hooked:
            cats = ", ".join(f"{k}:{v}" for k, v in (mod.get("hook_categories") or {}).items())
            for hk in (mod.get("named_hooks") or [])[:15]:
                lines.append(
                    f"| `{_md_cell(mod.get('dump_file', '-'))}` | `{_md_cell(cats)}` | `{hk.get('rva', '-')}` | "
                    f"`{_md_cell(hk.get('api', '-'))} -> {hk.get('target', '-')}` | `{hk.get('size', '-')}` | `{_md_cell(hk.get('category', '-'))}` |"
                )
        lines.append("")

    if da.get("dumped_main_pe_bear"):
        _append_pebear_markdown(
            lines,
            da["dumped_main_pe_bear"],
            heading_prefix="#### PE-bear Structural Dossier on Runtime-Dumped Primary PE",
        )


def _render_pebear_html(peb: Optional[Dict[str, Any]], title: str = "PE-bear Structural &amp; Signature Dossier") -> str:
    """Render an XSS-safe HTML card section for a PE-bear Structural Dossier."""
    if not isinstance(peb, dict) or not peb.get("general"):
        return ""
    esc = html.escape
    gen = peb.get("general", {})
    rich = peb.get("rich_header", {})
    sec_rows = peb.get("section_headers", [])
    ddirs = [d for d in peb.get("data_directories", []) if int(d.get("size", 0) or 0) > 0 or str(d.get("rva", d.get("va", "0x0"))) != "0x0"]
    imps = peb.get("imports", {})
    exps = peb.get("exports", {})
    dbg = peb.get("debug_and_tls", {})
    sec_tab = peb.get("security_tab", {})
    dis = peb.get("disasm_at_ep", {})

    sec_tr = "".join(
        f"<tr><td>{sr.get('index', '-')}</td><td><code>{esc(str(sr.get('name', '-')))}</code></td>"
        f"<td><code>{esc(str(sr.get('raw_addr', '-')))}</code></td><td>{int(sr.get('raw_size', 0) or 0):,}</td>"
        f"<td><code>{esc(str(sr.get('virtual_addr', '-')))}</code></td><td>{int(sr.get('virtual_size', 0) or 0):,}</td>"
        f"<td>{int(sr.get('vr_delta', 0) or 0):+,}</td><td><code>{esc(str(sr.get('perms', '-')))}</code></td>"
        f"<td>{esc(str(sr.get('entropy', '-')))}</td><td><code>{esc(', '.join(sr.get('anomalies') or ['NORMAL']))}</code></td></tr>"
        for sr in sec_rows
    )
    dd_tr = "".join(
        f"<tr><td>{d.get('index', '-')}</td><td><code>{esc(str(d.get('name', '-')))}</code></td>"
        f"<td><code>{esc(str(d.get('rva', d.get('va', '0x0'))))}</code></td><td>{int(d.get('size', 0) or 0):,}</td>"
        f"<td><code>{esc(str(d.get('section', '-')))}</code></td></tr>"
        for d in ddirs
    )
    imp_tr = "".join(
        f"<tr><td><code>{esc(str(item.get('dll', '-')))}</code></td>"
        f"<td><code>{'OS_DLL' if item.get('is_system_dll') else 'NON_OS'}</code></td>"
        f"<td>{int(item.get('api_count', 0) or 0)}</td>"
        f"<td><code>{esc(', '.join(item.get('sample_apis') or [])[:150])}</code></td></tr>"
        for item in (imps.get("per_dll") or [])[:25]
    )
    ins_txt = "\n".join(esc(str(ins.get("text", ""))) for ins in (dis.get("instructions") or []))
    chk_li = "".join(f"<li>{esc(str(c))}</li>" for c in (peb.get("researcher_checklist") or []))
    sigs_txt = ", ".join(gen.get("sig_txt_matches") or []) or "None"
    rich_txt = f"{rich.get('entry_count', 0)} entries" if rich.get("present") else "Absent"
    exp_preview = ", ".join(f"{s.get('name', '-')}@{s.get('rva', '-')}" for s in (exps.get("symbols") or [])[:12]) or "None"

    return f"""
    <div class="subcard" style="margin-top:12px;">
      <h4>{esc(title)} // <code>{esc(str(gen.get('file_name', '-')))}</code> [{esc(str(gen.get('layout_mode', '-')))}]</h4>
      <div class="stats-bar">
        <span>MAGIC: <b>{esc(str(gen.get('magic', '-')))}</b></span>
        <span>ARCH: <b>{esc(str(gen.get('machine_name', '-')))}</b></span>
        <span>SUBSYS: <b>{esc(str(gen.get('subsystem', '-')))}</b></span>
        <span>EP: <code>{esc(str(gen.get('entry_point_rva', '-')))}</code> ({esc(str(gen.get('entry_point_section', '-')))} @ <code>{esc(str(gen.get('entry_point_raw_offset', '-')))}</code>)</span>
        <span>IMAGEBASE: <code>{esc(str(gen.get('image_base', '-')))}</code></span>
        <span>SIZEOFIMAGE: <b>{int(gen.get('size_of_image', 0) or 0):,} B</b></span>
        <span>RICH: <b>{esc(rich_txt)}</b></span>
        <span>SIG.TXT: <code>{esc(sigs_txt)}</code></span>
      </div>
      <ul>
        <li><b>Characteristics (<code>{esc(str(gen.get('file_characteristics_hex', '-')))}</code>)</b>: <code>{esc(', '.join(gen.get('file_characteristics_flags') or []) or 'None')}</code></li>
        <li><b>DllCharacteristics (<code>{esc(str(gen.get('dll_characteristics_hex', '-')))}</code>)</b>: <code>{esc(', '.join(gen.get('dll_characteristics_flags') or []) or 'None')}</code></li>
        <li><b>Security Tab</b>: Offset=<code>{esc(str(sec_tab.get('cert_table_offset', '0x0')))}</code> | Size=<b>{int(sec_tab.get('cert_table_size', 0) or 0):,} B</b> | {esc(str(sec_tab.get('conclusion', '-')))}</li>
        <li><b>Non-OS Imported DLLs ({len(imps.get('non_system_dlls') or [])}/{imps.get('dll_count', 0)} total, {imps.get('total_apis', 0)} API)</b>: <code>{esc(', '.join((imps.get('non_system_dlls') or [])[:14]) or 'None')}</code></li>
        {f"<li><b>Exports (EAT)</b>: <code>{esc(str(exps.get('dll_name') or '-'))}</code> ({exps.get('total_functions', 0)} fns) - <code>{esc(exp_preview)}</code></li>" if exps.get("present") else ""}
        {f"<li><b>Debug CodeView / TLS</b>: PDB=<code>{esc(str(dbg.get('pdb_paths') or ['None']))}</code> | TLS=<code>{esc(str(dbg.get('tls_callbacks') or ['None']))}</code></li>" if (dbg.get("pdb_paths") or dbg.get("tls_callbacks")) else ""}
      </ul>
      {f"<div class='table-wrap' style='margin-top:8px;'><table><thead><tr><th>IDX</th><th>DATA DIR</th><th>RVA</th><th>SIZE</th><th>SECTION</th></tr></thead><tbody>{dd_tr}</tbody></table></div>" if dd_tr else ""}
      {f"<div class='table-wrap' style='margin-top:8px;'><table><thead><tr><th>#</th><th>SECTION</th><th>RAW ADDR</th><th>RAW SIZE</th><th>VA</th><th>VSIZE</th><th>V/R DELTA</th><th>PERMS</th><th>ENTROPY</th><th>ANOMALIES</th></tr></thead><tbody>{sec_tr}</tbody></table></div>" if sec_tr else ""}
      {f"<div class='table-wrap' style='margin-top:8px;'><table><thead><tr><th>DLL</th><th>ORIGIN</th><th>APIs</th><th>SAMPLE IMPORTED SYMBOLS</th></tr></thead><tbody>{imp_tr}</tbody></table></div>" if imp_tr else ""}
      {f"<h5>Disasm @ EntryPoint (Capstone <code>{esc(str(dis.get('engine', 'capstone')))}</code>)</h5><pre style='background:#09090B;border:1px solid #27272A;padding:10px;overflow-x:auto;font-size:11px;'>{ins_txt}</pre>" if ins_txt else ""}
      {f"<h5>PE-bear GUI Cross-Check Checklist</h5><ul class='mini-ul'>{chk_li}</ul>" if chk_li else ""}
    </div>
    """


def _render_dump_artifacts_html(da: Optional[Dict[str, Any]]) -> str:
    """Render PE-sieve dumped modules, .tag API detour hooks, and dumped main PE dossier in HTML."""
    if not isinstance(da, dict) or not da.get("present"):
        return ""
    esc = html.escape
    all_dumps = (da.get("dumped_modules") or []) + (da.get("dumped_shellcode") or [])
    dump_tr = "".join(
        f"<tr><td><code>{esc(str(r.get('module_base', '-')))}</code></td>"
        f"<td><code>{esc(str(r.get('module_size_hex', '-')))}</code></td>"
        f"<td><code>{esc(str(r.get('dump_file', '-')))}</code></td>"
        f"<td>{int(r.get('file_size_bytes', 0) or 0):,}</td>"
        f"<td><code>{esc(str(r.get('dump_mode', '-')))}</code></td></tr>"
        for r in all_dumps[:25]
    )
    hook_tr_list: List[str] = []
    for mod in (da.get("hooked_modules_with_api_tags") or []):
        cats = ", ".join(f"{k}:{v}" for k, v in (mod.get("hook_categories") or {}).items())
        for hk in (mod.get("named_hooks") or [])[:15]:
            hook_tr_list.append(
                f"<tr><td><code>{esc(str(mod.get('dump_file', '-')))}</code></td>"
                f"<td><code>{esc(cats)}</code></td>"
                f"<td><code>{esc(str(hk.get('rva', '-')))}</code></td>"
                f"<td><code>{esc(str(hk.get('api', '-')))} -&gt; {esc(str(hk.get('target', '-')))}</code></td>"
                f"<td><code>{esc(str(hk.get('category', '-')))}</code></td></tr>"
            )
    main_peb_html = _render_pebear_html(
        da.get("dumped_main_pe_bear"),
        title="PE-bear Dossier: Runtime-Dumped Primary PE Image",
    )
    return f"""
    <div class="subcard" style="margin-top:12px;">
      <h4>PE-sieve Runtime Dump &amp; <code>.tag</code> Detour Hook Correlation (PID {esc(str(da.get('pid', '-')))})</h4>
      <div class="stats-bar">
        <span>DUMP DIR: <code>{esc(str(da.get('dump_dir', '-')))}</code></span>
        <span>DUMPED PE: <b>{da.get('dumped_pe_count', 0)}</b></span>
        <span>SHELLCODE: <b>{da.get('dumped_shellcode_count', 0)}</b></span>
        <span>HOOKED .TAG MODULES: <b>{len(da.get('hooked_modules_with_api_tags') or [])}</b></span>
      </div>
      {f"<div class='table-wrap'><table><thead><tr><th>BASE</th><th>SIZE</th><th>DUMP FILE</th><th>DISK BYTES</th><th>MODE</th></tr></thead><tbody>{dump_tr}</tbody></table></div>" if dump_tr else ""}
      {f"<div class='table-wrap' style='margin-top:8px;'><table><thead><tr><th>MODULE</th><th>HOOK CATEGORIES</th><th>RVA</th><th>HOOKED API -&gt; TARGET</th><th>CLASSIFICATION</th></tr></thead><tbody>{''.join(hook_tr_list)}</tbody></table></div>" if hook_tr_list else ""}
      {main_peb_html}
    </div>
    """


def _derive_overall_banner(
    single_report: Optional[Dict[str, Any]],
    folder_report: Optional[Dict[str, Any]],
) -> Tuple[str, str, str]:
    """Return (tier_key, headline, beginner_plain_answer)."""
    if folder_report and folder_report.get("files"):
        counts = folder_report.get("stats", {}).get("tier_counts", {})
        if counts.get("CRITICAL", 0) > 0:
            return ("CRITICAL", folder_report.get("overall_verdict", "CRITICAL"), folder_report.get("beginner_summary", ""))
        if counts.get("HIGH", 0) > 0:
            return ("HIGH", folder_report.get("overall_verdict", "HIGH RISK"), folder_report.get("beginner_summary", ""))
        if counts.get("DRM_OR_PACKED", 0) > 0 or counts.get("REVIEW", 0) > 0:
            return ("REVIEW", folder_report.get("overall_verdict", "CAUTION"), folder_report.get("beginner_summary", ""))
        return ("CLEAN", folder_report.get("overall_verdict", "CLEAN"), folder_report.get("beginner_summary", ""))

    if single_report:
        drm = single_report.get("drm_vs_malware", {})
        if drm:
            mal_score = int(drm.get("malware_risk_score", 0) or 0)
            drm_score = int(drm.get("drm_confidence_score", 0) or 0)
            summary = drm.get("plain_summary", "Lihat detail indikator teknis di bawah.")
            if mal_score >= 60:
                return ("CRITICAL", "CRITICAL // HIGH MALWARE RISK", summary)
            if mal_score >= 30:
                return ("HIGH", "HIGH RISK // ELEVATED ANOMALIES", summary)
            if drm_score >= 40:
                return ("DRM_OR_PACKED", "DRM / PACKER PROTECTED BINARY", summary)
            return ("CLEAN", "CLEAN // LOW ANOMALY BINARY", summary)
        ps_m = _extract_pesieve_metrics(single_report.get("pesieve"))
        if ps_m and ps_m.get("has_report_data"):
            mod_tot = int(ps_m.get("modified_total", 0) or 0)
            imp_cnt = int(ps_m.get("implanted_pe", 0) or 0) + int(ps_m.get("implanted_shc", 0) or 0)
            tier = "CRITICAL" if imp_cnt > 0 else ("HIGH" if mod_tot > 0 else "CLEAN")
            msg = (
                f"PE-sieve dump PID {ps_m.get('pid', '-')}: {mod_tot}/{ps_m.get('total_scanned', 0)} modul termodifikasi "
                f"(Patched={ps_m.get('patched', 0)}, IAT={ps_m.get('iat_hooked', 0)}, ImplantPE={ps_m.get('implanted_pe', 0)}, "
                f"Shellcode={ps_m.get('implanted_shc', 0)})."
            )
            return (tier, f"RUNTIME DUMP AUDIT // {os.path.basename(str(ps_m.get('main_image_path', '-')))}", msg)
        return ("CLEAN", "PE-BEAR & TELEMETRY DOSSIER READY", "Lihat detail inspeksi struktur PE-bear dan telemetri di bawah.")

    return ("CLEAN", "NO AUDIT TELEMETRY LOADED", "Jalankan Folder Audit atau Single PE Full Audit terlebih dahulu.")


def generate_markdown_report(
    single_report: Optional[Dict[str, Any]] = None,
    folder_report: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate comprehensive, structured Markdown forensic documentation for beginners and professionals."""
    single_report = sanitize_username_paths(single_report or {})
    folder_report = sanitize_username_paths(folder_report or {})
    now_utc = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    tier_key, headline, plain_answer = _derive_overall_banner(single_report, folder_report)
    snapshot, three_way = _get_snapshot_and_attribution(single_report, folder_report)

    lines: List[str] = [
        "# VEXA // Laporan Forensik & Triage Keamanan Game / Binary",
        "",
        f"- **Generated (UTC)**: `{now_utc}`",
        f"- **Overall Classification**: `{tier_key}` - **{headline}**",
    ]
    if folder_report.get("folder_path"):
        lines.append(f"- **Target Folder**: `{folder_report['folder_path']}`")
    if single_report.get("static", {}).get("file_path"):
        lines.append(f"- **Focused PE Binary**: `{single_report['static']['file_path']}`")

    if snapshot:
        proxy_str = ", ".join(snapshot.get("detected_proxy_dlls") or []) or "None"
        lines.extend([
            "",
            "---",
            "",
            "## Binary & Directory Snapshot Table (IEEE Research Summary)",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| **Target Game / Folder** | `{_md_cell(snapshot.get('target_game_or_folder', '-'))}` |",
            f"| **Focused EXE Size** | `{int(snapshot.get('focused_exe_size_bytes', 0) or 0):,} B` (`{snapshot.get('focused_exe_size_mb', 0.0)} MB`) |",
            f"| **Compile Timestamp (UTC)** | `{_md_cell(snapshot.get('compile_timestamp_utc', '-'))}` |",
            f"| **Authenticode Signer & Status** | `{_md_cell(snapshot.get('authenticode_status', '-'))}` (`{_md_cell(snapshot.get('authenticode_signer', 'None'))}`) |",
            f"| **Overall Entropy** | `{snapshot.get('overall_entropy', 0.0)} / 8.0` |",
            f"| **RWX Section Count & Total Size** | `{snapshot.get('rwx_section_count', 0)}` section(s) / `{int(snapshot.get('rwx_section_total_bytes', 0) or 0):,} B` (`{snapshot.get('rwx_section_total_mb', 0.0)} MB`) |",
            f"| **Exploit Mitigations** | `{_md_cell(snapshot.get('exploit_mitigations_summary', '-'))}` |",
            f"| **Total PEs vs. Unsigned PEs** | `{snapshot.get('total_pes_scanned', 0)}` total / `{snapshot.get('unsigned_pes_count', 0)}` unsigned |",
            f"| **Detected Proxy DLLs** | `{_md_cell(proxy_str)}` |",
        ])

    if three_way:
        cat_drm = three_way.get("commercial_anti_tamper_traits") or {}
        cat_crack = three_way.get("crack_bypass_regressions") or {}
        cat_mal = three_way.get("true_malware_iocs") or {}
        lines.extend([
            "",
            "## Three-Way Heuristic Attribution Breakdown",
            f"- **Dominant Attribution**: `{three_way.get('dominant_attribution', '-')}`",
            f"- **1. Commercial Anti-Tamper Traits (`{cat_drm.get('count', 0)}` hits)**:",
        ])
        for item in cat_drm.get("items") or []:
            lines.append(f"  - {item}")
        lines.append(f"- **2. Crack / Bypass Security Regressions (`{cat_crack.get('count', 0)}` hits)**:")
        for item in cat_crack.get("items") or []:
            lines.append(f"  - {item}")
        lines.append(f"- **3. True Malware / Host Compromise IOCs (`{cat_mal.get('count', 0)}` hits)**:")
        for item in cat_mal.get("items") or []:
            lines.append(f"  - {item}")

    lines.extend(["", "---", "", "## 1. Ringkasan Eksekutif & Penjelasan Pemula (Beginner Guide)", ""])
    lines.append(f"> **Kesimpulan Cepat ({tier_key}):** {plain_answer}")
    lines.append("")
    lines.extend([
        "### Cara Membedakan Crack/DRM Game Normal vs Virus/Ransomware",
        "- **Crack / Emulator Game Biasa**: Umumnya berupa proxy DLL (`steam_api64.dll`, `OnlineFix64.dll`, `version.dll`) atau executable tanpa tanda tangan digital dengan entropi tinggi (>7.2) akibat packer/obfuscator, namun **tidak** menghapus Shadow Copy, **tidak** menyuntikkan kode ke proses sistem (`explorer.exe`/`svchost.exe`), dan **tidak** mematikan Windows Defender.",
        "- **DRM Komersial (mis. Denuvo / VMProtect)**: Menunjukkan section virtualisasi raksasa (`>50 MB`, entropi `>7.2`) dan `TLS Callback` atau anti-debug, tanpa API pencuri browser/kredensial maupun modifikasi Registry Defender.",
        "- **Indikator Malware / Infostealer / Ransomware Nyata**: Section `RWX` + API `Process_Injection` (`VirtualAllocEx`/`WriteProcessMemory`), atau API `Ransomware_Crypto_File` (`CryptEncrypt`/`DeleteShadowCopies`), atau API `Credential_Phishing_Network` (`CryptUnprotectData`/`URLDownloadToFileW`), atau script tersembunyi (`powershell -enc`, `Add-MpPreference -ExclusionPath`, `vssadmin delete shadows`).",
        "",
        "### SOP Aman Sebelum Menjalankan File Hasil Download / Game Crack",
        "1. **Cek Hash SHA-256** file `.exe`/proxy `.dll` yang ditandai VEXA ke VirusTotal untuk melihat reputasi global tanpa mengunggah ulang jika sudah ada.",
        "2. **Jangan jalankan sebagai Administrator** kecuali sangat yakin aman; jika muncul permintaan UAC mencurigakan dari setup kecil dengan Overlay besar, hentikan.",
        "3. **Uji di Windows Sandbox atau Virtual Machine (VM)** terlebih dahulu, lalu jalankan Layer 3 (`PE-sieve`) & Layer 4 (`Token & Reg`) di VEXA saat proses game berjalan untuk memeriksa apakah ada injeksi kode ke proses lain atau koneksi C2 asing.",
        "4. **Blokir akses internet keluar (Outbound Firewall)** untuk game offline/crack sebelum diuji.",
        "",
        "### Kamus Singkat Istilah Teknis (Glosarium Pemula)",
        "| Istilah | Arti Sederhana Untuk Pemula |",
        "| :--- | :--- |",
        "| **Shannon Entropy (0 - 8)** | Mengukur keacakan isi file. Nilai `> 7.2` berarti file dikompresi/dienkripsi (bisa packer/DRM, bisa malware tersembunyi). |",
        "| **RWX Section** | Area memori yang bisa Dibaca, Ditulis, sekaligus Dijalankan (`Read+Write+Execute`). Sangat jarang pada program normal dan sering dipakai unpacker/shellcode malware. |",
        "| **IAT (Import Address Table)** | Daftar fungsi Windows yang dipinjam program. Dari sini terlihat apakah program berniat mengakses internet, enkripsi file, atau injeksi memori proses lain. |",
        "| **Authenticode Signed** | Stempel tanda tangan kriptografi resmi penerbit (Steam, Valve, Microsoft, dll). Crack selalu unsigned (`NO`), tapi DLL crack belum tentu virus. |",
        "| **DLL Sideloading** | Menaruh file DLL tiruan (mis. `version.dll` atau `steam_api64.dll`) di sebelah file `.exe` agar ikut termuat saat game dibuka. |",
        "| **Overlay** | Data tambahan yang ditempel setelah ujung resmi file PE. Setup/installer game resmi bisa punya overlay besar, tapi file `.exe` kecil (`<15 MB`) dengan overlay terenkripsi sering menandakan dropper/infostealer. |",
        "| **TLS Callback** | Potongan kode yang berjalan **sebelum** kode utama program dimulai; dipakai untuk anti-debug pada DRM maupun teknik pengelabuan malware. |",
        "",
    ])

    if folder_report and folder_report.get("files") is not None:
        stats = folder_report.get("stats", {})
        tiers = stats.get("tier_counts", {})
        files = folder_report.get("files", [])
        lines.extend([
            "---",
            "",
            "## 2. Audit Folder Game / Crack (Recursive Triage)",
            f"- **Folder Root**: `{folder_report.get('folder_path', '-')}`",
            f"- **Waktu Scan (UTC)**: `{folder_report.get('scan_timestamp_utc', '-')}`",
            f"- **Total File Ditemukan**: `{stats.get('total_files_seen', 0):,}` (`{_fmt_bytes(int(stats.get('total_folder_bytes', 0) or 0))}`)",
            f"- **Executable, Script & Config Discan**: `{stats.get('pe_files_scanned', 0)} PE` | `{stats.get('script_files_scanned', 0)} Script` | `{stats.get('shortcut_files_scanned', 0)} Shortcut` | `{stats.get('config_files_inspected', 0)} Config/INI` (`{stats.get('asset_files_skipped', 0):,}` file aset non-eksekusi dilewati)",
            f"- **Distribusi Risiko**: CRITICAL=`{tiers.get('CRITICAL', 0)}` | HIGH=`{tiers.get('HIGH', 0)}` | DRM_OR_PACKED=`{tiers.get('DRM_OR_PACKED', 0)}` | REVIEW=`{tiers.get('REVIEW', 0)}` | CLEAN=`{tiers.get('CLEAN', 0)}`",
            f"- **Unsigned PE**: `{stats.get('unsigned_pe_count', 0)}` | **Unsigned Tanpa Bukti Jahat**: `{stats.get('unsigned_no_proof_count', 0)}` | **Tampered Signature PE**: `{len(stats.get('tampered_signature_pes', []))}` | **Total VUNE (Semua File)**: `{stats.get('total_vunes_found', 0)}` (`{stats.get('high_vune_files', 0)}` file VUNE HIGH) | **DIE Inspected**: `{stats.get('die_inspected_count', 0)}`",
            "",
        ])
        if stats.get("tampered_signature_pes"):
            lines.append(f"- **Binary Dengan Sertifikat Rusak / Tampered**: `{', '.join(stats['tampered_signature_pes'])}`")
        if stats.get("crack_config_files"):
            lines.append(f"- **File Konfigurasi Crack / Emulator (.ini/.cfg/.toml)**: `{', '.join(stats['crack_config_files'])}`")
        if stats.get("crack_proxy_dlls"):
            lines.append(f"- **Daftar Proxy/Crack DLL Terdeteksi**: `{', '.join(stats['crack_proxy_dlls'])}`")
        if stats.get("tampered_signature_pes") or stats.get("crack_config_files") or stats.get("crack_proxy_dlls"):
            lines.append("")

        show_items = files if files else []
        lines.extend([
            "### Daftar Seluruh File Hasil Audit (Risk Tier, Status Validasi & VUNE)",
            "",
            "| Score | Tier | Status Detail | VUNE | File Relatif | Tipe | Size | Sig Status | Entropy | Temuan Utama |",
            "| :---: | :--- | :--- | :---: | :--- | :--- | ---: | :---: | :---: | :--- |",
        ])
        for item in show_items[:150]:
            f_text = "; ".join(item.get("findings", [])[:2]).replace("|", "/")
            sig_str = _format_sig_cell(item.get("signature_status"), item.get("signed"), item.get("signature_tampered"))
            fsd = item.get("file_status_detail") or item.get("risk_tier", "-")
            vc = item.get("vune_counts") or {}
            vt = int(vc.get("total", 0) or 0)
            v_str = f"{vc.get('high', 0)}H/{vc.get('medium', 0)}M/{vc.get('low', 0)}L" if vt > 0 else "0V"
            lines.append(
                f"| `{item.get('risk_score', 0)}` | `{item.get('risk_tier', '-')}` | `{fsd}` | `{v_str}` | "
                f"`{item.get('rel_path', item.get('file_name', '-'))}` | {item.get('kind', '-')} | "
                f"{_fmt_bytes(int(item.get('size_bytes', 0) or 0))} | `{sig_str}` | "
                f"{item.get('overall_entropy', 0.0)} | {f_text} |"
            )
        lines.append("")

        lines.append("### Audit Kerentanan (VUNE) & Bukti Nyata Semua File (REA Proof Validation)")
        lines.append("")
        for item in show_items[:100]:
            rel = item.get("rel_path", item.get("file_name", "-"))
            sig_status = item.get("signature_status", _format_sig_cell(None, item.get("signed"), item.get("signature_tampered")))
            signer = item.get("signer_subject") or "None"
            fsd = item.get("file_status_detail") or item.get("risk_tier", "-")
            bid = item.get("binary_identity") or {}
            lines.append(f"#### `{rel}` - `{_tier_label(item.get('risk_tier', 'CLEAN'))}` | Status: `{fsd}` (Score: `{item.get('risk_score', 0)}/100`)")
            lines.append(f"- **Arti Untuk Pemula**: {item.get('beginner_note', '-')}")
            lines.append(f"- **SHA-256**: `{item.get('sha256', '-')}`")
            lines.append(f"- **Authenticode Status**: `{sig_status}` | **Signer**: `{signer}` | **Tampered**: `{bool(item.get('signature_tampered'))}`")
            if bid:
                lines.append(
                    f"- **Binary Identity & Compiler Hardening**: Company=`{bid.get('company_name') or '-'}`, "
                    f"Product=`{bid.get('product_name') or '-'}`, OrigName=`{bid.get('original_filename') or '-'}`, "
                    f"UAC=`{bid.get('manifest_uac_level') or '-'}`, `/GS={bid.get('has_gs_security_cookie')}`"
                )
            if item.get("entropy_sparkline"):
                lines.append(
                    f"- **Entropy Profile (64-window)**: `{item['entropy_sparkline']}` "
                    f"| **>=7.5 bit/byte Blocks**: `{item.get('high_entropy_gt75_mb', 0.0)} MB`"
                )
            lines.append(f"- **DIE Signature**: `{format_die_summary(item.get('die_scan'))}`")
            lines.append(f"- **Indikator Teknis**: `{' | '.join(item.get('findings', []))}`")

            vunes = item.get("vulnerabilities") or []
            if vunes:
                lines.append(f"- **Kerentanan / VUNE Terdeteksi ({len(vunes)})**:")
                for v in vunes:
                    lines.append(
                        f"  - `[{v.get('severity', '-')}] {v.get('vuln_id', '-')}` - {v.get('title', '-')} @ `{v.get('location', '-')}` | Bukti: `{v.get('proof', '-')}`"
                    )
            else:
                lines.append("- **Kerentanan / VUNE**: `0 temuan`")

            proofs = item.get("evidence_proofs") or []
            if proofs:
                lines.append(f"- **Evidence Proofs Terverifikasi ({len(proofs)})**:")
                for pr in proofs[:12]:
                    lines.append(
                        f"  - `[{pr.get('severity', '-')}] {pr.get('proof_id', '-')}` ({pr.get('section', '-')} @ `{pr.get('file_offset', '-')}`, RVA `{pr.get('rva', '-')}`): `{pr.get('snippet', '-')}` ({pr.get('verified_by', '-')})"
                    )

            unver = (item.get("validation_ledger") or {}).get("unverified_heuristics") or []
            if unver:
                lines.append("- **Heuristik yang Dikalibrasi / Tidak Dinaikkan ke CRITICAL (Tanpa Proof)**:")
                for u in unver[:6]:
                    lines.append(f"  - `{u.get('signal', '-')}` (`{u.get('status', '-')}`): {u.get('reason', '-')}")
            if item.get("flagged_iat"):
                lines.append(f"- **Flagged IAT APIs**: `{item['flagged_iat']}`")
            lines.append("")

    if single_report:
        lines.extend(["---", "", "## 3. Telemetri Mendalam 4-Lapisan (Focused Single PE / Live PID)", ""])
        s = single_report.get("static", {})
        h = single_report.get("headers", {})
        p = single_report.get("pesieve", {})
        sys_a = single_report.get("system_audit", {})
        drm = single_report.get("drm_vs_malware", {})

        if drm:
            v_ledger = drm.get("validation_ledger") or {}
            lines.extend([
                "### [Lapis 5] Proof Validation Ledger & DRM vs Malware Matrix",
                f"- **File Status Detail**: `{drm.get('file_status_detail', '-')}` (`{drm.get('risk_tier', '-')}`)",
                f"- **DRM Confidence Score**: `{drm.get('drm_confidence_score', 0)}/100`",
                f"- **Malware Risk Score (Proof-Gated)**: `{drm.get('malware_risk_score', 0)}/100`",
                f"- **Plain Summary**: {drm.get('plain_summary', '-')}",
                f"- **Calibration Note**: `{v_ledger.get('calibration_note', '-')}`",
                f"- **DRM Indicators**: {'; '.join(drm.get('drm_indicators', []))}",
                f"- **Malware / Threat Proofs**: {'; '.join(drm.get('malware_indicators', []))}",
                "",
            ])

        if s:
            ov = s.get("overlay", {})
            ov_str = f"YES ({ov.get('size', 0):,} B @ {ov.get('offset', '-')}, Entropy={ov.get('entropy', 0.0)})" if ov.get("present") else "NONE"
            ep = s.get("entropy_profile") or {}
            gt75_secs = s.get("sections_gt_75") or []
            lines.extend([
                "### [Lapis 1] Static Hash, DIE & Section Entropy (Termasuk Bukti >7.5 bit/byte)",
                f"- **File Path**: `{s.get('file_path', '-')}`",
                f"- **Size**: `{int(s.get('file_size_bytes', 0) or 0):,} B` (`{_fmt_bytes(int(s.get('file_size_bytes', 0) or 0))}`)",
                f"- **SHA-256**: `{s.get('sha256', '-')}`",
                f"- **Overall Entropy**: `{s.get('overall_entropy', 0.0)} / 8.0` | **Max 64-Window Entropy**: `{ep.get('max_entropy', 0.0)}`",
                f"- **Entropy Curve (64-window sparkline)**: `{ep.get('sparkline', '-')}` (`>=7.5 windows`: `{ep.get('high_entropy_windows_75', 0)}/64`)",
                f"- **Blocks >= 7.5 bit/byte (Denuvo/VM Indicator)**: `{s.get('high_entropy_gt75_mb', 0.0)} MB` ({len(gt75_secs)} sections: `{[x.get('name') for x in gt75_secs]}`)",
                f"- **DIE Protections**: `{s.get('die_protections') or ['None']}` | **Denuvo Residual Likely**: `{s.get('denuvo_residual_likely', False)}`",
                f"- **Overlay**: `{ov_str}`",
                f"- **DIE Scan**: `{format_die_summary(s.get('die_scan'))}`",
                "",
                "| # | Section | VA | VSize | RawSize | Entropy | Perms | Classification |",
                "| :---: | :--- | :--- | ---: | ---: | :---: | :---: | :--- |",
            ])
            for sec in s.get("sections", []):
                lines.append(
                    f"| {sec.get('index', '-')} | `{sec.get('name', '-')}` | `{sec.get('va', '-')}` | "
                    f"{sec.get('vsize', 0):,} | {sec.get('rsize', 0):,} | {sec.get('entropy', 0.0)} | "
                    f"`{sec.get('perms', '-')}` | {sec.get('verdict', 'NORMAL')} |"
                )
            lines.append("")

        if h:
            mit = h.get("mitigations", {})
            mit_str = ", ".join(f"{k}={'ON' if v else 'OFF'}" for k, v in mit.items())
            dll_list = ", ".join(h.get("imported_dlls", [])[:20]) or "None"
            bid = h.get("binary_identity") or {}
            vc = h.get("vune_counts") or {}
            lines.extend([
                "### [Lapis 2] PE Headers, Binary Identity, VUNE Weaknesses & Verified Code Xrefs",
                f"- **Architecture**: `{h.get('arch', '-')}` | **Compiled (UTC)**: `{h.get('timestamp_utc', '-')}` | **ImageBase**: `{h.get('image_base', '-')}`",
                f"- **Authenticode Verification**: Status=`{h.get('signature_status', '-')}` | TrustedValid=`{h.get('authenticode_valid', False)}` | Tampered=`{h.get('signature_tampered', False)}` | TablePresent=`{h.get('authenticode_present', False)}`",
                f"- **Signer Subject**: `{h.get('signer_subject') or 'None'}` | **WinVerifyTrust Code**: `{h.get('signature_winerror', '-')}`",
                f"- **Binary Identity**: Company=`{bid.get('company_name') or '-'}` | Product=`{bid.get('product_name') or '-'}` | OrigName=`{bid.get('original_filename') or '-'}` | UAC=`{bid.get('manifest_uac_level') or '-'}` | `/GS={bid.get('has_gs_security_cookie')}` | EntryBytes=`{bid.get('entry_point_bytes_hex') or '-'}`",
                f"- **EntryPoint**: `{h.get('entry_point_rva', '-')}` inside `{h.get('entry_point_section', '-')}` (Outside `.text`: `{h.get('entry_point_outside_text')}`)",
                f"- **Mitigations**: `{mit_str}`",
                f"- **TLS Callbacks**: `{h.get('tls_callbacks') or ['None']}`",
                f"- **Imported DLLs ({h.get('imported_dll_count', 0)})**: `{dll_list}`",
                f"- **VUNE Summary**: `{vc.get('total', 0)}` total (`HIGH={vc.get('high', 0)}`, `MED={vc.get('medium', 0)}`, `LOW={vc.get('low', 0)}`)",
                "",
            ])
            if h.get("vulnerabilities"):
                lines.append("**Binary Vulnerability & Weakness List (VUNE):**")
                for v in h["vulnerabilities"]:
                    lines.append(
                        f"- `[{v.get('severity', '-')}] {v.get('vuln_id', '-')}`: {v.get('title', '-')} @ `{v.get('location', '-')}` -> `{v.get('proof', '-')}`"
                    )
                lines.append("")
            if h.get("evidence_proofs"):
                lines.append("**Verified Evidence Proofs (Byte Offsets / RVAs / Xrefs):**")
                for pr in h["evidence_proofs"][:16]:
                    lines.append(
                        f"- `[{pr.get('severity', '-')}] {pr.get('proof_id', '-')}` ({pr.get('section', '-')} @ `{pr.get('file_offset', '-')}`, RVA `{pr.get('rva', '-')}`): `{pr.get('snippet', '-')}`"
                    )
                lines.append("")
            if h.get("iat_xref_validation"):
                active_xrefs = {k: v for k, v in h["iat_xref_validation"].items() if v.get("callsite_count", 0) > 0}
                if active_xrefs:
                    lines.append("**Verified `.text` IAT Call-Site Cross-References (`FF 15 / FF 25`):**")
                    for fn_k, xi in list(active_xrefs.items())[:12]:
                        lines.append(f"- `{fn_k}`: `{xi['callsite_count']}x` call-site(s) at `{xi['sample_callsites']}` (IAT `{xi['iat_slot_rva']}`)")
                    lines.append("")
            if h.get("flagged_iat"):
                lines.append("**Flagged High-Risk Imports (IAT):**")
                for cat, apis in h["flagged_iat"].items():
                    lines.append(f"- `{cat}` ({len(apis)}): `{', '.join(apis[:15])}`")
                lines.append("")
            if h.get("pe_bear_dossier"):
                _append_pebear_markdown(lines, h["pe_bear_dossier"])

        if p:
            ps_m = _extract_pesieve_metrics(p)
            dur_val = ps_m.get("scan_duration_seconds")
            lim_val = ps_m.get("timeout_limit_seconds") or 150
            dur_txt = f"{dur_val}s / {lim_val}s limit" if dur_val is not None else f"- / {lim_val}s limit"
            lines.extend([
                "### [Lapis 3] PE-sieve Live Memory Scan (Ring 3)",
                f"- **Status**: `{p.get('status', '-')}` | **Failure Classification**: `{ps_m.get('failure_classification', '-')}` | **Scan Duration**: `{dur_txt}`",
                f"- **Profile**: `{p.get('scan_profile', '-')}` | **ReturnCode**: `{p.get('returncode', '-')}`",
                f"- **Dump Directory**: `{p.get('dump_dir', '-')}`",
            ])
            if p.get("message"):
                lines.append(f"- **Engine Note**: {p['message']}")
            if ps_m and ps_m.get("has_report_data"):
                lines.append(
                    f"- **Modules Audited**: `{ps_m['total_scanned']}` | **Modified**: `{ps_m['modified_total']}` "
                    f"(Patched=`{ps_m['patched']}`, Replaced=`{ps_m['replaced']}`, IAT Hooked=`{ps_m['iat_hooked']}`, "
                    f"Implanted PE=`{ps_m['implanted_pe']}`, Implanted Shellcode=`{ps_m['implanted_shc']}`)"
                )
            elif ps_m:
                lines.append(f"- **Scan Completeness**: `{ps_m['summary_badge']}` (Data modul tidak lengkap; jangan ditafsirkan sebagai 0/0 bersih).")
            lines.append("")
            if (p.get("dump_artifacts") or {}).get("present"):
                _append_dump_artifacts_markdown(lines, p["dump_artifacts"])

        if sys_a:
            all_privs = [t["privilege"] for t in sys_a.get("token_privileges", []) if "privilege" in t]
            enabled_privs = [t["privilege"] for t in sys_a.get("token_privileges", []) if t.get("enabled")]
            reg_map = sys_a.get("registry_persistence", {})
            reg_cls = sys_a.get("registry_classification") or classify_startup_and_defender_entries(
                reg_map, target_path=str(s.get("file_path") or folder_report.get("folder_path") or "")
            )
            susp_start = reg_cls.get("suspicious_or_game_related_startup") or []
            benign_start = reg_cls.get("benign_standard_startup") or []
            susp_excl = reg_cls.get("game_or_suspicious_defender_exclusions") or []
            other_excl = reg_cls.get("other_defender_exclusions") or []

            conns = sys_a.get("network_connections", [])
            ext_conns = sys_a.get("external_connections", [])
            posture = sys_a.get("security_posture") or {}
            k_drv = sys_a.get("kernel_drivers") or {}
            deep = sys_a.get("runtime_process_deep") or {}
            mods_s = deep.get("loaded_modules_summary") or {}
            rwx_s = deep.get("rwx_memory_summary") or {}
            p_ctx = deep.get("process_context") or {}

            lines.extend([
                "### [Lapis 4] OS Token, Ring-3 Live Modules/RWX, Windows Security Posture & Active Drivers",
                f"- **Token Integrity Level**: `{sys_a.get('token_integrity_level', '-')}`",
                f"- **Token Privileges**: `{len(enabled_privs)} enabled / {len(all_privs)} total` ({enabled_privs or ['Standard non-elevated / none enabled']})",
                f"- **Active INET Connections**: `{len(conns)}` Total (`{len(ext_conns)}` External Public IP, `{len(conns) - len(ext_conns)}` Local/LAN)",
                f"- **Suspicious Open Files (Temp/AppData/ProgramData)**: `{len(sys_a.get('suspicious_open_files', []))}`",
                f"- **Windows Hosts File Overrides**: `{len(sys_a.get('hosts_file_entries', []))}` entries",
            ])
            lines.append("#### Windows Security Posture & Active Drivers")
            if posture:
                lines.append(
                    f"- **Posture Verdict**: `{posture.get('posture_verdict', '-')}` | "
                    f"**Secure Boot**: `{posture.get('secure_boot_status', posture.get('secure_boot_enabled'))}` (Source: `{posture.get('secure_boot_source', '-')}`) | "
                    f"**VBS**: `{posture.get('vbs_status', posture.get('vbs_enabled'))}` | "
                    f"**HVCI / Memory Integrity**: `{posture.get('hvci_status', posture.get('hvci_memory_integrity_enabled'))}` | "
                    f"TestSigning=`{posture.get('testsigning_enabled')}` | NoIntegrityChecks=`{posture.get('nointegritychecks_enabled')}`"
                )
                if posture.get("hypervisor_bypass_warnings"):
                    lines.append(f"- **Posture Warnings**: `{'; '.join(posture['hypervisor_bypass_warnings'])}`")
            if k_drv:
                ac_drvs = k_drv.get("anti_cheat_drivers") or []
                lines.append(
                    f"- **Ring-1 / Active Drivers (.sys)**: `{k_drv.get('total_loaded_drivers', 0)}` active "
                    f"(Method: `{k_drv.get('enumeration_method', '-')}`, AntiCheat=`{len(ac_drvs)}`, "
                    f"OutsideWindows=`{len(k_drv.get('outside_system32_drivers', []))}`, "
                    f"3rdPartyStore=`{len(k_drv.get('third_party_or_store_drivers', []))}`, UnsignedOrTampered=`{len(k_drv.get('unsigned_or_tampered_drivers', []))}`, "
                    f"HypervisorKeyword=`{len(k_drv.get('hypervisor_suspect_drivers', []))}`)"
                )
                for acd in ac_drvs[:10]:
                    lines.append(
                        f"  - Anti-Cheat Driver `{acd.get('name', '-')}` (`{acd.get('anti_cheat_vendor', '-')}`) | "
                        f"Sig=`{acd.get('signature_status', '-')}` | Signer=`{acd.get('signer') or '-'}` | Path=`{acd.get('path', '-')}`"
                    )
                for drv in (k_drv.get("sample_loaded_drivers") or [])[:12]:
                    lines.append(
                        f"  - Driver `{drv.get('name', '-')}` | Sig=`{drv.get('signature_status', '-')}` | Signer=`{drv.get('signer') or '-'}` | Path=`{drv.get('path', '-')}`"
                    )
            if deep and not deep.get("error"):
                lines.append(
                    f"- **Ring-3 Runtime Context (System Informer Equivalent)**: `PID={deep.get('pid')}` Name=`{p_ctx.get('name', '-')}` "
                    f"Parent=`{p_ctx.get('parent_name', '-')}` (`{p_ctx.get('ppid', 0)}`) | Threads=`{p_ctx.get('num_threads', 0)}`"
                )
                lines.append(
                    f"- **Ring-3 Loaded Modules**: `{mods_s.get('total_modules', 0)}` total | "
                    f"Non-Windows=`{len(mods_s.get('non_system_modules', []))}` | "
                    f"Unsigned/Tampered=`{len(mods_s.get('unsigned_or_tampered_modules', []))}` | "
                    f"Bypass/GameDir=`{len(mods_s.get('crack_or_bypass_modules', []))}`"
                )
                for bm in (mods_s.get("crack_or_bypass_modules") or [])[:15]:
                    lines.append(f"  - Bypass/Unsigned DLL: `{bm.get('module', '-')}` (`{bm.get('signature_status', '-')}`) -> `{bm.get('path', '-')}`")
                lines.append(
                    f"- **Ring-3 Live VirtualQueryEx RWX Regions**: `{rwx_s.get('rwx_region_count', 0)}` total "
                    f"(PrivateUnbackedRWX=`{rwx_s.get('private_rwx_count', 0)}` / `{_fmt_bytes(int(rwx_s.get('private_rwx_bytes', 0) or 0))}`, "
                    f"ImageRWX=`{rwx_s.get('image_rwx_count', 0)}`, MappedRWX=`{rwx_s.get('mapped_rwx_count', 0)}`)"
                )
                for reg_r in (rwx_s.get("top_rwx_regions") or [])[:10]:
                    lines.append(
                        f"  - RWX `{reg_r.get('base', '-')}` ({_fmt_bytes(int(reg_r.get('size_bytes', 0) or 0))}) | "
                        f"`{reg_r.get('type', '-')}` | `{reg_r.get('protect', '-')}` | Module=`{reg_r.get('mapped_module', '-')}`"
                    )
                if deep.get("config_and_startup_handles"):
                    lines.append(f"- **Active Config/Log File Handles**: `{', '.join(deep['config_and_startup_handles'][:15])}`")

            lines.append("#### Startup & Defender Persistence Analysis (Sanitized & Noise-Filtered)")
            lines.append(
                f"- **Suspicious / Game-Path Startup Run Keys (`{len(susp_start)}`)**: "
                + (
                    "; ".join(f"{x.get('hive')}:{x.get('name')}={x.get('value')} [{x.get('reason')}]" for x in susp_start[:10])
                    if susp_start else "None detected"
                )
            )
            lines.append(
                f"- **Game-Path / Broad Defender Exclusions (`{len(susp_excl)}`)**: "
                + (
                    "; ".join(f"{x.get('hive')}:{x.get('path')} [{x.get('reason')}]" for x in susp_excl[:10])
                    if susp_excl else "None detected"
                )
            )
            benign_names = ", ".join(x.get("name", "-") for x in benign_start[:12])
            lines.append(
                f"- **Benign Standard Startup Apps Filtered (`{len(benign_start)}`)**: `{benign_names or 'None'}` | "
                f"**Other System Defender Exclusions**: `{len(other_excl)}`"
            )

            if ext_conns:
                conn_sample = ", ".join(f"{c['local']}->{c['remote']}({c['status']})" for c in ext_conns[:10])
                lines.append(f"- **Sample External Public Sockets**: `{conn_sample}`")
            elif conns:
                conn_sample = ", ".join(f"{c['local']}->{c['remote']}({c['status']})" for c in conns[:10])
                lines.append(f"- **Sample Local/LAN Sockets**: `{conn_sample}`")
            if sys_a.get("hosts_file_entries"):
                lines.append(f"- **Sample Hosts Entries**: `{'; '.join(sys_a['hosts_file_entries'][:10])}`")
            lines.append("")

    continuity = _get_research_continuity(single_report or None, folder_report or None)
    if continuity:
        cov = continuity.get("methodology_coverage") or {}
        iocs = continuity.get("iocs") or {}
        lines.extend([
            "---",
            "",
            "## 4. Kontinuitas Riset 4-Tahap (Research Coverage, IOCs & Next Steps)",
            f"- **Tahap 1 (Static, DIE >7.5 Entropy & Headers/Sig)**: `{cov.get('stage_1_static_die_headers', '-')}`",
            f"- **Tahap 2 (Ring-3 PE-sieve Memory Audit)**: `{cov.get('stage_2_ring3_pesieve', '-')}`",
            f"- **Tahap 3 (Ring-3 Modules/RWX & Ring-1 Drivers/Posture)**: `{cov.get('stage_3_ring3_modules_rwx_and_ring1_drivers', '-')}`",
            f"- **Tahap 4 (Startup Configs, Network & Registry)**: `{cov.get('stage_4_startup_configs_network_registry', '-')}`",
            "",
        ])
        if iocs.get("priority_sha256_targets"):
            lines.append("**Priority IOC SHA-256 Targets:**")
            for h_item in iocs["priority_sha256_targets"][:15]:
                lines.append(
                    f"- `{h_item.get('file', '-')}` (`{h_item.get('signature_status', '-')}`) -> `{h_item.get('sha256', '-')}`"
                )
            lines.append("")
        if continuity.get("recommended_next_steps"):
            lines.append("**Recommended Next Steps (Untuk Keberlanjutan Riset):**")
            for idx, step in enumerate(continuity["recommended_next_steps"], 1):
                lines.append(f"{idx}. {step}")
            lines.append("")

    return sanitize_username_paths("\n".join(lines))


def _badge_class(tier: str) -> str:
    if tier in ("CRITICAL", "HIGH"):
        return "badge-danger"
    if tier in ("DRM_OR_PACKED", "REVIEW"):
        return "badge-warn"
    return "badge-clean"


def generate_html_report(
    single_report: Optional[Dict[str, Any]] = None,
    folder_report: Optional[Dict[str, Any]] = None,
) -> str:
    """Render an offline, XSS-safe Swiss-Brutalist HTML forensic report for beginners & pros."""
    single_report = sanitize_username_paths(single_report or {})
    folder_report = sanitize_username_paths(folder_report or {})
    now_utc = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    tier_key, headline, plain_answer = _derive_overall_banner(single_report, folder_report)
    snapshot, three_way = _get_snapshot_and_attribution(single_report, folder_report)
    esc = html.escape

    sections_html: List[str] = []

    target_meta: List[str] = []
    if folder_report.get("folder_path"):
        target_meta.append(f"<div><span class='muted'>TARGET FOLDER:</span> <code>{esc(folder_report['folder_path'])}</code></div>")
    if single_report.get("static", {}).get("file_path"):
        target_meta.append(f"<div><span class='muted'>FOCUSED PE:</span> <code>{esc(single_report['static']['file_path'])}</code></div>")

    sections_html.append(f"""
    <section class="card verdict-card">
      <div class="row-between">
        <span class="badge {_badge_class(tier_key)}">{esc(tier_key)}</span>
        <span class="muted">GENERATED {esc(now_utc)}</span>
      </div>
      <h2>{esc(headline)}</h2>
      {"".join(target_meta)}
      <div class="callout">{esc(plain_answer)}</div>
    </section>
    """)

    if snapshot:
        proxy_txt = ", ".join(snapshot.get("detected_proxy_dlls") or []) or "None"
        sections_html.append(f"""
        <section class="card">
          <h3>0A. BINARY &amp; DIRECTORY SNAPSHOT TABLE (IEEE RESEARCH COMPARISON)</h3>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Metric</th><th>Observed Value</th></tr></thead>
              <tbody>
                <tr><td><b>Target Game / Folder</b></td><td><code>{esc(str(snapshot.get('target_game_or_folder', '-')))}</code></td></tr>
                <tr><td><b>Focused EXE Size</b></td><td><code>{int(snapshot.get('focused_exe_size_bytes', 0) or 0):,} B</code> (<b>{snapshot.get('focused_exe_size_mb', 0.0)} MB</b>)</td></tr>
                <tr><td><b>Compile Timestamp (UTC)</b></td><td><code>{esc(str(snapshot.get('compile_timestamp_utc', '-')))}</code></td></tr>
                <tr><td><b>Authenticode Signer &amp; Status</b></td><td><b>{esc(str(snapshot.get('authenticode_status', '-')))}</b> (<code>{esc(str(snapshot.get('authenticode_signer', 'None')))}</code>)</td></tr>
                <tr><td><b>Overall Entropy</b></td><td><code>{snapshot.get('overall_entropy', 0.0)} / 8.0</code></td></tr>
                <tr><td><b>RWX Section Count &amp; Total Size</b></td><td><b>{snapshot.get('rwx_section_count', 0)}</b> section(s) / <code>{int(snapshot.get('rwx_section_total_bytes', 0) or 0):,} B</code> ({snapshot.get('rwx_section_total_mb', 0.0)} MB)</td></tr>
                <tr><td><b>Exploit Mitigations</b></td><td><code>{esc(str(snapshot.get('exploit_mitigations_summary', '-')))}</code></td></tr>
                <tr><td><b>Total PEs vs. Unsigned PEs</b></td><td><b>{snapshot.get('total_pes_scanned', 0)}</b> total / <b class='warn-txt'>{snapshot.get('unsigned_pes_count', 0)}</b> unsigned</td></tr>
                <tr><td><b>Detected Proxy DLLs</b></td><td><code>{esc(proxy_txt)}</code></td></tr>
              </tbody>
            </table>
          </div>
        </section>
        """)

    if three_way:
        cat_drm = three_way.get("commercial_anti_tamper_traits") or {}
        cat_crack = three_way.get("crack_bypass_regressions") or {}
        cat_mal = three_way.get("true_malware_iocs") or {}
        drm_li = "".join(f"<li>{esc(str(x))}</li>" for x in (cat_drm.get("items") or []))
        crack_li = "".join(f"<li>{esc(str(x))}</li>" for x in (cat_crack.get("items") or []))
        mal_li = "".join(f"<li>{esc(str(x))}</li>" for x in (cat_mal.get("items") or []))
        sections_html.append(f"""
        <section class="card">
          <div class="row-between">
            <h3>0B. THREE-WAY HEURISTIC ATTRIBUTION BREAKDOWN</h3>
            <span class="badge {_badge_class('HIGH' if cat_mal.get('has_hits') else ('REVIEW' if cat_crack.get('has_hits') else 'CLEAN'))}">{esc(str(three_way.get('dominant_attribution', '-')))}</span>
          </div>
          <div class="grid-3">
            <div class="subcard">
              <h4>1. Commercial Anti-Tamper Traits ({cat_drm.get('count', 0)})</h4>
              <ul>{drm_li}</ul>
            </div>
            <div class="subcard">
              <h4 class='warn-txt'>2. Crack / Bypass Regressions ({cat_crack.get('count', 0)})</h4>
              <ul>{crack_li}</ul>
            </div>
            <div class="subcard">
              <h4 class='danger-txt'>3. True Malware / Host IOCs ({cat_mal.get('count', 0)})</h4>
              <ul>{mal_li}</ul>
            </div>
          </div>
        </section>
        """)

    sections_html.append("""
    <section class="card">
      <h3>1. PANDUAN PEMULA // CARA MEMBACA HASIL &amp; SOP AMAN GAME CRACK</h3>
      <div class="grid-2">
        <div class="subcard">
          <h4>Crack / DRM Biasa vs Malware Nyata</h4>
          <ul>
            <li><b>Crack / Emulator</b>: Sering berupa DLL tanpa tanda tangan resmi (<code>steam_api64.dll</code>, <code>OnlineFix64.dll</code>, <code>version.dll</code>) atau packer berentropi <code>&gt;7.2</code>, tapi <b>tidak</b> menghapus Shadow Copy dan <b>tidak</b> menyuntikkan kode ke proses sistem.</li>
            <li><b>DRM Komersial (Denuvo/VMProtect)</b>: Section VM raksasa (<code>&gt;50 MB</code>, entropi <code>&gt;7.2</code>) + TLS callback/anti-debug, tanpa API pencuri password atau pengecualian Defender.</li>
            <li><b>Malware / Infostealer / Ransomware</b>: Ada section <code>RWX</code> + API injeksi proses / kripto file / pencuri kredensial, overlay besar pada launcher kecil, atau script tersembunyi (<code>powershell -enc</code>, <code>Add-MpPreference</code>, <code>vssadmin delete shadows</code>).</li>
          </ul>
        </div>
        <div class="subcard">
          <h4>Checklist Sebelum Menjalankan Game</h4>
          <ol>
            <li>Copy <b>SHA-256</b> file bertanda risiko ke VirusTotal sebelum klik dua kali.</li>
            <li>Jangan jalankan installer/crack ukuran kecil sebagai <b>Administrator</b> jika membawa Overlay terenkripsi besar.</li>
            <li>Uji pertama kali di <b>Windows Sandbox / VM</b> dan pantau prosesnya memakai Layer 3 (<code>PE-sieve</code>) &amp; Layer 4 (<code>Token &amp; Reg</code>) di VEXA.</li>
            <li>Blokir koneksi internet keluar (Firewall) untuk game offline.</li>
          </ol>
        </div>
      </div>
    </section>
    """)

    if folder_report and folder_report.get("files") is not None:
        stats = folder_report.get("stats", {})
        tiers = stats.get("tier_counts", {})
        files = folder_report.get("files", [])
        rows_html: List[str] = []
        for item in files[:200]:
            t = str(item.get("risk_tier", "CLEAN"))
            fsd = str(item.get("file_status_detail") or t)
            findings_txt = "; ".join(item.get("findings", [])[:2])
            sig_cell = _format_sig_cell(item.get("signature_status"), item.get("signed"), item.get("signature_tampered"))
            sig_cls = "danger-txt" if sig_cell == "TAMPERED" else ("clean-txt" if sig_cell == "VALID" else "muted")
            vc = item.get("vune_counts") or {}
            vt = int(vc.get("total", 0) or 0)
            vune_str = f"{vc.get('high', 0)}H/{vc.get('medium', 0)}M/{vc.get('low', 0)}L" if vt > 0 else "0V"
            vune_cls = "danger-txt" if vc.get("high", 0) else ("warn-txt" if vt > 0 else "muted")
            gt75_mb = item.get("high_entropy_gt75_mb", 0.0)
            signer = item.get("signer_subject") or ""
            extra_notes: List[str] = []
            if signer:
                extra_notes.append(f"Signer: {signer}")
            if gt75_mb:
                extra_notes.append(f">=7.5b/B: {gt75_mb}MB")
            if item.get("entropy_sparkline"):
                extra_notes.append(f"Curve: {item['entropy_sparkline']}")
            extra_str = f" | {' | '.join(extra_notes)}" if extra_notes else ""

            vune_bullets = "".join(
                f"<li><b>[{esc(str(v.get('severity', '-')))}] {esc(str(v.get('vuln_id', '-')))}</b>: "
                f"{esc(str(v.get('title', '-')))} @ <code>{esc(str(v.get('location', '-')))}</code> "
                f"<code>{esc(str(v.get('proof', ''))[:90])}</code></li>"
                for v in (item.get("vulnerabilities") or [])[:8]
            )
            proof_bullets = "".join(
                f"<li class='danger-txt'><b>[{esc(str(pr.get('severity', '-')))}] {esc(str(pr.get('proof_id', '-')))}</b>: "
                f"{esc(str(pr.get('section', '-')))} @ <code>{esc(str(pr.get('file_offset', '-')))}</code> "
                f"-> <code>{esc(str(pr.get('snippet', ''))[:90])}</code></li>"
                for pr in (item.get("evidence_proofs") or [])[:6]
            )
            vune_block = f"<ul class='mini-ul'>{proof_bullets}{vune_bullets}</ul>" if (vune_bullets or proof_bullets) else ""
            rows_html.append(
                f"<tr>"
                f"<td><code>{item.get('risk_score', 0)}</code></td>"
                f"<td><span class='badge {_badge_class(t)}'>{esc(t)}</span><div class='note'><code>{esc(fsd)}</code></div></td>"
                f"<td><code>{esc(item.get('rel_path', item.get('file_name', '-')))}</code>"
                f"<div class='note'>{esc(item.get('beginner_note', ''))}</div>{vune_block}</td>"
                f"<td>{esc(item.get('kind', '-'))}</td>"
                f"<td><b class='{sig_cls}'>{esc(sig_cell)}</b></td>"
                f"<td><b class='{vune_cls}'>{esc(vune_str)}</b></td>"
                f"<td>{item.get('overall_entropy', 0.0)}</td>"
                f"<td><code>{esc(findings_txt)}</code><div class='note'>SHA256: {esc(str(item.get('sha256', '-'))[:24])}...{esc(extra_str)}</div></td>"
                f"</tr>"
            )
        sections_html.append(f"""
        <section class="card">
          <h3>2. HASIL TRIAGE FOLDER, VUNE &amp; VALIDASI SEMUA FILE ({stats.get('total_files_seen', 0):,} TOTAL FILES // {_fmt_bytes(int(stats.get('total_folder_bytes', 0) or 0))})</h3>
          <div class="stats-bar">
            <span>PE: <b>{stats.get('pe_files_scanned', 0)}</b></span>
            <span>SCRIPT: <b>{stats.get('script_files_scanned', 0)}</b></span>
            <span>LNK: <b>{stats.get('shortcut_files_scanned', 0)}</b></span>
            <span>CONFIG/INI: <b>{stats.get('config_files_inspected', 0)}</b></span>
            <span>UNSIGNED NO-PROOF: <b>{stats.get('unsigned_no_proof_count', stats.get('unsigned_pe_count', 0))}</b></span>
            <span>TOTAL VUNES: <b class='warn-txt'>{stats.get('total_vunes_found', 0)}</b></span>
            <span>TAMPERED SIG: <b class='danger-txt'>{len(stats.get('tampered_signature_pes', []))}</b></span>
            <span>CRITICAL: <b class='danger-txt'>{tiers.get('CRITICAL', 0)}</b></span>
            <span>HIGH: <b class='danger-txt'>{tiers.get('HIGH', 0)}</b></span>
            <span>DRM/REVIEW: <b class='warn-txt'>{tiers.get('DRM_OR_PACKED', 0) + tiers.get('REVIEW', 0)}</b></span>
            <span>CLEAN: <b class='clean-txt'>{tiers.get('CLEAN', 0)}</b></span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>SCORE</th><th>TIER &amp; STATUS</th><th>FILE, VUNE &amp; EVIDENCE PROOFS</th><th>TYPE</th><th>SIG</th><th>VUNES</th><th>ENTROPY</th><th>TEMUAN TEKNIS (PRO)</th></tr>
              </thead>
              <tbody>{"".join(rows_html)}</tbody>
            </table>
          </div>
        </section>
        """)

    if single_report:
        s = single_report.get("static", {})
        h = single_report.get("headers", {})
        p = single_report.get("pesieve", {})
        sys_a = single_report.get("system_audit", {})
        drm = single_report.get("drm_vs_malware", {})
        ps_m = _extract_pesieve_metrics(p)
        ep = s.get("entropy_profile") or {}
        sec_rows: List[str] = []
        for sec in s.get("sections", []):
            sec_rows.append(
                f"<tr><td>{sec.get('index', '-')}</td><td><code>{esc(str(sec.get('name', '-')))}</code></td>"
                f"<td><code>{esc(str(sec.get('va', '-')))}</code></td><td>{sec.get('vsize', 0):,}</td>"
                f"<td>{sec.get('rsize', 0):,}</td><td>{sec.get('entropy', 0.0)}</td>"
                f"<td><code>{esc(str(sec.get('perms', '-')))}</code></td><td>{esc(str(sec.get('verdict', '-')))}</td></tr>"
            )
        iat_items = [
            f"<li><code>{esc(cat)}</code>: {esc(', '.join(apis[:12]))}</li>"
            for cat, apis in (h.get("flagged_iat") or {}).items()
        ]
        sig_status = str(h.get("signature_status", "-"))
        sig_cls = "danger-txt" if h.get("signature_tampered") else ("clean-txt" if h.get("authenticode_valid") else "warn-txt")
        signer_subj = h.get("signer_subject") or "None"
        runtime_bits: List[str] = []
        if ps_m:
            ps_extra = (
                f" (Patched:{ps_m['patched']} Replaced:{ps_m['replaced']} ImplantPE:{ps_m['implanted_pe']} Shc:{ps_m['implanted_shc']})"
                if ps_m.get("has_report_data") else ""
            )
            ps_cls = (
                "danger-txt"
                if (ps_m.get("status") == "access_denied" or "Access Denied" in str(ps_m.get("failure_classification", "")))
                else ("warn-txt" if ps_m.get("status") in ("timeout", "ok_partial_timeout", "error") else "")
            )
            dur_val = ps_m.get("scan_duration_seconds")
            lim_val = ps_m.get("timeout_limit_seconds") or 150
            dur_span = f" [{dur_val}s / {lim_val}s]" if dur_val is not None else ""
            runtime_bits.append(
                f"<span>PE-SIEVE: <b class='{ps_cls}'>{esc(ps_m['summary_badge'])}</b>{esc(dur_span)}{esc(ps_extra)}</span>"
            )
            if ps_m.get("message") and ps_m.get("status") != "ok":
                runtime_bits.append(
                    f"<span>PE-SIEVE NOTE: <code>{esc(str(ps_m['message'])[:220])}</code></span>"
                )
        if sys_a:
            ext_cnt = len(sys_a.get("external_connections", []))
            all_cnt = len(sys_a.get("network_connections", []))
            runtime_bits.append(f"<span>NET SOCKETS: <b>{all_cnt} total ({ext_cnt} ext)</b></span>")

        deep_cards_html: List[str] = []
        if sys_a:
            posture = sys_a.get("security_posture") or {}
            k_drv = sys_a.get("kernel_drivers") or {}
            deep = sys_a.get("runtime_process_deep") or {}
            mods_s = deep.get("loaded_modules_summary") or {}
            rwx_s = deep.get("rwx_memory_summary") or {}
            reg_cls = sys_a.get("registry_classification") or classify_startup_and_defender_entries(
                sys_a.get("registry_persistence"), target_path=str(s.get("file_path") or folder_report.get("folder_path") or "")
            )
            susp_start = reg_cls.get("suspicious_or_game_related_startup") or []
            benign_start = reg_cls.get("benign_standard_startup") or []
            susp_excl = reg_cls.get("game_or_suspicious_defender_exclusions") or []
            other_excl = reg_cls.get("other_defender_exclusions") or []
            ac_drvs = k_drv.get("anti_cheat_drivers") or []

            ac_items = "".join(
                f"<li><b>{esc(str(a.get('anti_cheat_vendor', 'Anti-Cheat')))}</b>: <code>{esc(str(a.get('name', '-')))}</code> "
                f"[{esc(str(a.get('signature_status', '-')))}] - <code>{esc(str(a.get('path', '-')))}</code></li>"
                for a in ac_drvs[:8]
            )
            drv_items = "".join(
                f"<li><code>{esc(d.get('name', '-'))}</code> [{esc(d.get('signature_status', '-'))}] "
                f"<span class='muted'>{esc(d.get('signer') or '-')}</span> - <code>{esc(d.get('path', '-'))}</code></li>"
                for d in (k_drv.get("sample_loaded_drivers") or [])[:8]
            )
            mod_items = "".join(
                f"<li><code>{esc(m.get('module', '-'))}</code> [{esc(m.get('signature_status', '-'))}] "
                f"- <code>{esc(m.get('path', '-'))}</code></li>"
                for m in (mods_s.get("crack_or_bypass_modules") or [])[:10]
            )
            rwx_items = "".join(
                f"<li><code>{esc(r.get('base', '-'))}</code> ({_fmt_bytes(int(r.get('size_bytes', 0) or 0))}) "
                f"<code>{esc(r.get('type', '-'))}</code> // <code>{esc(r.get('mapped_module', '-'))}</code></li>"
                for r in (rwx_s.get("top_rwx_regions") or [])[:8]
            )
            posture_warns = "".join(f"<li class='warn-txt'>{esc(w)}</li>" for w in (posture.get("hypervisor_bypass_warnings") or []))
            susp_start_li = "".join(
                f"<li class='warn-txt'><code>{esc(str(x.get('hive')))}:{esc(str(x.get('name')))}</code> = "
                f"<code>{esc(str(x.get('value')))}</code> [{esc(str(x.get('reason')))}]</li>"
                for x in susp_start[:8]
            )
            susp_excl_li = "".join(
                f"<li class='danger-txt'><code>{esc(str(x.get('hive')))}</code>: <code>{esc(str(x.get('path')))}</code> [{esc(str(x.get('reason')))}]</li>"
                for x in susp_excl[:8]
            )
            benign_names = ", ".join(str(x.get("name", "-")) for x in benign_start[:10]) or "None"

            deep_cards_html.append(f"""
            <div class="grid-2" style="margin-top:12px;">
              <div class="subcard">
                <h4>Ring-3 Runtime Modules &amp; VirtualQueryEx RWX</h4>
                <ul>
                  <li><b>Token Integrity</b>: <code>{esc(str(sys_a.get('token_integrity_level', '-')))}</code></li>
                  <li><b>Loaded Modules</b>: <b>{mods_s.get('total_modules', 0)}</b> total | Non-Windows: <b>{len(mods_s.get('non_system_modules', []))}</b> | Unsigned/Tampered: <b class='warn-txt'>{len(mods_s.get('unsigned_or_tampered_modules', []))}</b></li>
                  <li><b>Live RWX Regions</b>: <b>{rwx_s.get('rwx_region_count', 0)}</b> (Private RWX: <b>{rwx_s.get('private_rwx_count', 0)}</b> / {_fmt_bytes(int(rwx_s.get('private_rwx_bytes', 0) or 0))})</li>
                  <li><b>Startup Config Handles</b>: <code>{len(deep.get('config_and_startup_handles', []))}</code></li>
                </ul>
                {f"<ul>{mod_items}</ul>" if mod_items else ""}
                {f"<ul>{rwx_items}</ul>" if rwx_items else ""}
              </div>
              <div class="subcard">
                <h4>Windows Security Posture &amp; Active Drivers (.sys)</h4>
                <ul>
                  <li><b>Posture Verdict</b>: <code>{esc(str(posture.get('posture_verdict', '-')))}</code></li>
                  <li><b>Secure Boot</b>: <code>{esc(str(posture.get('secure_boot_status', posture.get('secure_boot_enabled'))))}</code> ({esc(str(posture.get('secure_boot_source', '-')))})</li>
                  <li><b>HVCI / VBS</b>: HVCI=<code>{esc(str(posture.get('hvci_status', posture.get('hvci_memory_integrity_enabled'))))}</code> | VBS=<code>{esc(str(posture.get('vbs_status', posture.get('vbs_enabled'))))}</code></li>
                  <li><b>TestSigning / NoIntegrityChecks</b>: TS=<code>{esc(str(posture.get('testsigning_enabled')))}</code> | NoDSE=<code>{esc(str(posture.get('nointegritychecks_enabled')))}</code></li>
                  <li><b>Running Drivers</b>: <b>{k_drv.get('total_loaded_drivers', 0)}</b> ({esc(str(k_drv.get('enumeration_method', '-')))}) | AntiCheat=<b>{len(ac_drvs)}</b> | OutsideWin=<b>{len(k_drv.get('outside_system32_drivers', []))}</b> | Unsigned=<b>{len(k_drv.get('unsigned_or_tampered_drivers', []))}</b></li>
                  {posture_warns}
                </ul>
                {f"<h5>Active Anti-Cheat Kernel Drivers</h5><ul>{ac_items}</ul>" if ac_items else ""}
                {f"<ul>{drv_items}</ul>" if drv_items else ""}
              </div>
            </div>
            <div class="subcard" style="margin-top:12px;">
              <h4>Startup &amp; Defender Persistence (Sanitized &amp; Noise-Filtered)</h4>
              <ul>
                <li><b>Suspicious / Game-Path Startup Keys</b>: <b>{len(susp_start)}</b></li>
                {susp_start_li}
                <li><b>Game-Path / Broad Defender Exclusions</b>: <b>{len(susp_excl)}</b></li>
                {susp_excl_li}
                <li><b>Benign Standard Startup Filtered ({len(benign_start)})</b>: <code>{esc(benign_names)}</code> | Other System Exclusions: <b>{len(other_excl)}</b></li>
              </ul>
            </div>
            """)

        vune_list_html = "".join(
            f"<li><span class='badge {_badge_class('HIGH' if v.get('severity') == 'HIGH' else ('REVIEW' if v.get('severity') == 'MEDIUM' else 'CLEAN'))}'>{esc(str(v.get('severity', '-')))}</span> "
            f"<code>{esc(str(v.get('vuln_id', '-')))}</code> - <b>{esc(str(v.get('title', '-')))}</b> "
            f"@ <code>{esc(str(v.get('location', '-')))}</code> (Proof: <code>{esc(str(v.get('proof', '-')))}</code>)</li>"
            for v in (h.get("vulnerabilities") or [])
        )
        proof_list_html = "".join(
            f"<li><span class='badge {_badge_class('CRITICAL' if pr.get('severity') == 'CRITICAL' else 'HIGH')}'>{esc(str(pr.get('severity', '-')))}</span> "
            f"<code>{esc(str(pr.get('proof_id', '-')))}</code> ({esc(str(pr.get('section', '-')))} @ <code>{esc(str(pr.get('file_offset', '-')))}</code> RVA <code>{esc(str(pr.get('rva', '-')))}</code>): "
            f"<code>{esc(str(pr.get('snippet', '-')))}</code></li>"
            for pr in (h.get("evidence_proofs") or [])[:15]
        )
        single_vc = h.get("vune_counts") or {}
        single_fsd = drm.get("file_status_detail") or "-"
        pebear_html = _render_pebear_html(h.get("pe_bear_dossier")) if h.get("pe_bear_dossier") else ""
        dump_art_html = (
            _render_dump_artifacts_html(p.get("dump_artifacts"))
            if isinstance(p, dict) and (p.get("dump_artifacts") or {}).get("present")
            else ""
        )
        sections_html.append(f"""
        <section class="card">
          <h3>3. TELEMETRI MENDALAM SINGLE PE / LIVE PID (PRO APPENDIX)</h3>
          <div class="stats-bar">
            <span>STATUS DETAIL: <b>{esc(str(single_fsd))}</b></span>
            <span>SHA256: <code>{esc(s.get('sha256', '-'))}</code></span>
            <span>DRM SCORE: <b>{drm.get('drm_confidence_score', 0)}/100</b></span>
            <span>MALWARE SCORE: <b>{drm.get('malware_risk_score', 0)}/100</b></span>
            <span>VUNES: <b class='warn-txt'>{single_vc.get('total', 0)}</b> ({single_vc.get('high', 0)}H/{single_vc.get('medium', 0)}M/{single_vc.get('low', 0)}L)</span>
            <span>SIG STATUS: <b class='{sig_cls}'>{esc(sig_status)}</b> (Signer: <code>{esc(signer_subj)}</code>)</span>
            <span>&gt;=7.5b/B BLOCKS: <b>{s.get('high_entropy_gt75_mb', 0.0)} MB</b></span>
            <span>CURVE: <code>{esc(str(ep.get('sparkline', '-')))}</code></span>
            <span>DIE: <code>{esc(', '.join(s.get('die_protections', [])[:3]) or format_die_summary(s.get('die_scan')))}</code></span>
            <span>EP SEC: <b>{esc(str(h.get('entry_point_section', '-')))}</b></span>
            {"".join(runtime_bits)}
          </div>
          {"".join(deep_cards_html)}
          {f"<h4>Binary Vulnerabilities / Weaknesses (VUNE)</h4><ul>{vune_list_html}</ul>" if vune_list_html else ""}
          {f"<h4>Verified Evidence Proofs (Byte Offsets &amp; Code Xrefs)</h4><ul>{proof_list_html}</ul>" if proof_list_html else ""}
          {f"<h4>Flagged High-Risk IAT Imports</h4><ul>{''.join(iat_items)}</ul>" if iat_items else ""}
          {f"<div class='table-wrap'><table><thead><tr><th>#</th><th>SECTION</th><th>VA</th><th>VSIZE</th><th>RSIZE</th><th>ENTROPY</th><th>PERMS</th><th>VERDICT</th></tr></thead><tbody>{''.join(sec_rows)}</tbody></table></div>" if sec_rows else ""}
          {pebear_html}
          {dump_art_html}
        </section>
        """)

    continuity = _get_research_continuity(single_report or None, folder_report or None)
    if continuity:
        cov = continuity.get("methodology_coverage") or {}
        iocs = continuity.get("iocs") or {}
        step_items = "".join(f"<li>{esc(st)}</li>" for st in (continuity.get("recommended_next_steps") or []))
        ioc_hashes = "".join(
            f"<li><code>{esc(x.get('file', '-'))}</code> [{esc(x.get('signature_status', '-'))}] -> <code>{esc(x.get('sha256', '-'))}</code></li>"
            for x in (iocs.get("priority_sha256_targets") or [])[:12]
        )
        cfg_items = "".join(f"<li><code>{esc(str(c))}</code></li>" for c in (iocs.get("crack_config_files") or [])[:10])
        sections_html.append(f"""
        <section class="card">
          <h3>4. KONTINUITAS RISET 4-TAHAP (COVERAGE, IOC &amp; NEXT STEPS)</h3>
          <div class="stats-bar">
            <span>TAHAP 1 (STATIC/SIG): <b>{esc(str(cov.get('stage_1_static_die_headers', '-')))}</b></span>
            <span>TAHAP 2 (PE-SIEVE): <b>{esc(str(cov.get('stage_2_ring3_pesieve', '-')))}</b></span>
            <span>TAHAP 3 (MODS/RWX/DRV): <b>{esc(str(cov.get('stage_3_ring3_modules_rwx_and_ring1_drivers', '-')))}</b></span>
            <span>TAHAP 4 (CONF/NET/REG): <b>{esc(str(cov.get('stage_4_startup_configs_network_registry', '-')))}</b></span>
          </div>
          <div class="grid-2">
            <div class="subcard">
              <h4>IOC Targets &amp; Crack Configurations</h4>
              {f"<ul>{ioc_hashes}</ul>" if ioc_hashes else "<div class='muted'>No priority IOC hashes flagged.</div>"}
              {f"<h5>Crack / Loader Configs</h5><ul>{cfg_items}</ul>" if cfg_items else ""}
            </div>
            <div class="subcard">
              <h4>Recommended Next Steps (Keberlanjutan Riset)</h4>
              <ol>{step_items}</ol>
            </div>
          </div>
        </section>
        """)

    html_body = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VEXA // Forensic Security &amp; Game Crack Report</title>
  <style>
    :root {{ --bg:#09090B; --surf:#121215; --elev:#18181B; --bdr:#27272A; --fg:#FAFAFA; --mut:#A1A1AA; --lime:#CCFF00; --warn:#F59E0B; --red:#EF4444; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:"JetBrains Mono",Consolas,monospace; font-size:13px; line-height:1.55; }}
    .wrap {{ max-width:1280px; margin:0 auto; }}
    .hdr {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--bdr); padding-bottom:12px; margin-bottom:16px; }}
    .brand {{ color:var(--lime); font-weight:700; font-size:18px; letter-spacing:0.06em; }}
    .muted {{ color:var(--mut); }}
    .card {{ background:var(--surf); border:1px solid var(--bdr); padding:16px; margin-bottom:16px; }}
    .subcard {{ background:var(--elev); border:1px solid var(--bdr); padding:12px; }}
    .verdict-card h2 {{ margin:10px 0 8px 0; font-size:16px; }}
    .callout {{ margin-top:10px; padding:10px 12px; background:var(--elev); border-left:3px solid var(--lime); }}
    .grid-2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:12px; }}
    .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; }}
    .row-between {{ display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }}
    .stats-bar {{ display:flex; flex-wrap:wrap; gap:14px; background:var(--elev); border:1px solid var(--bdr); padding:8px 12px; margin-bottom:12px; }}
    .badge {{ display:inline-block; padding:2px 8px; font-weight:700; font-size:11px; border:1px solid; }}
    .badge-clean {{ color:var(--lime); border-color:var(--lime); background:#172108; }}
    .badge-warn {{ color:var(--warn); border-color:var(--warn); background:#241D0B; }}
    .badge-danger {{ color:var(--red); border-color:var(--red); background:#2A1215; }}
    .clean-txt {{ color:var(--lime); }} .warn-txt {{ color:var(--warn); }} .danger-txt {{ color:var(--red); }}
    .table-wrap {{ overflow-x:auto; }}
    table {{ width:100%; border-collapse:collapse; font-size:12px; }}
    th, td {{ border:1px solid var(--bdr); padding:7px 8px; text-align:left; vertical-align:top; }}
    th {{ background:var(--elev); color:var(--lime); }}
    tr:nth-child(even) {{ background:#0E0E11; }}
    .note {{ color:var(--mut); font-size:11px; margin-top:4px; }}
    .mini-ul {{ margin:6px 0 0 16px; padding:0; font-size:11px; color:#D4D4D8; }}
    code {{ color:#E4E4E7; word-break:break-all; }}
    h3 {{ margin:0 0 12px 0; color:var(--lime); font-size:14px; }}
    h4 {{ margin:0 0 8px 0; font-size:13px; color:var(--fg); }}
    @media print {{ body {{ background:#fff; color:#000; }} .card,.subcard,.stats-bar {{ background:#fff; border-color:#ccc; }} code {{ color:#111; }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div class="brand">VEXA // FORENSIC AUDIT &amp; GAME CRACK REPORT</div>
      <div class="muted">DUAL-AUDIENCE EDITION (PEMULA + PRO)</div>
    </div>
    {"".join(sections_html)}
  </div>
</body>
</html>
"""
    return sanitize_username_paths(html_body)


def export_documentation_bundle(
    output_path: str,
    single_report: Optional[Dict[str, Any]] = None,
    folder_report: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    """Write matching .md and .html forensic reports side-by-side and return their paths."""
    base, ext = os.path.splitext(output_path)
    if ext.lower() not in (".md", ".html", ".htm"):
        base = output_path
    md_path = f"{base}.md"
    html_path = f"{base}.html"

    md_content = generate_markdown_report(single_report, folder_report)
    html_content = generate_html_report(single_report, folder_report)

    parent = os.path.dirname(os.path.abspath(md_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(md_path, "w", encoding="utf-8") as fm:
        fm.write(md_content)
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html_content)
    return md_path, html_path


def export_pebear_documentation_bundle(
    output_path: str,
    single_report: Dict[str, Any],
) -> Tuple[str, str]:
    """Export a dedicated PE-bear & PE-sieve Structural Documentation bundle (.md + .html)."""
    scoped: Dict[str, Any] = {}
    for k in ("headers", "pesieve", "static", "drm_vs_malware", "system_audit"):
        if single_report.get(k):
            scoped[k] = single_report[k]
    return export_documentation_bundle(output_path, single_report=scoped, folder_report=None)

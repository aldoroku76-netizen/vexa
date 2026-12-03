"""Standalone print-ready corporate HTML & CSV forensic report exporter."""

import csv
import html
import os
import time
from typing import Any, Dict, List, Optional

from vexa.core.evidence_explainer import explain_forensic_findings
from vexa.core.mitre_mapper import map_to_mitre_attack
from vexa.win_forensics import classify_startup_and_defender_entries, sanitize_username_paths


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _derive_executive_summary(report_data: Dict[str, Any]) -> Dict[str, Any]:
    s = report_data.get("static") or {}
    h = report_data.get("headers") or {}
    drm = report_data.get("drm_vs_malware") or {}
    score = int(drm.get("malware_risk_score", 0) or 0)
    drm_score = int(drm.get("drm_confidence_score", 0) or 0)
    tier = str(drm.get("risk_tier") or "").upper()
    status_detail = str(drm.get("file_status_detail") or "")

    if tier in ("CRITICAL", "HIGH") or h.get("signature_tampered") or score >= 50:
        verdict = "HIGH-RISK THREAT"
        tone = "threat"
        actions = [
            "Do NOT execute the target binary on a production host; isolate inside a sandboxed VM.",
            "Inspect flagged IAT APIs, PE-sieve implants, and MITRE ATT&CK indicators below.",
            "Verify SHA-256 and Authenticode status against known publisher baselines.",
        ]
    elif drm_score >= 40 or s.get("denuvo_residual_likely") or status_detail == "UNSIGNED_APP_NO_PROOF":
        verdict = "COMMERCIAL DRM / VM PROTECTED"
        tone = "warn"
        actions = [
            "High entropy or virtualization patterns match commercial DRM/packers without confirmed malware proof.",
            "Validate SHA-256 reputation and monitor runtime memory/filesystem writes in a test environment.",
        ]
    else:
        verdict = "CLEAN"
        tone = "clean"
        actions = [
            "No verified malware indicators or high-risk tampering observed across completed layers.",
            "Retain Chain-of-Custody hashes and HTML audit trail for compliance records.",
        ]

    return {
        "verdict": verdict,
        "tone": tone,
        "risk_score": score,
        "drm_score": drm_score,
        "summary_text": str(drm.get("plain_summary") or "Forensic triage completed."),
        "actions": actions,
    }


def generate_corporate_html_report(
    report_data: Dict[str, Any],
    custody: Optional[Dict[str, Any]] = None,
) -> str:
    """Build a self-contained, print-ready corporate HTML forensic report."""
    from vexa.sec_auditor_core import BinarySecurityAuditor

    report_data = sanitize_username_paths(report_data or {})
    cust = sanitize_username_paths(custody or {})
    s = report_data.get("static") or {}
    h = report_data.get("headers") or {}
    p = report_data.get("pesieve") or {}
    sys_a = report_data.get("system_audit") or {}
    drm = report_data.get("drm_vs_malware") or {}
    iocs = report_data.get("string_iocs") or {}
    folder_rep = report_data.get("folder_triage") or {}
    mitre = report_data.get("mitre_attack") or map_to_mitre_attack(s, h, p, sys_a)
    findings = report_data.get("evidence_findings") or explain_forensic_findings(s, h, iocs, p, sys_a, report_data.get("unpack_result"))
    unpack_diff = report_data.get("unpack_diff") or ((report_data.get("unpack_result") or {}).get("diff") if isinstance(report_data.get("unpack_result"), dict) else None)
    snapshot = report_data.get("binary_snapshot") or BinarySecurityAuditor.build_binary_snapshot_table(report_data, folder_rep or None)
    three_way = report_data.get("three_way_attribution") or BinarySecurityAuditor.build_three_way_attribution(
        s, h, pesieve_data=p or None, system_data=sys_a or None, folder_report=folder_rep or None, string_iocs=iocs or None
    )

    case_id = cust.get("case_id") or f"CASE-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
    examiner = cust.get("examiner") or "DFIR Examiner"
    acq_utc = cust.get("acquisition_utc") or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    sha256 = cust.get("sha256") or s.get("sha256") or "-"
    md5 = cust.get("md5") or s.get("md5") or "-"
    imphash = cust.get("imphash") or h.get("imphash") or "-"

    exec_sum = _derive_executive_summary(report_data)

    mitre_rows = "\n".join(
        f"<tr><td><code>{_esc(m.get('technique_id'))}</code></td>"
        f"<td>{_esc(m.get('tactic'))}</td>"
        f"<td>{_esc(m.get('name'))}</td>"
        f"<td><span class='badge badge-{_esc(str(m.get('severity', 'LOW')).lower())}'>{_esc(m.get('severity'))}</span></td>"
        f"<td>{_esc(m.get('source_layer'))}</td>"
        f"<td>{_esc(m.get('evidence'))}</td></tr>"
        for m in mitre
    ) or "<tr><td colspan='6' class='muted'>No MITRE ATT&amp;CK techniques triggered.</td></tr>"

    sec_rows = "\n".join(
        f"<tr><td><code>{_esc(sec.get('name'))}</code></td>"
        f"<td><code>{_esc(sec.get('va'))}</code></td>"
        f"<td>{int(sec.get('vsize', 0)):,}</td>"
        f"<td>{int(sec.get('rsize', 0)):,}</td>"
        f"<td><code>{_esc(sec.get('perms'))}</code></td>"
        f"<td><div class='bar-wrap'><div class='bar-fill' style='width:{min(100, float(sec.get('entropy', 0.0)) / 8.0 * 100):.1f}%'></div></div>"
        f"<span>{_esc(sec.get('entropy'))}</span></td>"
        f"<td>{_esc(sec.get('verdict'))}</td></tr>"
        for sec in (s.get("sections") or [])
    ) or "<tr><td colspan='7' class='muted'>No PE sections audited.</td></tr>"

    iat_rows = "\n".join(
        f"<tr><td><code>{_esc(cat)}</code></td><td>{len(apis)}</td><td><code>{_esc(', '.join(str(a) for a in apis[:8]))}</code></td></tr>"
        for cat, apis in (h.get("flagged_iat") or {}).items()
    ) or "<tr><td colspan='3' class='muted'>No high-risk IAT categories flagged.</td></tr>"

    action_items = "".join(f"<li>{_esc(a)}</li>" for a in exec_sum["actions"])
    drm_ind = "".join(f"<li>{_esc(i)}</li>" for i in (drm.get("drm_indicators") or [])) or "<li class='muted'>None</li>"
    mal_ind = "".join(f"<li>{_esc(i)}</li>" for i in (drm.get("malware_indicators") or [])) or "<li class='muted'>None</li>"

    finding_cards = "\n".join(
        f"<div class='card' style='margin-bottom:10px;'>"
        f"<div style='display:flex; justify-content:space-between; align-items:center;'>"
        f"<strong>{_esc(f.get('title'))}</strong>"
        f"<span><span class='badge badge-{_esc(str(f.get('severity', 'INFO')).lower())}'>{_esc(f.get('severity'))}</span> "
        f"<code>{_esc(f.get('mitre_id'))}</code></span></div>"
        f"<p style='margin:8px 0;'>{_esc(f.get('why_suspicious'))}</p>"
        f"<div class='kv-label'>Concrete Evidence</div>"
        f"<ul>{''.join(f'<li><code>{_esc(ev)}</code></li>' for ev in (f.get('evidence') or []))}</ul>"
        f"<div class='kv-label'>False-Positive Calibration</div>"
        f"<p class='muted' style='margin:4px 0 0;'>{_esc(f.get('false_positive_context'))}</p>"
        f"</div>"
        for f in findings
    ) or "<div class='card muted'>No explainable evidence records generated.</div>"

    ioc_rows = "\n".join(
        f"<tr><td><code>{_esc(it.get('category'))}</code></td>"
        f"<td><code>{_esc(it.get('encoding'))}@{_esc(it.get('offset'))}</code></td>"
        f"<td>{_esc(it.get('rule'))}</td>"
        f"<td><code>{_esc(it.get('value'))}</code></td></tr>"
        for it in (iocs.get("items") or [])[:50]
    ) or "<tr><td colspan='4' class='muted'>No suspicious static strings or IOCs extracted.</td></tr>"

    xor_rows = "\n".join(
        f"<tr><td><code>{_esc(x.get('key_hex'))}</code></td>"
        f"<td><code>{_esc(x.get('section'))}@{_esc(x.get('file_offset'))}</code></td>"
        f"<td><code>{_esc(x.get('marker'))}</code></td>"
        f"<td><code>{_esc(x.get('decoded_preview'))}</code></td></tr>"
        for x in (iocs.get("xor_detections") or [])[:25]
    )

    xor_section = (
        f"<h3>Single-Byte XOR Obfuscation Detections</h3>"
        f"<table><thead><tr><th>Key</th><th>Section / Offset</th><th>Marker</th><th>Decoded Preview</th></tr></thead>"
        f"<tbody>{xor_rows}</tbody></table>"
        if xor_rows
        else ""
    )

    unpack_section = ""
    if isinstance(unpack_diff, dict):
        new_apis = ", ".join(str(a) for a in (unpack_diff.get("newly_revealed_apis") or [])[:25]) or "None"
        unpack_section = (
            "<h2>10. Before vs. After Static Unpack Diff</h2>"
            "<div class='card grid-custody'>"
            f"<div><div class='kv-label'>Entropy Before -> After</div><div class='kv-val'><code>{_esc(unpack_diff.get('entropy_before'))} -> {_esc(unpack_diff.get('entropy_after'))} (delta {_esc(unpack_diff.get('entropy_delta'))})</code></div></div>"
            f"<div><div class='kv-label'>Imported APIs Before -> After</div><div class='kv-val'><code>{_esc(unpack_diff.get('api_count_before'))} -> {_esc(unpack_diff.get('api_count_after'))}</code></div></div>"
            f"<div><div class='kv-label'>Newly Revealed Critical/High Findings</div><div class='kv-val'><code>{len(unpack_diff.get('newly_revealed_findings') or [])}</code></div></div>"
            f"<div style='grid-column:span 3;'><div class='kv-label'>Sample Newly Revealed APIs</div><div class='kv-val'><code>{_esc(new_apis)}</code></div></div>"
            "</div>"
        )

    proxy_str = ", ".join(snapshot.get("detected_proxy_dlls") or []) or "None"
    cat_drm = three_way.get("commercial_anti_tamper_traits") or {}
    cat_crack = three_way.get("crack_bypass_regressions") or {}
    cat_mal = three_way.get("true_malware_iocs") or {}
    drm_3_li = "".join(f"<li>{_esc(x)}</li>" for x in (cat_drm.get("items") or []))
    crack_3_li = "".join(f"<li>{_esc(x)}</li>" for x in (cat_crack.get("items") or []))
    mal_3_li = "".join(f"<li>{_esc(x)}</li>" for x in (cat_mal.get("items") or []))

    ps_class = BinarySecurityAuditor.classify_pesieve_result(p) if p else "Not Run"
    ps_dur = p.get("scan_duration_seconds") if isinstance(p, dict) else None
    ps_lim = (p.get("timeout_limit_seconds") if isinstance(p, dict) else None) or 150
    ps_dur_str = f"{ps_dur}s / {ps_lim}s limit" if ps_dur is not None else f"- / {ps_lim}s limit"

    posture = sys_a.get("security_posture") or {}
    k_drv = sys_a.get("kernel_drivers") or {}
    ac_drvs = k_drv.get("anti_cheat_drivers") or []
    reg_cls = sys_a.get("registry_classification") or classify_startup_and_defender_entries(
        sys_a.get("registry_persistence"), target_path=str(s.get("file_path") or folder_rep.get("folder_path") or "")
    )
    susp_start = reg_cls.get("suspicious_or_game_related_startup") or []
    benign_start = reg_cls.get("benign_standard_startup") or []
    susp_excl = reg_cls.get("game_or_suspicious_defender_exclusions") or []
    other_excl = reg_cls.get("other_defender_exclusions") or []
    ac_rows = "".join(
        f"<li><b>{_esc(a.get('anti_cheat_vendor'))}</b>: <code>{_esc(a.get('name'))}</code> [{_esc(a.get('signature_status'))}] - <code>{_esc(a.get('path'))}</code></li>"
        for a in ac_drvs[:8]
    )
    susp_start_li = "".join(
        f"<li><code>{_esc(x.get('hive'))}:{_esc(x.get('name'))}</code> = <code>{_esc(x.get('value'))}</code> [{_esc(x.get('reason'))}]</li>"
        for x in susp_start[:8]
    ) or "<li class='muted'>None detected</li>"
    susp_excl_li = "".join(
        f"<li><code>{_esc(x.get('hive'))}</code>: <code>{_esc(x.get('path'))}</code> [{_esc(x.get('reason'))}]</li>"
        for x in susp_excl[:8]
    ) or "<li class='muted'>None detected</li>"
    benign_summary = ", ".join(str(x.get("name", "-")) for x in benign_start[:10]) or "None"

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VEXA Enterprise Forensic Report - {_esc(case_id)}</title>
<style>
  :root {{
    --bg: #09090B; --surface: #121215; --elevated: #18181B; --border: #27272A;
    --fg: #FAFAFA; --muted: #A1A1AA; --lime: #CCFF00; --warn: #F59E0B; --danger: #EF4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 32px; background: var(--bg); color: var(--fg); font-family: "Inter", "Segoe UI", system-ui, sans-serif; line-height: 1.5; }}
  code, pre {{ font-family: "JetBrains Mono", "Consolas", monospace; font-size: 12px; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
  .brand {{ font-size: 13px; letter-spacing: 0.08em; color: var(--lime); font-weight: 600; }}
  h1 {{ margin: 4px 0 0; font-size: 24px; font-weight: 600; }}
  h2 {{ margin: 28px 0 12px; font-size: 16px; font-weight: 600; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 20px; margin-bottom: 16px; }}
  .verdict-clean {{ border-left: 4px solid var(--lime); }}
  .verdict-warn {{ border-left: 4px solid var(--warn); }}
  .verdict-threat {{ border-left: 4px solid var(--danger); }}
  .grid-custody {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }}
  .kv-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .kv-val {{ font-size: 13px; margin-top: 2px; word-break: break-all; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); font-size: 13px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ background: var(--elevated); color: var(--muted); font-weight: 500; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge-critical, .badge-high {{ background: rgba(239,68,68,0.18); color: #FCA5A5; border: 1px solid var(--danger); }}
  .badge-medium {{ background: rgba(245,158,11,0.18); color: #FCD34D; border: 1px solid var(--warn); }}
  .badge-low, .badge-info {{ background: rgba(204,255,0,0.14); color: var(--lime); border: 1px solid var(--lime); }}
  .bar-wrap {{ width: 90px; height: 8px; background: var(--elevated); display: inline-block; vertical-align: middle; margin-right: 8px; border-radius: 2px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: var(--lime); }}
  .split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  .split-3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }}
  .muted {{ color: var(--muted); }}
  @media print {{
    body {{ background: #FFFFFF; color: #111827; padding: 16px; }}
    .card, table {{ background: #FFFFFF; border-color: #D1D5DB; }}
    th {{ background: #F3F4F6; color: #374151; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="brand">VEXA ENTERPRISE DIGITAL FORENSIC HUB v4.3.0</div>
      <h1>Forensic Examination Report</h1>
    </div>
    <div class="muted">Generated: {_esc(acq_utc)}</div>
  </div>

  <h2>1. Executive Verdict</h2>
  <div class="card verdict-{_esc(exec_sum['tone'])}">
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <div>
        <div class="kv-label">Classification Verdict</div>
        <div style="font-size:20px; font-weight:600; margin-top:4px;">{_esc(exec_sum['verdict'])}</div>
      </div>
      <div style="text-align:right;">
        <div class="kv-label">Threat Risk Score</div>
        <div style="font-size:24px; font-weight:600;">{exec_sum['risk_score']} / 100</div>
      </div>
    </div>
    <p>{_esc(exec_sum['summary_text'])}</p>
    <div class="kv-label">Recommended Next Actions</div>
    <ul>{action_items}</ul>
  </div>

  <h2>2. Binary &amp; Directory Snapshot Table &amp; Chain-of-Custody</h2>
  <div class="card grid-custody">
    <div><div class="kv-label">Case ID</div><div class="kv-val"><code>{_esc(case_id)}</code></div></div>
    <div><div class="kv-label">Examiner / Analyst</div><div class="kv-val">{_esc(examiner)}</div></div>
    <div><div class="kv-label">Acquisition UTC</div><div class="kv-val"><code>{_esc(acq_utc)}</code></div></div>
    <div><div class="kv-label">Target File</div><div class="kv-val"><code>{_esc(s.get('file_path') or '-')}</code></div></div>
    <div><div class="kv-label">MD5</div><div class="kv-val"><code>{_esc(md5)}</code></div></div>
    <div><div class="kv-label">Imphash</div><div class="kv-val"><code>{_esc(imphash)}</code></div></div>
    <div style="grid-column: span 3;"><div class="kv-label">SHA-256</div><div class="kv-val"><code>{_esc(sha256)}</code></div></div>
  </div>
  <table>
    <thead><tr><th>Research Metric</th><th>Observed Value</th></tr></thead>
    <tbody>
      <tr><td><b>Target Game / Folder</b></td><td><code>{_esc(snapshot.get('target_game_or_folder') or '-')}</code></td></tr>
      <tr><td><b>Focused EXE Size</b></td><td><code>{int(snapshot.get('focused_exe_size_bytes', 0) or 0):,} B</code> (<b>{_esc(snapshot.get('focused_exe_size_mb', 0.0))} MB</b>)</td></tr>
      <tr><td><b>Compile Timestamp (UTC)</b></td><td><code>{_esc(snapshot.get('compile_timestamp_utc') or '-')}</code></td></tr>
      <tr><td><b>Authenticode Signer &amp; Status</b></td><td><b>{_esc(snapshot.get('authenticode_status') or '-')}</b> (<code>{_esc(snapshot.get('authenticode_signer') or 'None')}</code>)</td></tr>
      <tr><td><b>Overall Entropy</b></td><td><code>{_esc(snapshot.get('overall_entropy', 0.0))} / 8.0</code></td></tr>
      <tr><td><b>RWX Section Count &amp; Total Size</b></td><td><b>{_esc(snapshot.get('rwx_section_count', 0))}</b> section(s) / <code>{int(snapshot.get('rwx_section_total_bytes', 0) or 0):,} B</code> ({_esc(snapshot.get('rwx_section_total_mb', 0.0))} MB)</td></tr>
      <tr><td><b>Exploit Mitigations</b></td><td><code>{_esc(snapshot.get('exploit_mitigations_summary') or '-')}</code></td></tr>
      <tr><td><b>Total PEs vs. Unsigned PEs</b></td><td><b>{_esc(snapshot.get('total_pes_scanned', 0))}</b> total / <b>{_esc(snapshot.get('unsigned_pes_count', 0))}</b> unsigned</td></tr>
      <tr><td><b>Detected Proxy DLLs</b></td><td><code>{_esc(proxy_str)}</code></td></tr>
    </tbody>
  </table>

  <h2>2B. Three-Way Heuristic Attribution Breakdown ({_esc(three_way.get('dominant_attribution') or '-')})</h2>
  <div class="split-3">
    <div class="card">
      <div class="kv-label">Commercial Anti-Tamper Traits ({_esc(cat_drm.get('count', 0))})</div>
      <ul>{drm_3_li}</ul>
    </div>
    <div class="card">
      <div class="kv-label">Crack / Bypass Security Regressions ({_esc(cat_crack.get('count', 0))})</div>
      <ul>{crack_3_li}</ul>
    </div>
    <div class="card">
      <div class="kv-label">True Malware / Host Compromise IOCs ({_esc(cat_mal.get('count', 0))})</div>
      <ul>{mal_3_li}</ul>
    </div>
  </div>

  <h2>3. MITRE ATT&amp;CK Mapping</h2>
  <table>
    <thead><tr><th>Technique ID</th><th>Tactic</th><th>Name</th><th>Severity</th><th>Layer</th><th>Evidence</th></tr></thead>
    <tbody>{mitre_rows}</tbody>
  </table>

  <h2>4. PE Section Entropy &amp; Permissions</h2>
  <table>
    <thead><tr><th>Section</th><th>VA</th><th>VSize</th><th>RawSize</th><th>Perms</th><th>Entropy</th><th>Classification</th></tr></thead>
    <tbody>{sec_rows}</tbody>
  </table>

  <h2>5. Flagged Import Address Table (IAT) Findings</h2>
  <table>
    <thead><tr><th>Category</th><th>Count</th><th>Sample APIs</th></tr></thead>
    <tbody>{iat_rows}</tbody>
  </table>

  <h2>6. DRM vs Malware Matrix</h2>
  <div class="split">
    <div class="card">
      <div class="kv-label">DRM / Virtualization Indicators ({exec_sum['drm_score']}/100)</div>
      <ul>{drm_ind}</ul>
    </div>
    <div class="card">
      <div class="kv-label">Threat / Exploit Surface Indicators ({exec_sum['risk_score']}/100)</div>
      <ul>{mal_ind}</ul>
    </div>
  </div>

  <h2>7. Layer 3 Runtime Scan &amp; Layer 4 Windows Security Posture</h2>
  <div class="split">
    <div class="card">
      <div class="kv-label">PE-sieve Live Memory Classification</div>
      <ul>
        <li><b>Status / Classification</b>: <code>{_esc(p.get('status') or 'not_run')}</code> - <b>{_esc(ps_class)}</b></li>
        <li><b>Scan Duration</b>: <code>{_esc(ps_dur_str)}</code></li>
        <li><b>Dump Directory</b>: <code>{_esc(p.get('dump_dir') or '-')}</code></li>
      </ul>
      <div class="kv-label" style="margin-top:10px;">Windows Security Posture &amp; Active Drivers</div>
      <ul>
        <li><b>Posture Verdict</b>: <code>{_esc(posture.get('posture_verdict') or '-')}</code></li>
        <li><b>Secure Boot</b>: <code>{_esc(posture.get('secure_boot_status') or posture.get('secure_boot_enabled'))}</code> ({_esc(posture.get('secure_boot_source') or '-')})</li>
        <li><b>VBS / HVCI</b>: VBS=<code>{_esc(posture.get('vbs_status') or posture.get('vbs_enabled'))}</code> | HVCI=<code>{_esc(posture.get('hvci_status') or posture.get('hvci_memory_integrity_enabled'))}</code></li>
        <li><b>Active Drivers</b>: {_esc(k_drv.get('total_loaded_drivers', 0))} total | Anti-Cheat: {len(ac_drvs)} | Unsigned: {len(k_drv.get('unsigned_or_tampered_drivers', []))}</li>
      </ul>
      {f"<ul>{ac_rows}</ul>" if ac_rows else ""}
    </div>
    <div class="card">
      <div class="kv-label">Startup &amp; Defender Persistence Analysis (Noise-Filtered)</div>
      <div style="margin-top:6px;"><b>Suspicious / Game-Path Startup Keys ({len(susp_start)})</b></div>
      <ul>{susp_start_li}</ul>
      <div><b>Game-Path / Broad Defender Exclusions ({len(susp_excl)})</b></div>
      <ul>{susp_excl_li}</ul>
      <div class="muted">Benign Standard Startup Apps Filtered ({len(benign_start)}): <code>{_esc(benign_summary)}</code> | Other Exclusions: {len(other_excl)}</div>
    </div>
  </div>

  <h2>8. Why Flagged? Explainable Forensic Evidence</h2>
  {finding_cards}

  <h2>9. Suspicious Strings, IOCs &amp; Single-Byte XOR Detections</h2>
  <table>
    <thead><tr><th>Category</th><th>Offset</th><th>Rule</th><th>Extracted Value</th></tr></thead>
    <tbody>{ioc_rows}</tbody>
  </table>
  {xor_section}

  {unpack_section}
</div>
</body>
</html>
"""
    return sanitize_username_paths(html_body)


def export_corporate_html_report(
    out_path: str,
    report_data: Dict[str, Any],
    custody: Optional[Dict[str, Any]] = None,
) -> str:
    """Write self-contained corporate HTML forensic report to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    html_body = generate_corporate_html_report(report_data, custody=custody)
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write(html_body)
    return abs_out


def export_csv_summary(out_path: str, report_data: Dict[str, Any]) -> str:
    """Export directory triage rows or single-PE section summary to CSV."""
    report_data = sanitize_username_paths(report_data or {})
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    folder_files: List[Dict[str, Any]] = (report_data.get("folder_triage") or {}).get("files") or []
    with open(abs_out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        if folder_files:
            writer.writerow(["RelativePath", "Type", "RiskScore", "Tier", "StatusDetail", "Signature", "Entropy", "SHA256", "Findings"])
            for item in folder_files:
                writer.writerow([
                    item.get("relative_path") or item.get("file_name") or "",
                    item.get("kind") or "",
                    item.get("risk_score", 0),
                    item.get("risk_tier") or "",
                    item.get("file_status_detail") or "",
                    item.get("signature_status") or "",
                    item.get("overall_entropy", ""),
                    item.get("sha256") or "",
                    "; ".join(item.get("findings") or []),
                ])
        else:
            s = report_data.get("static") or {}
            writer.writerow(["FilePath", "SHA256", "Section", "VA", "VSize", "RawSize", "Perms", "Entropy", "Verdict"])
            for sec in s.get("sections") or []:
                writer.writerow([
                    s.get("file_path") or "",
                    s.get("sha256") or "",
                    sec.get("name") or "",
                    sec.get("va") or "",
                    sec.get("vsize", 0),
                    sec.get("rsize", 0),
                    sec.get("perms") or "",
                    sec.get("entropy", 0.0),
                    sec.get("verdict") or "",
                ])
    return abs_out

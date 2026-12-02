"""MITRE ATT&CK auto-mapping for PE static, runtime, and OS forensic telemetry."""

from typing import Any, Dict, List, Optional


def _add_technique(
    out: Dict[str, Dict[str, Any]],
    technique_id: str,
    tactic: str,
    name: str,
    severity: str,
    evidence: str,
    source_layer: str,
) -> None:
    existing = out.get(technique_id)
    if existing is None:
        out[technique_id] = {
            "technique_id": technique_id,
            "tactic": tactic,
            "name": name,
            "severity": severity,
            "evidence": [evidence],
            "source_layers": [source_layer],
        }
    else:
        if evidence not in existing["evidence"]:
            existing["evidence"].append(evidence)
        if source_layer not in existing["source_layers"]:
            existing["source_layers"].append(source_layer)


def map_to_mitre_attack(
    static_res: Optional[Dict[str, Any]] = None,
    hdr_res: Optional[Dict[str, Any]] = None,
    pesieve_res: Optional[Dict[str, Any]] = None,
    sys_res: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Map VEXA forensic findings across Layers 1-4 to MITRE ATT&CK techniques."""
    h = hdr_res or {}
    p = pesieve_res or {}
    sys_a = sys_res or {}

    mapped: Dict[str, Dict[str, Any]] = {}

    # Layer 2: Flagged IAT Categories & Proof Xrefs
    flagged_iat = h.get("flagged_iat") or {}
    for cat, apis in flagged_iat.items():
        if not apis:
            continue
        api_preview = ", ".join(str(a) for a in apis[:5])
        cat_l = cat.lower()
        if "injection" in cat_l or "process" in cat_l:
            _add_technique(
                mapped,
                "T1055",
                "Defense Evasion / Privilege Escalation",
                "Process Injection",
                "HIGH",
                f"Flagged IAT ({cat}): {api_preview}",
                "Layer 2 (IAT)",
            )
        if "ransom" in cat_l or "crypto_file" in cat_l:
            _add_technique(
                mapped,
                "T1486",
                "Impact",
                "Data Encrypted for Impact",
                "CRITICAL",
                f"Flagged IAT ({cat}): {api_preview}",
                "Layer 2 (IAT)",
            )
        if "credential" in cat_l or "phishing" in cat_l:
            _add_technique(
                mapped,
                "T1555",
                "Credential Access",
                "Credentials from Password Stores",
                "HIGH",
                f"Flagged IAT ({cat}): {api_preview}",
                "Layer 2 (IAT)",
            )
        if "privilege" in cat_l or "persistence" in cat_l:
            _add_technique(
                mapped,
                "T1547.001",
                "Persistence / Privilege Escalation",
                "Registry Run Keys / Startup Folder",
                "MEDIUM",
                f"Flagged IAT ({cat}): {api_preview}",
                "Layer 2 (IAT)",
            )
        if "anti_debug" in cat_l or "evasion" in cat_l:
            _add_technique(
                mapped,
                "T1622",
                "Defense Evasion / Discovery",
                "Debugger Evasion",
                "MEDIUM",
                f"Anti-debug IAT ({cat}): {api_preview}",
                "Layer 2 (IAT)",
            )

    # Layer 2: TLS Callbacks & Debugger Evasion
    tls_cbs = [cb for cb in (h.get("tls_callbacks") or []) if cb and str(cb) != "None"]
    if tls_cbs:
        _add_technique(
            mapped,
            "T1622",
            "Defense Evasion / Discovery",
            "Debugger Evasion",
            "MEDIUM",
            f"{len(tls_cbs)} pre-EntryPoint TLS callback(s) registered ({', '.join(str(x) for x in tls_cbs[:3])})",
            "Layer 2 (TLS)",
        )

    # Layer 2: Evidence Proofs (Ransomware shadow deletion, stealer webhooks, etc.)
    for proof in h.get("evidence_proofs") or []:
        pid = str(proof.get("proof_id", "")).upper()
        detail = str(proof.get("detail") or proof.get("summary") or pid)
        if "HOSTILE_CMD" in pid or "SHADOW" in detail.upper() or "VSSADMIN" in detail.upper():
            _add_technique(
                mapped,
                "T1486",
                "Impact",
                "Data Encrypted for Impact",
                "CRITICAL",
                f"Verified string proof: {detail[:140]}",
                "Layer 2 (Proofs)",
            )
        if "STEALER" in pid:
            _add_technique(
                mapped,
                "T1555",
                "Credential Access",
                "Credentials from Password Stores",
                "CRITICAL",
                f"Verified credential/exfil proof: {detail[:140]}",
                "Layer 2 (Proofs)",
            )

    # Layer 3: PE-sieve In-Memory Modifications
    ps_rep = p.get("report") if isinstance(p.get("report"), dict) else {}
    mod_summary = ps_rep.get("modified") if isinstance(ps_rep.get("modified"), dict) else {}
    implanted_pe = int(mod_summary.get("implanted_pe", 0) or 0)
    implanted_shc = int(mod_summary.get("implanted_shc", 0) or 0)
    patched = int(mod_summary.get("patched", 0) or 0)
    iat_hooked = int(mod_summary.get("iat_hooked", 0) or 0)
    replaced = int(mod_summary.get("replaced", 0) or 0)
    if implanted_pe or implanted_shc or patched or iat_hooked or replaced:
        _add_technique(
            mapped,
            "T1055",
            "Defense Evasion / Privilege Escalation",
            "Process Injection",
            "CRITICAL" if (implanted_pe or implanted_shc or replaced) else "HIGH",
            (
                f"PE-sieve runtime anomalies: patched={patched}, iat_hooked={iat_hooked}, "
                f"replaced={replaced}, implanted_pe={implanted_pe}, implanted_shc={implanted_shc}"
            ),
            "Layer 3 (PE-sieve)",
        )

    # Layer 4: Registry Run Keys & Defender Exclusions
    reg_entries = sys_a.get("registry_persistence") or []
    defender_hits = []
    run_hits = []
    for entry in reg_entries:
        if isinstance(entry, dict):
            src = str(entry.get("hive_key") or entry.get("source") or "")
            val = str(entry.get("value") or entry.get("name") or "")
        else:
            src = str(entry)
            val = str(entry)
        if "defender" in src.lower() or "exclusion" in src.lower():
            defender_hits.append(f"{src}: {val}" if src != val else src)
        elif "run" in src.lower():
            run_hits.append(f"{src}: {val}" if src != val else src)

    if run_hits:
        _add_technique(
            mapped,
            "T1547.001",
            "Persistence / Privilege Escalation",
            "Registry Run Keys / Startup Folder",
            "MEDIUM",
            f"Startup registry entries observed ({len(run_hits)}): {run_hits[0][:100]}",
            "Layer 4 (Registry)",
        )
    if defender_hits:
        _add_technique(
            mapped,
            "T1562.001",
            "Defense Evasion",
            "Impair Defenses: Disable or Modify Tools",
            "HIGH",
            f"Defender exclusion(s) present ({len(defender_hits)}): {defender_hits[0][:100]}",
            "Layer 4 (Defender)",
        )

    posture = sys_a.get("security_posture") or {}
    if posture and (posture.get("test_signing_enabled") or posture.get("no_integrity_checks")):
        _add_technique(
            mapped,
            "T1562.001",
            "Defense Evasion",
            "Impair Defenses: Disable or Modify Tools",
            "HIGH",
            f"Weakened boot posture (TestSigning={posture.get('test_signing_enabled')}, NoIntegrityChecks={posture.get('no_integrity_checks')})",
            "Layer 4 (Posture)",
        )

    # Sort highest severity first
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    result: List[Dict[str, Any]] = []
    for item in mapped.values():
        result.append({
            "technique_id": item["technique_id"],
            "tactic": item["tactic"],
            "name": item["name"],
            "severity": item["severity"],
            "evidence": " | ".join(item["evidence"]),
            "source_layer": ", ".join(item["source_layers"]),
        })
    result.sort(key=lambda r: (sev_order.get(r["severity"], 9), r["technique_id"]))
    return result

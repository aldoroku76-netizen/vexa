"""Explainable forensic evidence engine converting raw telemetry into ForensicFinding records."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class ForensicFinding:
    """Human-readable, proof-backed forensic finding with false-positive calibration context."""

    id: str
    title: str
    severity: str
    mitre_id: str
    why_suspicious: str
    evidence: List[str] = field(default_factory=list)
    false_positive_context: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _norm_api_map(hdr_res: Dict[str, Any]) -> Dict[str, str]:
    """Return lowercase-to-original API lookup combining imported_apis and flagged_iat."""
    api_map: Dict[str, str] = {}
    for api in hdr_res.get("imported_apis") or []:
        s = str(api)
        api_map[s.lower()] = s
    for apis in (hdr_res.get("flagged_iat") or {}).values():
        for entry in apis or []:
            s = str(entry)
            short = s.split("!", 1)[-1]
            api_map.setdefault(short.lower(), s)
    return api_map


def _match_any(api_map: Dict[str, str], candidates: Set[str]) -> List[str]:
    hits: List[str] = []
    for key, original in api_map.items():
        if key in candidates or any(key.startswith(c) for c in candidates):
            hits.append(original)
    return sorted(set(hits))


def explain_forensic_findings(
    static_res: Optional[Dict[str, Any]] = None,
    hdr_res: Optional[Dict[str, Any]] = None,
    string_iocs: Optional[Dict[str, Any]] = None,
    pesieve_res: Optional[Dict[str, Any]] = None,
    sys_res: Optional[Dict[str, Any]] = None,
    unpack_res: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Build structured 'Why Flagged?' ForensicFinding explanations and behavioral API chains."""
    s = static_res or {}
    h = hdr_res or {}
    iocs = string_iocs or {}
    cats = iocs.get("categories") or {}
    xor_hits = iocs.get("xor_detections") or []
    p = pesieve_res or {}
    sys_a = sys_res or {}
    unp = unpack_res or {}

    findings: List[ForensicFinding] = []
    api_map = _norm_api_map(h)

    # 1. Process Injection Behavioral Chain
    open_proc = _match_any(api_map, {"openprocess", "ntopenprocess"})
    alloc_mem = _match_any(api_map, {"virtualallocex", "ntallocatevirtualmemory"})
    write_mem = _match_any(api_map, {"writeprocessmemory", "ntwritevirtualmemory"})
    exec_remote = _match_any(api_map, {"createremotethread", "ntcreatethreadex", "queueuserapc"})
    inj_all = open_proc + alloc_mem + write_mem + exec_remote

    if open_proc and alloc_mem and write_mem and exec_remote:
        findings.append(
            ForensicFinding(
                id="CHAIN-PROC-INJECTION",
                title="Remote Process Code Injection Chain",
                severity="CRITICAL",
                mitre_id="T1055",
                why_suspicious=(
                    "This binary imports the complete 4-stage Windows remote memory injection sequence "
                    "(opening another process handle, allocating executable memory inside it, writing payload bytes, "
                    "and spawning a remote execution thread). Malware uses this sequence to execute hidden payloads "
                    "inside trusted Windows processes such as explorer.exe or svchost.exe."
                ),
                evidence=[f"Matched IAT Chain: {', '.join(inj_all)}"],
                false_positive_context=(
                    "Diagnostic debuggers, game overlays (Steam/Discord), or anti-cheat drivers occasionally import "
                    "process inspection APIs, but legitimate software rarely pairs WriteProcessMemory with CreateRemoteThread unless injecting code."
                ),
            )
        )
    elif len([grp for grp in (open_proc, alloc_mem, write_mem, exec_remote) if grp]) >= 2:
        findings.append(
            ForensicFinding(
                id="CHAIN-PROC-INJECTION-PARTIAL",
                title="Partial Process Memory Manipulation APIs",
                severity="HIGH",
                mitre_id="T1055",
                why_suspicious=(
                    "Multiple cross-process memory modification APIs coexist in the Import Address Table, "
                    "indicating the binary can write or allocate memory inside external Windows processes."
                ),
                evidence=[f"Matched IAT APIs: {', '.join(inj_all)}"],
                false_positive_context=(
                    "Crash dumpers, debuggers, and DRM memory guards may import OpenProcess or WriteProcessMemory."
                ),
            )
        )

    # 2. Process Hollowing Behavioral Chain
    create_proc = _match_any(api_map, {"createprocessa", "createprocessw", "createprocessinternal"})
    unmap_sec = _match_any(api_map, {"ntunmapviewofsection", "zwunmapviewofsection"})
    set_ctx = _match_any(api_map, {"setthreadcontext", "wow64setthreadcontext"})
    resume_th = _match_any(api_map, {"resumethread", "ntresumethread"})
    if create_proc and unmap_sec and write_mem and set_ctx and resume_th:
        hollow_apis = create_proc + unmap_sec + write_mem + set_ctx + resume_th
        findings.append(
            ForensicFinding(
                id="CHAIN-PROC-HOLLOWING",
                title="Process Hollowing Behavioral Chain",
                severity="CRITICAL",
                mitre_id="T1055.012",
                why_suspicious=(
                    "Imports cover the classic Process Hollowing execution pattern: launching a suspended process, "
                    "unmapping its legitimate code image, overwriting memory with a malicious PE, redirecting thread EIP/RIP, "
                    "and resuming execution disguised as a benign system binary."
                ),
                evidence=[f"Matched Hollowing Chain: {', '.join(hollow_apis)}"],
                false_positive_context=(
                    "Standard applications, installers, and commercial Denuvo/VMProtect DRM do NOT unmap and replace suspended child process sections."
                ),
            )
        )

    # 3. Ransomware Encryption & Recovery Sabotage Chain
    crypto_apis = _match_any(api_map, {"cryptencrypt", "bcryptencrypt", "cryptgenkey", "cryptacquirecontext"})
    enum_apis = _match_any(api_map, {"findfirstfilea", "findfirstfilew", "findnextfilea", "findnextfilew"})
    ransom_strs = cats.get("ransomware_tampering") or []
    proof_ransom = [
        p_item.get("detail") or p_item.get("proof_id")
        for p_item in (h.get("evidence_proofs") or [])
        if "HOSTILE_CMD" in str(p_item.get("proof_id", "")).upper()
    ]
    if (crypto_apis and enum_apis and (ransom_strs or proof_ransom)) or ransom_strs:
        ev = []
        if crypto_apis:
            ev.append(f"Crypto APIs: {', '.join(crypto_apis[:6])}")
        if enum_apis:
            ev.append(f"File Enumeration APIs: {', '.join(enum_apis[:6])}")
        for r_item in ransom_strs[:6]:
            ev.append(f"{r_item.get('encoding')}@{r_item.get('offset')}: {r_item.get('value')}")
        for pr in proof_ransom[:4]:
            ev.append(f"Proof: {pr}")
        findings.append(
            ForensicFinding(
                id="CHAIN-RANSOMWARE",
                title="Ransomware Encryption & Recovery Sabotage Chain" if (crypto_apis and enum_apis) else "Shadow Copy / Defender Recovery Tampering Strings",
                severity="CRITICAL",
                mitre_id="T1486",
                why_suspicious=(
                    "Detected Windows backup/shadow-copy deletion or Defender tampering commands paired with file enumeration or encryption primitives. "
                    "Ransomware deletes Volume Shadow Copies (vssadmin/wbadmin/bcdedit) so victims cannot restore encrypted files."
                ),
                evidence=ev,
                false_positive_context=(
                    "Enterprise backup agents legitimately invoke VSS APIs, not 'vssadmin delete shadows /all /quiet' shell commands alongside unverified executables."
                ),
            )
        )

    # 4. Credential / Browser Stealer Behavioral Chain
    cred_apis = _match_any(api_map, {"cryptunprotectdata", "vaultenumerateitems", "credenumeratew", "credenumeratea"})
    stealer_strs = cats.get("credential_stealer") or []
    if cred_apis and stealer_strs:
        ev = [f"Credential APIs: {', '.join(cred_apis[:6])}"]
        ev.extend(f"{x.get('encoding')}@{x.get('offset')}: {x.get('value')}" for x in stealer_strs[:6])
        findings.append(
            ForensicFinding(
                id="CHAIN-CRED-STEALER",
                title="Credential & Browser Wallet Stealer Chain",
                severity="CRITICAL",
                mitre_id="T1555",
                why_suspicious=(
                    "Combines Windows DPAPI/Vault decryption calls (CryptUnprotectData / VaultEnumerateItems) with references to browser credential databases, "
                    "crypto wallets, or token storage directories."
                ),
                evidence=ev,
                false_positive_context=(
                    "Browsers themselves use CryptUnprotectData internally; third-party unsigned binaries targeting external AppData\\Login Data paths are high-confidence stealers."
                ),
            )
        )
    elif stealer_strs:
        findings.append(
            ForensicFinding(
                id="IOC-STEALER-TARGETS",
                title="Browser Cookie / Wallet Path Strings Observed",
                severity="HIGH",
                mitre_id="T1555",
                why_suspicious="Binary contains literal file-path references associated with browser password stores, Discord tokens, or crypto wallets.",
                evidence=[f"{x.get('encoding')}@{x.get('offset')}: {x.get('value')}" for x in stealer_strs[:6]],
                false_positive_context="Diagnostic log collectors or browser migration utilities may reference AppData paths.",
            )
        )

    # 5. Anti-Analysis / Packer Evasion Chain
    overall_entropy = float(s.get("overall_entropy", 0.0) or 0.0)
    imp_count = int(h.get("imported_api_count", 0) or 0)
    dyn_apis = _match_any(api_map, {"getprocaddress", "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw"})
    signed_valid = bool(h.get("authenticode_valid"))
    if overall_entropy > 7.2 and 0 < imp_count < 15 and dyn_apis:
        sev = "MEDIUM" if signed_valid or s.get("denuvo_residual_likely") else "HIGH"
        findings.append(
            ForensicFinding(
                id="CHAIN-PACKER-EVASION",
                title="Packed Binary with Minimal Imports & Dynamic API Resolution",
                severity=sev,
                mitre_id="T1027",
                why_suspicious=(
                    f"High overall entropy ({overall_entropy}/8.0), minimal static IAT ({imp_count} imported APIs), and dynamic loader calls "
                    "indicate runtime unpacking or obfuscation that hides real behavior until execution."
                ),
                evidence=[
                    f"Overall Shannon Entropy: {overall_entropy}/8.0",
                    f"Static Imported API Count: {imp_count}",
                    f"Dynamic Loader APIs: {', '.join(dyn_apis[:4])}",
                ],
                false_positive_context=(
                    "Commercial DRM systems (Denuvo, VMProtect, Themida) and self-extracting installers share this exact high-entropy + sparse-IAT profile. "
                    "Use the Static Unpacker or verify Authenticode signature before classifying as malicious."
                ),
            )
        )

    # Authenticode Tampering & RWX Sections
    if h.get("signature_tampered"):
        findings.append(
            ForensicFinding(
                id="HDR-SIG-TAMPERED",
                title="Invalid or Tampered Authenticode Digital Signature",
                severity="CRITICAL",
                mitre_id="T1553.002",
                why_suspicious="The binary claims an Authenticode signature directory, but WinVerifyTrust verification failed or detected hash mismatch.",
                evidence=[f"Status: {h.get('signature_status')}", f"WinError: {h.get('signature_winerror')}"],
                false_positive_context="Never normal for production signed software; occurs when binaries are patched, trojanized, or self-modified.",
            )
        )

    rwx = h.get("rwx_sections") or []
    if rwx:
        findings.append(
            ForensicFinding(
                id="HDR-RWX-SECTIONS",
                title="Writable & Executable (RWX) PE Sections Present",
                severity="HIGH",
                mitre_id="T1055",
                why_suspicious="Sections marked both WRITE and EXECUTE allow self-modifying stubs or unpacked shellcode execution without VirtualProtect transitions.",
                evidence=[f"RWX Section(s): {', '.join(rwx)}"],
                false_positive_context="UPX, VMProtect, and legacy packers intentionally mark decompression stubs RWX; unpack and re-audit to verify underlying code.",
            )
        )

    # Single-byte XOR Detections
    if xor_hits:
        findings.append(
            ForensicFinding(
                id="IOC-SINGLE-BYTE-XOR",
                title="Single-Byte XOR Obfuscated Strings / PE Stub Detected",
                severity="HIGH",
                mitre_id="T1027",
                why_suspicious="High-entropy bytes decoded via single-byte XOR reveal embedded URLs, PowerShell commands, or hidden PE DOS stubs obfuscated to evade plain string scanners.",
                evidence=[
                    f"Key {x.get('key_hex')} ({x.get('section')}@{x.get('file_offset')}): '{x.get('marker')}' -> {x.get('decoded_preview')}"
                    for x in xor_hits[:6]
                ],
                false_positive_context="Rarely coincidental for long markers like DOS stubs or full URLs, though short keys on compressed streams should be inspected.",
            )
        )

    # Embedded / Carved Payloads
    carved = (unp.get("carved_payloads") or []) if isinstance(unp, dict) else []
    if carved:
        findings.append(
            ForensicFinding(
                id="UNP-EMBEDDED-PAYLOADS",
                title=f"Embedded Payloads Carved from Overlay / Resources ({len(carved)})",
                severity="HIGH",
                mitre_id="T1027.009",
                why_suspicious="Secondary executable PE images, compressed ZIP archives, or scripts are appended inside the overlay or .rsrc section.",
                evidence=[
                    f"{c.get('type')} at {c.get('offset')} ({c.get('size_bytes', 0):,} bytes) -> {c.get('filename')}"
                    for c in carved[:6]
                ],
                false_positive_context="Legitimate NSIS/InnoSetup/Qt installers store payload archives inside overlays; inspect carved payload directly in VEXA to confirm safety.",
            )
        )

    # Network & Encoded IOCs
    net_iocs = cats.get("network_iocs") or []
    enc_iocs = cats.get("encoded_payloads") or []
    if any("discord" in str(n.get("rule", "")).lower() or "telegram" in str(n.get("rule", "")).lower() for n in net_iocs):
        findings.append(
            ForensicFinding(
                id="IOC-EXFIL-ENDPOINT",
                title="Messaging / Webhook Exfiltration Endpoint Found",
                severity="HIGH",
                mitre_id="T1567",
                why_suspicious="Hardcoded Discord webhook or Telegram Bot API URLs are heavily abused by infostealers and RATs to exfiltrate stolen data.",
                evidence=[f"{n.get('encoding')}@{n.get('offset')}: {n.get('value')}" for n in net_iocs[:6]],
                false_positive_context="Unlikely in compiled enterprise binaries unless explicitly implementing Discord/Telegram integrations.",
            )
        )
    if enc_iocs:
        findings.append(
            ForensicFinding(
                id="IOC-ENCODED-PAYLOAD",
                title="Encoded Command or High-Entropy Base64 Payload String",
                severity="MEDIUM",
                mitre_id="T1027",
                why_suspicious="Long Base64 strings or 'powershell -enc' invocations frequently conceal stage-2 downloaders.",
                evidence=[f"{e.get('rule')}@{e.get('offset')}: {str(e.get('value'))[:120]}" for e in enc_iocs[:4]],
                false_positive_context="Embedded PEM certificates, public keys, or resource identifiers can resemble Base64 strings.",
            )
        )

    # Layer 3: PE-sieve In-Memory Findings
    ps_rep = p.get("report") if isinstance(p.get("report"), dict) else {}
    mod = ps_rep.get("modified") if isinstance(ps_rep.get("modified"), dict) else {}
    total_mod = sum(int(mod.get(k, 0) or 0) for k in ("patched", "iat_hooked", "replaced", "implanted_pe", "implanted_shc"))
    if total_mod > 0:
        findings.append(
            ForensicFinding(
                id="MEM-PESIEVE-IMPLANT",
                title="PE-sieve Live Memory Modification / Implant Detected",
                severity="CRITICAL",
                mitre_id="T1055",
                why_suspicious="PE-sieve observed live in-memory code discrepancies (injected PE, shellcode, hollowed module, or inline/IAT hooks) differing from clean disk images.",
                evidence=[
                    f"patched={mod.get('patched', 0)}, iat_hooked={mod.get('iat_hooked', 0)}, replaced={mod.get('replaced', 0)}, implanted_pe={mod.get('implanted_pe', 0)}, implanted_shc={mod.get('implanted_shc', 0)}"
                ],
                false_positive_context="Commercial JIT engines (.NET CLR, V8) or DRM memory patches can report 'patched' pages, whereas 'implanted_shc'/'implanted_pe' indicate injected payloads.",
            )
        )

    # Layer 4: Persistence / Defender Exclusions
    for entry in sys_a.get("registry_persistence") or []:
        txt = str(entry)
        if "defender" in txt.lower() or "exclusion" in txt.lower():
            findings.append(
                ForensicFinding(
                    id="SYS-DEFENDER-EXCLUSION",
                    title="Windows Defender Exclusion Configured on Host",
                    severity="HIGH",
                    mitre_id="T1562.001",
                    why_suspicious="Host Defender exclusion paths allow unsigned payloads in excluded folders to bypass real-time AV scanning.",
                    evidence=[txt[:180]],
                    false_positive_context="Developer workstations often exclude build output folders intentionally.",
                )
            )
            break

    # Baseline Informational Card so VEXA NEVER returns an unexplained verdict
    if not findings:
        ent_txt = f"{overall_entropy}/8.0" if s else "-"
        findings.append(
            ForensicFinding(
                id="INFO-NO-THREAT-CHAIN",
                title="No Hostile Behavioral Chains or Verified Proofs Observed",
                severity="INFO",
                mitre_id="NONE",
                why_suspicious="Static headers, IAT API combinations, and string IOC scans did not match any known malware execution chain.",
                evidence=[
                    f"Authenticode: {h.get('signature_status') or 'N/A'}",
                    f"Overall Entropy: {ent_txt} | Imported APIs: {imp_count}",
                    f"Extracted High-Signal IOCs: {int(iocs.get('total_iocs', 0) or 0)}",
                ],
                false_positive_context="Clean or commercial DRM-protected binaries with no hostile IOCs remain safe unless behavioral chains appear after unpacking.",
            )
        )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda item: (sev_rank.get(item.severity, 9), item.id))
    return [f.to_dict() for f in findings]

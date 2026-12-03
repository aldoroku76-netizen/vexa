import os
import struct
import sys
import threading
import time

import pytest

from vexa import __author__, __version__, get_external_bin_path, get_resource_path, resolve_external_tool
from vexa.cli import main as cli_main
from vexa.core.evidence_explainer import explain_forensic_findings
from vexa.core.folder_scanner import has_mz_magic, scan_directory_parallel
from vexa.core.memory_scanner import resolve_pesieve_executable
from vexa.core.mitre_mapper import map_to_mitre_attack
from vexa.core.orchestrator import engine_status
from vexa.core.report_exporter import generate_corporate_html_report
from vexa.core.string_ioc_extractor import extract_strings_and_iocs, scan_single_byte_xor
from vexa.core.unpacker_engine import carve_embedded_payloads
from vexa.report_generator import export_documentation_bundle, generate_html_report, generate_markdown_report
from vexa.sec_auditor_core import BinarySecurityAuditor, InvalidPEFormatError
from vexa.win_forensics import classify_startup_and_defender_entries, sanitize_username_paths


def _build_synthetic_pe64(
    out_path: str,
    dll_chars: int,
    apis_by_dll: list[tuple[str, list[str]]],
    extra_rdata: bytes = b"",
    make_callsites: bool = True,
) -> None:
    """Build a valid minimal PE32+ executable with IAT imports and .text FF 15 call-sites."""
    file_align = 0x200
    sec_align = 0x1000
    text_rva = 0x1000
    rdata_rva = 0x2000

    desc_size = (len(apis_by_dll) + 1) * 20
    ptr_cursor = desc_size
    desc_records = []
    for dll_name, fn_names in apis_by_dll:
        ilt_off = ptr_cursor
        ptr_cursor += (len(fn_names) + 1) * 8
        iat_off = ptr_cursor
        ptr_cursor += (len(fn_names) + 1) * 8
        desc_records.append((dll_name, fn_names, ilt_off, iat_off))

    str_cursor = max(ptr_cursor + 16, 0x300)
    rdata = bytearray(0x2000)
    first_iat_slot_rvas: dict[str, int] = {}

    for d_idx, (dll_name, fn_names, ilt_off, iat_off) in enumerate(desc_records):
        dll_b = dll_name.encode("ascii") + b"\x00"
        rdata[str_cursor:str_cursor + len(dll_b)] = dll_b
        dll_rva = rdata_rva + str_cursor
        str_cursor += len(dll_b)

        for f_idx, fn in enumerate(fn_names):
            if str_cursor % 2:
                str_cursor += 1
            hn_rva = rdata_rva + str_cursor
            fn_b = b"\x00\x00" + fn.encode("ascii") + b"\x00"
            rdata[str_cursor:str_cursor + len(fn_b)] = fn_b
            str_cursor += len(fn_b)
            slot_off = iat_off + f_idx * 8
            struct.pack_into("<Q", rdata, ilt_off + f_idx * 8, hn_rva)
            struct.pack_into("<Q", rdata, slot_off, hn_rva)
            first_iat_slot_rvas[fn] = rdata_rva + slot_off

        struct.pack_into("<IIIII", rdata, d_idx * 20, rdata_rva + ilt_off, 0, 0, dll_rva, rdata_rva + iat_off)

    if extra_rdata:
        if str_cursor % 16:
            str_cursor += 16 - (str_cursor % 16)
        need = str_cursor + len(extra_rdata) + 64
        if need > len(rdata):
            rdata.extend(b"\x00" * (need - len(rdata)))
        rdata[str_cursor:str_cursor + len(extra_rdata)] = extra_rdata

    text = bytearray(0x200)
    if make_callsites:
        pos = 0
        for slot_rva in first_iat_slot_rvas.values():
            ins_rva = text_rva + pos
            disp32 = slot_rva - (ins_rva + 6)
            text[pos:pos + 2] = b"\xFF\x15"
            struct.pack_into("<i", text, pos + 2, disp32)
            pos += 8
        text[pos] = 0xC3
    else:
        text[0] = 0xC3

    rdata_raw = ((len(rdata) + file_align - 1) // file_align) * file_align
    rdata_bytes = bytes(rdata).ljust(rdata_raw, b"\x00")
    rdata_vsize = ((len(rdata_bytes) + sec_align - 1) // sec_align) * sec_align

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 1700000000, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    size_of_headers = 0x400
    size_of_image = rdata_rva + rdata_vsize
    struct.pack_into("<HBB", opt, 0, 0x20B, 14, 0)
    struct.pack_into("<IIIII", opt, 4, 0x200, rdata_raw, 0, text_rva, text_rva)
    struct.pack_into("<QII", opt, 24, 0x140000000, sec_align, file_align)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", opt, 56, size_of_image, size_of_headers, 0, 3)
    struct.pack_into("<HH", opt, 70, dll_chars, 0)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", opt, 104, 0, 16)
    struct.pack_into("<II", opt, 120, rdata_rva, desc_size)

    text_raw_off = size_of_headers
    rdata_raw_off = text_raw_off + len(text)
    sec1 = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x1000, text_rva, len(text), text_raw_off, 0, 0, 0, 0, 0x60000020)
    sec2 = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", rdata_vsize, rdata_rva, len(rdata_bytes), rdata_raw_off, 0, 0, 0, 0, 0x40000040)

    hdr = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec1 + sec2).ljust(size_of_headers, b"\x00")
    with open(out_path, "wb") as fh:
        fh.write(hdr + bytes(text) + rdata_bytes)


def test_shannon_entropy_bounds_and_stratified_speed() -> None:
    assert BinarySecurityAuditor.calculate_shannon_entropy(b"") == 0.0
    assert BinarySecurityAuditor.calculate_shannon_entropy(b"\x00" * 4096) == 0.0
    big_buf = os.urandom(512 * 1024)
    t0 = time.perf_counter()
    h = BinarySecurityAuditor.calculate_shannon_entropy(memoryview(big_buf))
    elapsed = time.perf_counter() - t0
    assert 7.8 <= h <= 8.0
    assert elapsed < 1.0


def test_resource_resolver_finds_icon() -> None:
    ico = get_resource_path(os.path.join("assets", "vexa_logo.ico"))
    assert os.path.isfile(ico)


def test_unsigned_benign_pe_not_flagged_critical(tmp_path) -> None:
    benign_path = str(tmp_path / "IndyTool_Unsigned.exe")
    _build_synthetic_pe64(
        benign_path,
        dll_chars=0x0000,
        apis_by_dll=[
            ("KERNEL32.dll", ["VirtualAlloc", "CreateThread"]),
            ("WINHTTP.dll", ["WinHttpOpen"]),
            ("msvcrt.dll", ["strcpy"]),
            ("CustomEngine3rd.dll", ["InitEngine"]),
        ],
        extra_rdata=b"http://telemetry.localtest.invalid/check\x00",
    )
    res = BinarySecurityAuditor.audit_pe_fast_triage(benign_path, run_die=False)
    assert res["risk_tier"] != "CRITICAL"
    assert res["file_status_detail"] == "UNSIGNED_APP_NO_PROOF"
    vuln_ids = {v["vuln_id"] for v in res["vulnerabilities"]}
    for vid in ("VUNE-DEP-OFF", "VUNE-ASLR-OFF", "VUNE-CFG-OFF", "VUNE-NO-GS-COOKIE", "VUNE-UNSAFE-CRT-API", "VUNE-DLL-HIJACK-SURFACE", "VUNE-CLEARTEXT-HTTP"):
        assert vid in vuln_ids


def test_verified_malicious_pe_proof_and_caching(tmp_path) -> None:
    mal_path = str(tmp_path / "Dropper_VerifiedProof.exe")
    _build_synthetic_pe64(
        mal_path,
        dll_chars=0x8160,
        apis_by_dll=[("KERNEL32.dll", ["WriteProcessMemory", "CreateRemoteThread"])],
        extra_rdata=b"vssadmin.exe delete shadows /all /quiet\x00https://discord.com/api/webhooks/123456789012/AbCdEfGhIjKlMnOpQr\x00",
    )
    triage = BinarySecurityAuditor.audit_pe_fast_triage(mal_path, run_die=False)
    assert triage["risk_tier"] == "CRITICAL"
    assert triage["file_status_detail"] == "VERIFIED_MALICIOUS"
    proof_ids = {p["proof_id"] for p in triage["evidence_proofs"]}
    assert {"HOSTILE_CMD_STRING_PROOF", "STEALER_TARGET_PROOF", "VERIFIED_IAT_CODE_XREF"}.issubset(proof_ids)

    a1 = BinarySecurityAuditor.get_cached(mal_path)
    a2 = BinarySecurityAuditor.get_cached(mal_path)
    assert a1 is a2
    stat = a1.analyze_static_and_entropy()
    assert len(stat.get("sha256", "")) == 64
    assert len(stat.get("md5", "")) == 32
    hdrs = a1.inspect_pe_headers()
    assert "imphash" in hdrs
    dossier = hdrs.get("pe_bear_dossier") or {}
    assert dossier.get("general", {}).get("layout_mode") == "DISK_RAW_PE"
    assert dossier.get("imports", {}).get("dll_count", 0) >= 1

    mitre_rows = map_to_mitre_attack(stat, hdrs, None, None)
    assert any(r["technique_id"] == "T1055" for r in mitre_rows)


def test_html_report_escapes_script_tags() -> None:
    html_out = generate_html_report(
        single_report={
            "pesieve": {
                "status": "timeout",
                "scan_profile": "standard",
                "returncode": -1,
                "message": "timeout <script>alert(1)</script>",
                "report": {},
            }
        }
    )
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_invalid_pe_raises_clean_error_and_cli_exits_cleanly(tmp_path) -> None:
    bad_file = tmp_path / "not_a_pe.txt"
    bad_file.write_text("plain text payload", encoding="utf-8")
    with pytest.raises(InvalidPEFormatError):
        BinarySecurityAuditor(str(bad_file))

    rc = cli_main(["--cli", "--pe", str(bad_file)])
    assert rc == 2


def test_cli_produces_five_layer_json(tmp_path) -> None:
    import json

    pe_path = str(tmp_path / "cli_sample.exe")
    out_json = str(tmp_path / "out.json")
    _build_synthetic_pe64(
        pe_path,
        dll_chars=0x8160,
        apis_by_dll=[("KERNEL32.dll", ["GetCurrentProcess"])],
    )
    rc = cli_main(["--cli", "--pe", pe_path, "--out", out_json])
    assert rc == 0
    with open(out_json, encoding="utf-8") as fh:
        data = json.load(fh)
    for key in ("static", "headers", "drm_vs_malware", "pesieve", "system_audit"):
        assert key in data and bool(data[key]), f"Missing or empty key: {key}"
    assert "mitre_attack" in data and isinstance(data["mitre_attack"], list)


def test_corporate_html_report_custody_mitre_and_xss() -> None:
    sample_report = {
        "static": {
            "file": "sample_payload.exe",
            "size_bytes": 4096,
            "sha256": "a" * 64,
            "md5": "b" * 32,
            "verdict": "HIGH RISK",
            "die_scan": {"summary": "Microsoft Visual C++"},
        },
        "headers": {
            "imphash": "c" * 32,
            "triage": {"risk_tier": "HIGH", "score": 82, "vulnerabilities": [], "evidence_proofs": []},
        },
        "mitre_attack": [
            {
                "technique_id": "T1055",
                "tactic": "Defense Evasion / Privilege Escalation",
                "name": "Process Injection",
                "severity": "HIGH",
                "evidence": "WriteProcessMemory <script>alert(1)</script>",
                "source_layer": "Layer 2 IAT",
            }
        ],
    }
    html_out = generate_corporate_html_report(
        sample_report,
        custody={"case_id": "CASE-400", "examiner": "DFIR Analyst <script>alert(2)</script>"},
    )
    assert "CASE-400" in html_out
    assert "T1055" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "<script>alert(2)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_external_bin_path_resolution_priority(tmp_path, monkeypatch) -> None:
    fake_exe_dir = tmp_path / "portable_dir"
    fake_exe_dir.mkdir()
    fake_exe = fake_exe_dir / "VEXA_Forensic_Suite.exe"
    fake_exe.write_bytes(b"MZ")
    rel_tool = os.path.join("bin", "pe-sieve", "pe-sieve64.exe")
    exe_sibling_tool = fake_exe_dir / rel_tool
    exe_sibling_tool.parent.mkdir(parents=True)
    exe_sibling_tool.write_bytes(b"MZ")

    monkeypatch.setattr(sys, "executable", str(fake_exe))
    resolved = get_external_bin_path(rel_tool)
    assert os.path.normcase(resolved) == os.path.normcase(str(exe_sibling_tool))

    # Falls back cleanly to repo root when exe sibling doesn't exist
    missing_rel = os.path.join("bin", "pe-sieve64.exe")
    repo_fallback = get_external_bin_path(missing_rel)
    assert repo_fallback.endswith(missing_rel)


def test_parallel_folder_scanner_mz_prefilter_and_cancel(tmp_path) -> None:
    valid_pe = tmp_path / "clean_sample.exe"
    _build_synthetic_pe64(
        str(valid_pe),
        dll_chars=0x8160,
        apis_by_dll=[("KERNEL32.dll", ["GetCurrentProcess"])],
    )
    fake_exe = tmp_path / "not_really_pe.exe"
    fake_exe.write_bytes(b"NOT_AN_MZ_HEADER_AT_ALL")

    assert has_mz_magic(str(valid_pe)) is True
    assert has_mz_magic(str(fake_exe)) is False

    rep = scan_directory_parallel(str(tmp_path), deep_die=False, max_workers=2)
    st = rep["stats"]
    assert rep["cancelled"] is False
    assert st["pe_files_scanned"] == 1
    assert st["non_mz_skipped"] >= 1
    assert st["die_inspected_count"] == 0

    cancel_ev = threading.Event()
    cancel_ev.set()
    cancelled_rep = scan_directory_parallel(str(tmp_path), cancel_event=cancel_ev, max_workers=2)
    assert cancelled_rep["cancelled"] is True
    assert "CANCELLED" in cancelled_rep["overall_verdict"]


def test_resolve_external_tool_nested_and_launch_pebear_cwd(tmp_path, monkeypatch) -> None:
    import subprocess

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localapp"))
    app_dir = tmp_path / "vexa_portable"
    app_dir.mkdir()
    fake_exe = app_dir / "VEXA_Forensic_Suite.exe"
    fake_exe.write_bytes(b"MZ")

    nested_pebear = app_dir / "bin" / "pe-bear" / "PE-bear_0.7.0_x64" / "PE-bear.exe"
    nested_pebear.parent.mkdir(parents=True)
    nested_pebear.write_bytes(b"MZ")

    target_bin = tmp_path / "sample.exe"
    target_bin.write_bytes(b"MZ")

    monkeypatch.setattr(sys, "executable", str(fake_exe))
    resolved = resolve_external_tool("pe-bear", "PE-bear.exe", alt_folders=("PE - Bear",))
    assert resolved is not None
    assert os.path.normcase(resolved) == os.path.normcase(str(nested_pebear))

    popen_calls = []

    def fake_popen(cmd, **kwargs):
        popen_calls.append((cmd, kwargs))

        class _DummyProc:
            pid = 4242

        return _DummyProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    # Target mode launch
    assert BinarySecurityAuditor.launch_pebear(str(target_bin)) is True
    # Standalone standby launch
    assert BinarySecurityAuditor.launch_pebear(None) is True

    assert len(popen_calls) == 2
    assert os.path.normcase(popen_calls[0][0][0]) == os.path.normcase(str(nested_pebear))
    assert os.path.normcase(popen_calls[0][0][1]) == os.path.normcase(str(target_bin))
    assert os.path.normcase(popen_calls[0][1]["cwd"]) == os.path.normcase(str(nested_pebear.parent))
    assert popen_calls[1][0] == [resolved]
    assert os.path.normcase(popen_calls[1][1]["cwd"]) == os.path.normcase(str(nested_pebear.parent))

    statuses = engine_status()
    assert set(statuses.keys()) == {"diec", "pe-bear", "pe-sieve64", "upx"}
    assert statuses["pe-bear"]["available"] is True
    assert statuses["pe-bear"]["status"] == "READY"


def test_pesieve_resolver_ignores_stale_prefs_walks_up_and_supports_variants(tmp_path, monkeypatch) -> None:
    from vexa.utils.paths import save_user_prefs

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localapp"))
    monkeypatch.setattr(sys, "frozen", False, raising=False)

    root_dir = tmp_path / "workspace"
    sub_exe = root_dir / "dist" / "v4.2.0" / "VEXA_Forensic_Suite.exe"
    sub_exe.parent.mkdir(parents=True)
    sub_exe.write_bytes(b"MZ")
    monkeypatch.setattr(sys, "executable", str(sub_exe))

    # Stale/non-existent override in prefs must be ignored cleanly
    save_user_prefs({"tool_paths": {"pe-sieve64": str(tmp_path / "deleted_missing" / "pe-sieve64.exe")}})

    # Place pe-sieve64.exe 2 parent directories up (root_dir/bin/pe-sieve/pe-sieve64.exe)
    ps64 = root_dir / "bin" / "pe-sieve" / "pe-sieve64.exe"
    ps64.parent.mkdir(parents=True)
    ps64.write_bytes(b"MZ")
    assert os.path.normcase(resolve_pesieve_executable() or "") == os.path.normcase(str(ps64))

    # Removing pe-sieve64.exe dynamically falls back to pe-sieve.exe
    ps64.unlink()
    ps32 = root_dir / "bin" / "pe-sieve" / "pe-sieve.exe"
    ps32.write_bytes(b"MZ")
    assert os.path.normcase(resolve_pesieve_executable() or "") == os.path.normcase(str(ps32))

    # Valid override takes top priority
    custom_ps = tmp_path / "custom" / "pe-sieve64.exe"
    custom_ps.parent.mkdir(parents=True)
    custom_ps.write_bytes(b"MZ")
    save_user_prefs({"tool_paths": {"pe-sieve64": str(custom_ps)}})
    assert os.path.normcase(resolve_pesieve_executable() or "") == os.path.normcase(str(custom_ps))


def test_explainable_evidence_behavioral_chains() -> None:
    inj_hdr = {
        "imported_apis": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "imported_api_count": 4,
        "authenticode_valid": False,
        "signature_status": "UNSIGNED",
    }
    inj_findings = explain_forensic_findings({"overall_entropy": 6.1}, inj_hdr, None, None, None, None)
    assert any(f["id"] == "CHAIN-PROC-INJECTION" and f["severity"] == "CRITICAL" and f["mitre_id"] == "T1055" for f in inj_findings)

    hol_hdr = {
        "imported_apis": ["CreateProcessW", "NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext", "ResumeThread"],
        "imported_api_count": 5,
    }
    hol_findings = explain_forensic_findings({}, hol_hdr, None, None, None, None)
    assert any(f["id"] == "CHAIN-PROC-HOLLOWING" and f["mitre_id"] == "T1055.012" for f in hol_findings)

    ran_hdr = {"imported_apis": ["CryptEncrypt", "FindFirstFileW"], "imported_api_count": 2}
    ran_iocs = {"categories": {"ransomware_tampering": [{"encoding": "ASCII", "offset": "0x100", "value": "vssadmin delete shadows"}]}}
    ran_findings = explain_forensic_findings({}, ran_hdr, ran_iocs, None, None, None)
    assert any(f["id"] == "CHAIN-RANSOMWARE" and f["mitre_id"] == "T1486" for f in ran_findings)

    steal_hdr = {"imported_apis": ["CryptUnprotectData"], "imported_api_count": 1}
    steal_iocs = {"categories": {"credential_stealer": [{"encoding": "ASCII", "offset": "0x200", "value": "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"}]}}
    steal_findings = explain_forensic_findings({}, steal_hdr, steal_iocs, None, None, None)
    assert any(f["id"] == "CHAIN-CRED-STEALER" and f["mitre_id"] == "T1555" for f in steal_findings)

    pack_hdr = {"imported_apis": ["GetProcAddress", "LoadLibraryA"], "imported_api_count": 4, "authenticode_valid": False}
    pack_findings = explain_forensic_findings({"overall_entropy": 7.7}, pack_hdr, None, None, None, None)
    assert any(f["id"] == "CHAIN-PACKER-EVASION" and f["mitre_id"] == "T1027" and f["false_positive_context"] for f in pack_findings)


def test_string_ioc_and_single_byte_xor_extractor(tmp_path) -> None:
    pe_path = str(tmp_path / "ioc_xor_sample.exe")
    b64_blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="
    xor_plain = b"http://xor-hidden-c2.example/stage2"
    xor_encoded = bytes(b ^ 0x5A for b in xor_plain)
    extra = (
        b"https://discord.com/api/webhooks/99999999/secretToken\x00"
        + "vssadmin delete shadows /all /quiet\x00".encode("utf-16-le")
        + b"\x00"
        + b64_blob.encode("ascii")
        + b"\x00"
        + xor_encoded
    )
    _build_synthetic_pe64(pe_path, dll_chars=0x8160, apis_by_dll=[("KERNEL32.dll", ["GetProcAddress"])], extra_rdata=extra)

    res = extract_strings_and_iocs(pe_path)
    cats = res["categories"]
    assert any("vssadmin" in x["value"].lower() and x["encoding"] == "UTF-16LE" for x in cats["ransomware_tampering"])
    assert any("discord.com/api/webhooks" in x["value"].lower() for x in cats["network_iocs"])
    assert any(b64_blob[:30] in x["value"] for x in cats["encoded_payloads"])

    xor_hits = scan_single_byte_xor(xor_encoded, base_offset=0x400, section_name=".rdata")
    assert any(x["key_hex"] == "0x5A" and "http://" in x["marker"] for x in xor_hits)


def test_carve_embedded_payloads_from_overlay(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    outer_pe = str(tmp_path / "dropper_outer.exe")
    inner_pe = str(tmp_path / "inner_payload.exe")
    _build_synthetic_pe64(outer_pe, dll_chars=0x8160, apis_by_dll=[("KERNEL32.dll", ["LoadLibraryA"])])
    _build_synthetic_pe64(inner_pe, dll_chars=0x8160, apis_by_dll=[("KERNEL32.dll", ["VirtualAlloc"])])

    inner_bytes = open(inner_pe, "rb").read()
    zip_blob = b"PK\x03\x04\x14\x00\x00\x00\x00\x00demo.txt" + b"A" * 32 + b"PK\x05\x06" + b"\x00" * 18
    with open(outer_pe, "ab") as fh:
        fh.write(b"PADDING_OV")
        fh.write(inner_bytes)
        fh.write(zip_blob)

    carved = carve_embedded_payloads(outer_pe, sha256_prefix="testcarve", write_files=True)
    assert carved["ok"] is True
    types = {c["type"] for c in carved["carved_payloads"]}
    assert "EMBEDDED_PE" in types
    assert "EMBEDDED_ZIP" in types
    for c in carved["carved_payloads"]:
        assert os.path.isfile(c["carved_path"])


def test_cli_version_ui_assets_and_no_em_dash() -> None:
    assert __version__ == "4.3.0"
    assert __author__ == "Timotius"
    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    pkg_dir = os.path.join(repo_root, "src", "vexa")
    web_dir = os.path.join(pkg_dir, "ui", "web")
    assert os.path.isfile(os.path.join(web_dir, "vendor", "lenis.min.js"))
    assert os.path.isfile(os.path.join(web_dir, "vendor", "lenis.css"))

    for doc_name in ("README.md", "USAGE.md", "THIRD_PARTY_NOTICES.md", "LICENSE"):
        doc_path = os.path.join(repo_root, doc_name)
        assert os.path.isfile(doc_path), f"Missing doc: {doc_name}"
        with open(doc_path, encoding="utf-8") as fh:
            assert "\u2014" not in fh.read(), f"Unexpected U+2014 em-dash in {doc_name}"

    for root, _, files in os.walk(pkg_dir):
        if os.path.basename(root) == "vendor":
            continue
        for fname in files:
            if fname.endswith((".py", ".html", ".css", ".js")):
                fpath = os.path.join(root, fname)
                with open(fpath, encoding="utf-8") as fh:
                    assert "\u2014" not in fh.read(), f"Unexpected U+2014 em-dash in {fpath}"


def test_three_way_heuristic_attribution_buckets() -> None:
    static_data = {
        "file_path": r"C:\Games\Hogwarts\EOSSDK-Win64-Shipping.dll",
        "file_size_bytes": 120 * 1024 * 1024,
        "overall_entropy": 7.45,
        "high_entropy_gt75_mb": 65.0,
        "sections": [
            {"name": ".text", "vsize": 1024 * 1024, "rsize": 1024 * 1024, "entropy": 6.4, "perms": "R-X", "verdict": "NORMAL"},
            {"name": ".emp", "vsize": 80 * 1024 * 1024, "rsize": 80 * 1024 * 1024, "entropy": 7.82, "perms": "RWX", "verdict": "DRM_VM_CANDIDATE"},
        ],
    }
    header_data = {
        "authenticode_valid": False,
        "signature_tampered": False,
        "signature_status": "UNSIGNED",
        "mitigations": {"ASLR": False, "DEP": True, "CFG": False, "ForceIntegrity": False},
        "entry_point_section": ".emp",
        "entry_point_outside_text": True,
        "entry_point_rva": "0x5000000",
        "tls_callbacks": ["0x140001100"],
        "flagged_iat": {
            "Anti_Debug_DRM_Or_Evasion": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent"],
            "Process_Injection": ["VirtualAllocEx", "WriteProcessMemory"],
        },
        "iat_xref_validation": {
            "VirtualAllocEx": {"callsite_count": 2, "sample_callsites": ["0x1000"]},
        },
        "evidence_proofs": [
            {"proof_id": "HOSTILE_CMD_STRING_PROOF", "file_offset": "0x400", "snippet": "powershell -enc SQBFAFgA"}
        ],
    }
    pesieve_data = {
        "status": "ok",
        "report": {"scan_report": {"scanned": {"total": 10, "modified": {"total": 1, "replaced": 0, "implanted_pe": 1, "implanted_shc": 0}}}},
    }
    system_data = {
        "registry_persistence": {
            "Defender_Exclusions": {r"C:\Games\Hogwarts": "0"},
        },
        "registry_classification": classify_startup_and_defender_entries(
            {"Defender_Exclusions": {r"C:\Games\Hogwarts": "0"}},
            target_path=r"C:\Games\Hogwarts\EOSSDK-Win64-Shipping.dll",
        ),
        "external_connections": [{"local": "10.0.0.5:50000", "remote": "198.51.100.42:443", "status": "ESTABLISHED"}],
    }
    folder_report = {
        "folder_path": r"C:\Games\Hogwarts",
        "stats": {"crack_proxy_dlls": ["steam_api64.dll", "version.dll"]},
        "files": [
            {"rel_path": "steam_api64.dll", "file_name": "steam_api64.dll", "signed": False, "findings": []},
            {"rel_path": "setup_fix.ps1", "file_name": "setup_fix.ps1", "findings": ["DEFENDER_EXCLUSION_TAMPER", "ENCODED_OR_HIDDEN_SHELL"]},
        ],
    }

    matrix = BinarySecurityAuditor.build_drm_vs_malware_matrix(
        static_data, header_data, pesieve_data, system_data, folder_report=folder_report
    )
    assert "drm_confidence_score" in matrix and "malware_risk_score" in matrix
    three_way = matrix["three_way_attribution"]
    drm_txt = " ".join(three_way["commercial_anti_tamper_traits"]["items"])
    crack_txt = " ".join(three_way["crack_bypass_regressions"]["items"])
    mal_txt = " ".join(three_way["true_malware_iocs"]["items"])

    assert "Oversized sections (>50 MB)" in drm_txt
    assert "High-entropy" in drm_txt and "TLS callbacks" in drm_txt and "Anti-debug" in drm_txt
    assert "Missing valid Authenticode" in crack_txt
    assert "ASLR" in crack_txt and "CFG" in crack_txt and "ForceIntegrity" in crack_txt
    assert "Non-.text EntryPoint" in crack_txt
    assert "EOSSDK-Win64-Shipping.dll" in crack_txt and "steam_api64.dll" in crack_txt and "version.dll" in crack_txt
    assert "PE-sieve memory implants" in mal_txt
    assert "Defender exclusion" in mal_txt
    assert "Obfuscated PowerShell" in mal_txt or "HOSTILE_CMD_STRING_PROOF" in mal_txt
    assert "198.51.100.42:443" in mal_txt


def test_pesieve_150s_timeout_and_failure_classification(tmp_path, monkeypatch) -> None:
    import inspect
    import subprocess
    import types

    sig = inspect.signature(BinarySecurityAuditor.scan_pid_pesieve)
    assert sig.parameters["timeout_s"].default == 150

    fake_bin = tmp_path / "pe-sieve64.exe"
    fake_bin.write_bytes(b"MZ")
    monkeypatch.setattr("vexa.sec_auditor_core._resolve_engine_path", lambda _c: str(fake_bin))

    # 1. Timeout classification
    def _raise_timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="pe-sieve64.exe", timeout=150)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    t_res = BinarySecurityAuditor.scan_pid_pesieve(9999, dump_dir=str(tmp_path / "d1"))
    assert t_res["status"] == "timeout"
    assert t_res["failure_classification"] == "Timeout [Large RWX Process]"
    assert isinstance(t_res.get("scan_duration_seconds"), float)

    # 2. Ring-0 Anti-Cheat Access Denied classification
    def _ret_denied(*_args, **_kwargs):
        return types.SimpleNamespace(
            stdout="[ERROR] OpenProcess failed: Access is denied (0x5)",
            stderr="",
            returncode=5,
        )

    monkeypatch.setattr(subprocess, "run", _ret_denied)
    ad_res = BinarySecurityAuditor.scan_pid_pesieve(8888, dump_dir=str(tmp_path / "d2"))
    assert ad_res["status"] == "access_denied"
    assert ad_res["failure_classification"] == "Access Denied [Ring-0 Anti-Cheat Block]"
    assert isinstance(ad_res.get("scan_duration_seconds"), float)

    # 3. Clean JSON completion
    def _ret_ok(*_args, **_kwargs):
        return types.SimpleNamespace(
            stdout='{"scan_report": {"pid": 7777, "scanned": {"total": 5, "modified": {"total": 0}}}}',
            stderr="",
            returncode=0,
        )

    monkeypatch.setattr(subprocess, "run", _ret_ok)
    ok_res = BinarySecurityAuditor.scan_pid_pesieve(7777, dump_dir=str(tmp_path / "d3"))
    assert ok_res["status"] == "ok"
    assert ok_res["failure_classification"] == "Completed"
    assert isinstance(ok_res.get("scan_duration_seconds"), float)


def test_username_sanitization_and_startup_noise_filtering() -> None:
    sample = {
        "file_path": r"C:\Users\Eungenia Alexandra\AppData\Local\Games\game.exe",
        "nested": [
            r"C:\Users\JohnDoe\Desktop\crack\steam_api64.dll",
            r"C:\Users\Public\Documents\shared.ini",
        ],
        "registry": {
            "HKCU_Run": {
                "Discord": r"C:\Users\JohnDoe\AppData\Local\Discord\Update.exe --processStart Discord.exe",
                "Steam": r"C:\Program Files (x86)\Steam\steam.exe -silent",
                "OneDrive": r"C:\Users\JohnDoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background",
                "EpicGamesLauncher": r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
                "BadHelper": r"powershell.exe -w hidden -enc SQBFAFgA",
                "GameHelper": r"C:\Games\Onimusha\loader.exe",
            },
            "Defender_Exclusions": {
                r"C:\Games\Onimusha": "0",
                r"C:\Users\JohnDoe\Downloads\Tools": "0",
                r"C:\Program Files\DevCache": "0",
            },
        },
    }

    sanitized = sanitize_username_paths(sample)
    assert sanitized["file_path"] == r"C:\Users\<USER>\AppData\Local\Games\game.exe"
    assert sanitized["nested"][0] == r"C:\Users\<USER>\Desktop\crack\steam_api64.dll"
    assert sanitized["nested"][1] == r"C:\Users\Public\Documents\shared.ini"
    assert r"C:\Users\<USER>\AppData\Local\Discord" in sanitized["registry"]["HKCU_Run"]["Discord"]
    assert r"C:\Users\<USER>\Downloads\Tools" in sanitized["registry"]["Defender_Exclusions"]
    assert "JohnDoe" not in str(sanitized)

    classified = classify_startup_and_defender_entries(
        sample["registry"], target_path=r"C:\Games\Onimusha\onimusha.exe"
    )
    benign_names = {x["name"] for x in classified["benign_standard_startup"]}
    susp_names = {x["name"] for x in classified["suspicious_or_game_related_startup"]}
    susp_excls = {x["path"] for x in classified["game_or_suspicious_defender_exclusions"]}
    other_excls = {x["path"] for x in classified["other_defender_exclusions"]}

    assert {"Discord", "Steam", "OneDrive", "EpicGamesLauncher"}.issubset(benign_names)
    assert {"BadHelper", "GameHelper"}.issubset(susp_names)
    assert r"C:\Games\Onimusha" in susp_excls
    assert r"C:\Users\JohnDoe\Downloads\Tools" in susp_excls
    assert r"C:\Program Files\DevCache" in other_excls


def test_research_snapshot_and_sanitized_exports_md_html_json(tmp_path) -> None:
    import json

    fake_user_dir = tmp_path / "GameFolder"
    fake_user_dir.mkdir(parents=True)
    pe_path = str(fake_user_dir / "game_test.exe")
    _build_synthetic_pe64(
        pe_path,
        dll_chars=0x8160,
        apis_by_dll=[("KERNEL32.dll", ["VirtualAlloc"])],
    )

    auditor = BinarySecurityAuditor.get_cached(pe_path)
    s_res = auditor.analyze_static_and_entropy()
    h_res = auditor.inspect_pe_headers()
    ps_res = {
        "status": "access_denied",
        "failure_classification": "Access Denied [Ring-0 Anti-Cheat Block]",
        "scan_duration_seconds": 1.24,
        "timeout_limit_seconds": 150,
        "scan_profile": "exec_threads_iat",
        "returncode": 5,
        "dump_dir": r"C:\Users\ResearchAnalyst\forensic_dumps\pid_4444",
        "message": "Access is denied opening PID 4444",
    }
    sys_res = {
        "token_integrity_level": "High/Admin (0x3000)",
        "token_privileges": [],
        "network_connections": [],
        "external_connections": [],
        "suspicious_open_files": [],
        "hosts_file_entries": [],
        "registry_persistence": {
            "HKCU_Run": {
                "Discord": r"C:\Users\ResearchAnalyst\AppData\Local\Discord\Update.exe",
                "GameUpdater": r"powershell.exe -enc AAAA",
            },
            "Defender_Exclusions": {
                r"C:\Users\ResearchAnalyst\GameFolder": "0",
            },
        },
        "security_posture": {
            "posture_verdict": "HARDENED",
            "secure_boot_enabled": True,
            "secure_boot_source": "Confirm-SecureBootUEFI",
            "secure_boot_status": "ENABLED",
            "vbs_enabled": True,
            "vbs_status": "ENABLED",
            "hvci_memory_integrity_enabled": True,
            "hvci_status": "ENABLED",
            "testsigning_enabled": False,
            "nointegritychecks_enabled": False,
            "hypervisor_bypass_warnings": [],
        },
        "kernel_drivers": {
            "enumeration_method": "driverquery /v (non-admin)",
            "total_loaded_drivers": 120,
            "outside_system32_drivers": [],
            "third_party_or_store_drivers": [],
            "unsigned_or_tampered_drivers": [],
            "hypervisor_suspect_drivers": [],
            "anti_cheat_drivers": [
                {
                    "name": "EAAntiCheat.sys",
                    "anti_cheat_vendor": "EA Javelin Anti-Cheat",
                    "signature_status": "VALID",
                    "path": r"C:\Program Files\EA\AC\EAAntiCheat.sys",
                }
            ],
            "sample_loaded_drivers": [],
        },
    }
    sys_res["registry_classification"] = classify_startup_and_defender_entries(
        sys_res["registry_persistence"], target_path=r"C:\Users\ResearchAnalyst\GameFolder\game_test.exe"
    )
    single_report = {
        "static": s_res,
        "headers": h_res,
        "pesieve": ps_res,
        "system_audit": sys_res,
        "drm_vs_malware": BinarySecurityAuditor.build_drm_vs_malware_matrix(s_res, h_res, ps_res, sys_res),
    }

    os_user = (os.environ.get("USERNAME") or "").strip()
    payload = BinarySecurityAuditor.build_export_payload(single_report)
    payload_str = json.dumps(payload)
    assert "ResearchAnalyst" not in payload_str
    if os_user and len(os_user) >= 3:
        assert f"Users\\\\{os_user}".lower() not in payload_str.lower()
    assert r"C:\\Users\\<USER>" in payload_str
    assert "binary_snapshot" in payload and payload["binary_snapshot"]["focused_exe_size_bytes"] > 0
    assert "three_way_attribution" in payload

    md_text = generate_markdown_report(single_report)
    html_text = generate_html_report(single_report)
    corp_html = generate_corporate_html_report(single_report)

    assert r"C:\Users\<USER>" in md_text
    assert r"C:\Users\&lt;USER&gt;" in html_text
    assert r"C:\Users\&lt;USER&gt;" in corp_html
    for artifact in (md_text, html_text, corp_html):
        assert "ResearchAnalyst" not in artifact
        if os_user and len(os_user) >= 3:
            assert f"Users\\{os_user}".lower() not in artifact.lower()
        assert "Three-Way Heuristic Attribution" in artifact or "THREE-WAY HEURISTIC ATTRIBUTION" in artifact
        assert "Access Denied [Ring-0 Anti-Cheat Block]" in artifact
        assert "EA Javelin Anti-Cheat" in artifact
        assert "Confirm-SecureBootUEFI" in artifact

    md_out, html_out = export_documentation_bundle(str(tmp_path / "bundle_out.md"), single_report=single_report)
    assert os.path.isfile(md_out) and os.path.isfile(html_out)
    assert "ResearchAnalyst" not in open(md_out, encoding="utf-8").read()
    assert "ResearchAnalyst" not in open(html_out, encoding="utf-8").read()

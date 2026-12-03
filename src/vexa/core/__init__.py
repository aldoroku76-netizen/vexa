"""Core DFIR modules for VEXA v4.3.0."""

from vexa.core.evidence_explainer import ForensicFinding, explain_forensic_findings
from vexa.core.folder_scanner import has_mz_magic, scan_directory_parallel
from vexa.core.memory_scanner import resolve_pesieve_executable, run_pesieve_command
from vexa.core.mitre_mapper import map_to_mitre_attack
from vexa.core.orchestrator import ENGINE_SPECS, engine_status, launch_pebear_process, resolve_engine
from vexa.core.report_exporter import (
    export_corporate_html_report,
    export_csv_summary,
    generate_corporate_html_report,
)
from vexa.core.string_ioc_extractor import extract_strings_and_iocs, scan_single_byte_xor
from vexa.core.unpacker_engine import (
    carve_embedded_payloads,
    detect_unpack_opportunities,
    dynamic_unpack_and_reaudit,
    static_unpack_upx_and_diff,
)

__all__ = [
    "ENGINE_SPECS",
    "ForensicFinding",
    "carve_embedded_payloads",
    "detect_unpack_opportunities",
    "dynamic_unpack_and_reaudit",
    "engine_status",
    "explain_forensic_findings",
    "export_corporate_html_report",
    "export_csv_summary",
    "extract_strings_and_iocs",
    "generate_corporate_html_report",
    "has_mz_magic",
    "launch_pebear_process",
    "map_to_mitre_attack",
    "resolve_engine",
    "resolve_pesieve_executable",
    "run_pesieve_command",
    "scan_directory_parallel",
    "scan_single_byte_xor",
    "static_unpack_upx_and_diff",
]

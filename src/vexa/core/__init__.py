"""Core DFIR modules for VEXA v4.1.1."""

from vexa.core.folder_scanner import has_mz_magic, scan_directory_parallel
from vexa.core.mitre_mapper import map_to_mitre_attack
from vexa.core.orchestrator import ENGINE_SPECS, engine_status, launch_pebear_process, resolve_engine
from vexa.core.report_exporter import (
    export_corporate_html_report,
    export_csv_summary,
    generate_corporate_html_report,
)

__all__ = [
    "ENGINE_SPECS",
    "engine_status",
    "export_corporate_html_report",
    "export_csv_summary",
    "generate_corporate_html_report",
    "has_mz_magic",
    "launch_pebear_process",
    "map_to_mitre_attack",
    "resolve_engine",
    "scan_directory_parallel",
]

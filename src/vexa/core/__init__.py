"""Core DFIR modules for VEXA v4.1.0."""

from vexa.core.folder_scanner import has_mz_magic, scan_directory_parallel
from vexa.core.mitre_mapper import map_to_mitre_attack
from vexa.core.report_exporter import (
    export_corporate_html_report,
    export_csv_summary,
    generate_corporate_html_report,
)

__all__ = [
    "export_corporate_html_report",
    "export_csv_summary",
    "generate_corporate_html_report",
    "has_mz_magic",
    "map_to_mitre_attack",
    "scan_directory_parallel",
]

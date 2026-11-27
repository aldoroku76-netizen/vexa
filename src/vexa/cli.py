"""Dual CLI and desktop GUI entrypoint for the VEXA Forensic Suite."""

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from vexa import __version__
from vexa.report_generator import export_documentation_bundle
from vexa.sec_auditor_core import BinarySecurityAuditor


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vexa",
        description="VEXA Forensic Suite - Windows PE, DRM virtualization, and runtime memory auditor",
    )
    parser.add_argument("--version", action="version", version=f"vexa-forensic-suite {__version__}")
    parser.add_argument("--gui", action="store_true", help="Launch the interactive Tkinter forensic workstation")
    parser.add_argument("--pe", metavar="PATH", help="Run Layer 1 (static + DIE + entropy) and Layer 2 (headers + VUNE) on a PE binary")
    parser.add_argument("--folder", metavar="DIR", help="Recursively audit a folder of executables, DLLs, scripts, and configs")
    parser.add_argument("--json", metavar="OUT_JSON", help="Write audit JSON output to file")
    parser.add_argument("--report", metavar="OUT_MD", help="Write Markdown + HTML documentation bundle to path")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run VEXA CLI workflows or launch the desktop GUI when no scan target is provided."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.gui or (not args.pe and not args.folder):
        from vexa.app_gui import VexaForensicApp

        app = VexaForensicApp()
        app.mainloop()
        return 0

    single_report = None
    folder_report = None

    if args.pe:
        if not os.path.isfile(args.pe):
            print(f"[ERROR] Target PE not found: {args.pe}", file=sys.stderr)
            return 2
        auditor = BinarySecurityAuditor.get_cached(args.pe)
        static_res = auditor.analyze_static_and_entropy()
        hdr_res = auditor.inspect_pe_headers()
        matrix_res = BinarySecurityAuditor.build_drm_vs_malware_matrix(static_res, hdr_res, None, None)
        single_report = {
            "static": static_res,
            "headers": hdr_res,
            "drm_vs_malware": matrix_res,
        }

    if args.folder:
        if not os.path.isdir(args.folder):
            print(f"[ERROR] Target folder not found: {args.folder}", file=sys.stderr)
            return 2
        folder_report = BinarySecurityAuditor.scan_game_folder(args.folder)

    payload = dict(single_report or {})
    if folder_report is not None:
        payload["folder_triage"] = folder_report
    payload["research_continuity"] = BinarySecurityAuditor.build_research_continuity_summary(
        single_report,
        folder_report,
    )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"[OK] JSON report written to {args.json}")

    if args.report:
        md_path, html_path = export_documentation_bundle(
            args.report,
            single_report=single_report,
            folder_report=folder_report,
        )
        print(f"[OK] Documentation bundle written to {md_path} and {html_path}")

    if not args.json and not args.report:
        print(json.dumps(payload.get("research_continuity") or payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

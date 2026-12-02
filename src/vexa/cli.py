"""Dual CLI and desktop GUI entrypoint for VEXA Forensic Hub."""

import argparse
import json
import os
import sys
from typing import Any, Dict, Optional, Sequence

from vexa import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vexa",
        description="VEXA Forensic Hub - Windows PE, DRM virtualization, and runtime memory orchestrator",
    )
    parser.add_argument("--version", action="version", version=f"vexa-forensic-suite {__version__}")
    parser.add_argument("--gui", action="store_true", help="Launch the native WebView2 Enterprise DFIR Hub")
    parser.add_argument("--legacy-gui", action="store_true", help="Launch the legacy Tkinter forensic workstation")
    parser.add_argument("--cli", action="store_true", help="Force headless CLI mode without launching GUI")
    parser.add_argument("--pe", metavar="PATH", help="Run static, header/VUNE, and posture audit on a PE binary")
    parser.add_argument("--pid", type=int, metavar="PID", help="Optional live PID for Layer 3 PE-sieve and Layer 4 token audit")
    parser.add_argument("--folder", metavar="DIR", help="Recursively audit a folder of executables, DLLs, scripts, and configs")
    parser.add_argument("--deep-die", action="store_true", help="Enable optional Detect-It-Easy deep scans during folder triage")
    parser.add_argument("--out", metavar="OUT_JSON", help="Write audit JSON output to file")
    parser.add_argument("--json", metavar="OUT_JSON", help="Alias for --out (write audit JSON output to file)")
    parser.add_argument("--report", metavar="OUT_MD", help="Write Markdown + HTML documentation bundle to path")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run VEXA CLI workflows or launch the desktop GUI when no scan target is provided."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    run_headless = bool(args.cli or args.pe or args.folder)
    if args.legacy_gui:
        from vexa.app_gui import VexaForensicApp

        app = VexaForensicApp()
        app.mainloop()
        return 0

    if args.gui or not run_headless:
        from vexa.ui.web_bridge import launch_webview_gui

        launch_webview_gui()
        return 0

    if args.cli and not args.pe and not args.folder:
        print("[ERROR] Headless --cli mode requires --pe <PATH> or --folder <DIR>.", file=sys.stderr)
        return 2

    from vexa.core.evidence_explainer import explain_forensic_findings
    from vexa.core.mitre_mapper import map_to_mitre_attack
    from vexa.core.string_ioc_extractor import extract_strings_and_iocs
    from vexa.sec_auditor_core import BinarySecurityAuditor, InvalidPEFormatError

    single_report: Optional[Dict[str, Any]] = None
    folder_report: Optional[Dict[str, Any]] = None

    if args.pe:
        if not os.path.isfile(args.pe):
            print(f"[ERROR] Target PE not found: {args.pe}", file=sys.stderr)
            return 2
        try:
            auditor = BinarySecurityAuditor.get_cached(args.pe)
            static_res = auditor.analyze_static_and_entropy()
            hdr_res = auditor.inspect_pe_headers()
            pesieve_res: Dict[str, Any] = (
                auditor.scan_process_memory_pesieve(args.pid)
                if args.pid
                else {
                    "status": "skipped",
                    "reason": "No live PID provided (--pid omitted)",
                    "pid": None,
                    "report": {},
                }
            )
        except InvalidPEFormatError as exc:
            print(f"InvalidPEFormatError: {exc}", file=sys.stderr)
            return 2

        sys_res = BinarySecurityAuditor.audit_system_and_token(args.pid)
        matrix_res = BinarySecurityAuditor.build_drm_vs_malware_matrix(
            static_res,
            hdr_res,
            pesieve_res if args.pid else None,
            sys_res,
        )
        mitre_res = map_to_mitre_attack(
            static_res,
            hdr_res,
            pesieve_res if args.pid else None,
            sys_res,
        )
        iocs_res = extract_strings_and_iocs(args.pe, sections=static_res.get("sections"))
        findings_res = explain_forensic_findings(
            static_res,
            hdr_res,
            iocs_res,
            pesieve_res if args.pid else None,
            sys_res,
            None,
        )
        single_report = {
            "static": static_res,
            "headers": hdr_res,
            "pesieve": pesieve_res,
            "system_audit": sys_res,
            "drm_vs_malware": matrix_res,
            "mitre_attack": mitre_res,
            "string_iocs": iocs_res,
            "evidence_findings": findings_res,
        }

    if args.folder:
        if not os.path.isdir(args.folder):
            print(f"[ERROR] Target folder not found: {args.folder}", file=sys.stderr)
            return 2
        folder_report = BinarySecurityAuditor.scan_game_folder(
            args.folder,
            deep_die=bool(args.deep_die),
        )

    payload: Dict[str, Any] = dict(single_report or {})
    if folder_report is not None:
        payload["folder_triage"] = folder_report
    payload["research_continuity"] = BinarySecurityAuditor.build_research_continuity_summary(
        single_report,
        folder_report,
    )

    out_json = args.out or args.json
    if out_json:
        with open(out_json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"[OK] JSON report written to {out_json}")

    if args.report:
        from vexa.report_generator import export_documentation_bundle

        md_path, html_path = export_documentation_bundle(
            args.report,
            single_report=single_report,
            folder_report=folder_report,
        )
        print(f"[OK] Documentation bundle written to {md_path} and {html_path}")

    if not out_json and not args.report:
        print(json.dumps(payload.get("research_continuity") or payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

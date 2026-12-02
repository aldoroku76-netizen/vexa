"""Native Windows WebView2 bridge for VEXA v4.2.0 Enterprise Digital Forensics Hub."""

import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import webbrowser

from vexa.core.orchestrator import ENGINE_SPECS, engine_status, launch_pebear_process
from vexa.utils.paths import get_resource_path, load_user_prefs, save_user_prefs
from vexa.win_integration import apply_hwnd_icon_and_dark_titlebar, init_windows_app_id

_CORE_LOCK = threading.Lock()
_CORE_CACHE: Optional[Tuple[Any, ...]] = None


def _get_core() -> Tuple[Any, ...]:
    """Lazily import heavy PE, MITRE, IOC, unpacker, and exporter modules so GUI renders in <1.5s."""
    global _CORE_CACHE
    if _CORE_CACHE is not None:
        return _CORE_CACHE
    with _CORE_LOCK:
        if _CORE_CACHE is None:
            from vexa.core.evidence_explainer import explain_forensic_findings
            from vexa.core.mitre_mapper import map_to_mitre_attack
            from vexa.core.report_exporter import export_corporate_html_report, export_csv_summary
            from vexa.core.string_ioc_extractor import extract_strings_and_iocs
            from vexa.core.unpacker_engine import (
                carve_embedded_payloads,
                detect_unpack_opportunities,
                dynamic_unpack_and_reaudit,
                static_unpack_upx_and_diff,
            )
            from vexa.sec_auditor_core import BinarySecurityAuditor, InvalidPEFormatError

            _CORE_CACHE = (
                BinarySecurityAuditor,
                InvalidPEFormatError,
                map_to_mitre_attack,
                export_corporate_html_report,
                export_csv_summary,
                extract_strings_and_iocs,
                explain_forensic_findings,
                detect_unpack_opportunities,
                static_unpack_upx_and_diff,
                carve_embedded_payloads,
                dynamic_unpack_and_reaudit,
            )
    return _CORE_CACHE


def _default_custody() -> Dict[str, str]:
    return {
        "case_id": f"VEXA-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}",
        "examiner": os.environ.get("USERNAME") or "DFIR Examiner",
        "acquisition_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
    }


class VexaWebApi:
    """Thread-safe JS-to-Python API exposed to the WebView2 UI."""

    def __init__(self) -> None:
        self._window: Any = None
        self._busy_lock = threading.Lock()
        self._is_busy = False
        self._cancel_event = threading.Event()
        self.current_report: Dict[str, Any] = {}
        self.current_folder_report: Dict[str, Any] = {}
        self.custody: Dict[str, str] = _default_custody()

    def attach_window(self, window: Any) -> None:
        self._window = window

    def _emit_js(self, fn_name: str, payload: Any) -> None:
        if self._window is None:
            return
        try:
            encoded = json.dumps(payload)
            self._window.evaluate_js(f"window.{fn_name} && window.{fn_name}({encoded});")
        except Exception:
            pass

    def _emit_progress(self, stage: int, percent: float, phase: str, message: str, active: bool = True) -> None:
        self._emit_js(
            "vexaOnProgress",
            {
                "stage": stage,
                "percent": round(percent, 1),
                "phase": phase,
                "message": message,
                "active": active,
            },
        )

    def get_preferences(self) -> Dict[str, Any]:
        return load_user_prefs()

    def save_preferences(self, prefs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return save_user_prefs(prefs)

    def get_engine_status(self) -> Dict[str, Any]:
        return engine_status()

    def locate_engine_executable(self, engine_key: str) -> Dict[str, Any]:
        if engine_key not in ENGINE_SPECS:
            return {"ok": False, "message": f"Unknown engine key: {engine_key}"}
        if self._window is None:
            return {"ok": False, "message": "Window not ready"}

        import webview

        spec = ENGINE_SPECS[engine_key]
        result = self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=(f"{spec['display_name']} ({spec['exe_name']};*.exe)", "All Files (*.*)"),
        )
        if not result:
            return {"ok": False, "cancelled": True, "engines": engine_status()}

        chosen = str(result[0])
        if not os.path.isfile(chosen):
            return {"ok": False, "message": f"Selected executable not found: {chosen}", "engines": engine_status()}

        save_user_prefs({"tool_paths": {engine_key: os.path.abspath(chosen)}})
        updated = engine_status()
        self._emit_js("vexaOnEnginesUpdated", updated)
        return {"ok": True, "path": os.path.abspath(chosen), "engines": updated}

    def open_external_url(self, url: str) -> Dict[str, Any]:
        clean = (url or "").strip()
        if not clean.startswith("https://"):
            return {"ok": False, "message": "Only https:// URLs are permitted."}
        try:
            webbrowser.open(clean, new=2)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}

    def get_initial_state(self) -> Dict[str, Any]:
        return {
            "version": "4.2.0",
            "author": "Timotius",
            "custody": self.custody,
            "prefs": self.get_preferences(),
            "engines": engine_status(),
            "has_report": bool(self.current_report),
            "has_folder_report": bool(self.current_folder_report),
        }

    def browse_pe(self) -> Dict[str, Any]:
        if self._window is None:
            return {"path": ""}
        import webview

        result = self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=("PE Binaries (*.exe;*.dll;*.sys;*.ocx;*.scr;*.asi;*.pyd;*.bin)", "All Files (*.*)"),
        )
        if result and len(result) > 0:
            path = str(result[0])
            return {"path": path, "is_dir": os.path.isdir(path)}
        return {"path": ""}

    def browse_folder(self) -> Dict[str, Any]:
        if self._window is None:
            return {"path": ""}
        import webview

        result = self._window.create_file_dialog(webview.FileDialog.FOLDER, allow_multiple=False)
        if result and len(result) > 0:
            return {"path": str(result[0])}
        return {"path": ""}

    def list_processes(self) -> List[Dict[str, Any]]:
        auditor_cls = _get_core()[0]
        return auditor_cls.list_running_processes()

    def copy_to_clipboard(self, text: str) -> Dict[str, Any]:
        if not text:
            return {"ok": False, "message": "Nothing to copy"}
        try:
            import ctypes

            cf_unicodetext = 13
            gmem_moveable = 0x0002
            data = (text + "\0").encode("utf-16-le")
            h_mem = ctypes.windll.kernel32.GlobalAlloc(gmem_moveable, len(data))
            p_mem = ctypes.windll.kernel32.GlobalLock(h_mem)
            ctypes.memmove(p_mem, data, len(data))
            ctypes.windll.kernel32.GlobalUnlock(h_mem)
            if ctypes.windll.user32.OpenClipboard(0):
                ctypes.windll.user32.EmptyClipboard()
                ctypes.windll.user32.SetClipboardData(cf_unicodetext, h_mem)
                ctypes.windll.user32.CloseClipboard()
                return {"ok": True}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}
        return {"ok": False, "message": "Clipboard unavailable"}

    def open_pebear(self, pe_path: str = "") -> Dict[str, Any]:
        """Launch external PE-bear.exe with target PE if loaded, or standalone in standby mode."""
        clean = (pe_path or "").strip()
        return launch_pebear_process(clean if (clean and os.path.isfile(clean)) else None)

    def cancel_scan(self) -> Dict[str, Any]:
        with self._busy_lock:
            busy = self._is_busy
        if not busy:
            return {"ok": False, "message": "No active scan to cancel."}
        self._cancel_event.set()
        self._emit_progress(0, 0.0, "CANCELLING", "Cancelling active scan...", True)
        return {"ok": True}

    def _begin_worker(self, worker_fn: Any) -> Dict[str, Any]:
        with self._busy_lock:
            if self._is_busy:
                return {"started": False, "message": "Another forensic task is already running."}
            self._is_busy = True
            self._cancel_event.clear()

        def wrapper() -> None:
            try:
                worker_fn()
            except Exception as exc:
                self._emit_js("vexaOnError", {"message": str(exc)})
                self._emit_progress(0, 0.0, "ERROR", f"Error: {exc}", False)
            finally:
                with self._busy_lock:
                    self._is_busy = False
                self._emit_js("vexaOnIdle", {})

        threading.Thread(target=wrapper, daemon=True).start()
        return {"started": True}

    def run_full_audit(
        self,
        pe_path: str,
        pid_str: str = "",
        custody: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        clean_pe = (pe_path or "").strip()
        clean_pid = (pid_str or "").strip()
        if custody:
            self.custody.update({k: str(v) for k, v in custody.items() if k in ("case_id", "examiner", "acquisition_utc")})
        else:
            self.custody["acquisition_utc"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

        if clean_pid and (not clean_pid.isdigit() or int(clean_pid) <= 0):
            return {"started": False, "message": "PID must be a positive integer (> 0)."}
        pid = int(clean_pid) if clean_pid else None

        if clean_pe and os.path.isdir(clean_pe):
            return self.run_folder_triage(clean_pe, deep_die=False)
        if not clean_pe and pid is None:
            return {"started": False, "message": "Select or drop a PE binary (.exe/.dll/.sys) or attach a live PID."}
        if clean_pe and not os.path.isfile(clean_pe):
            return {"started": False, "message": f"Target file not found: {clean_pe}"}

        def job() -> None:
            (
                auditor_cls,
                _,
                mitre_fn,
                _,
                _,
                extract_iocs_fn,
                explain_fn,
                detect_unpack_fn,
                _,
                _,
                _,
            ) = _get_core()
            static_res: Dict[str, Any] = {}
            hdr_res: Dict[str, Any] = {}
            iocs_res: Dict[str, Any] = {"total_iocs": 0, "categories": {}, "items": [], "xor_detections": []}
            unpack_opp: Dict[str, Any] = {"recommended": False, "reasons": []}
            pesieve_res: Dict[str, Any] = {
                "status": "skipped",
                "reason": "No live PID provided",
                "pid": None,
                "report": {},
            }

            if clean_pe:
                bname = os.path.basename(clean_pe)
                self._emit_progress(1, 14.0, "STAGE 1/5", f"Layer 1: Hashing & stratified entropy ({bname})...", True)
                auditor = auditor_cls.get_cached(clean_pe)
                static_res = auditor.analyze_static_and_entropy()
                if self._cancel_event.is_set():
                    self._emit_progress(0, 0.0, "CANCELLED", "Audit cancelled by operator.", False)
                    return

                self._emit_progress(2, 36.0, "STAGE 2/5", f"Layer 2: Parsing PE headers, IAT, Imphash & Strings/XOR ({bname})...", True)
                hdr_res = auditor.inspect_pe_headers()
                iocs_res = extract_iocs_fn(clean_pe, sections=static_res.get("sections"))
                unpack_opp = detect_unpack_fn(clean_pe, static_res=static_res, hdr_res=hdr_res)
                if self._cancel_event.is_set():
                    self._emit_progress(0, 0.0, "CANCELLED", "Audit cancelled by operator.", False)
                    return

                if pid is not None:
                    self._emit_progress(3, 62.0, "STAGE 3/5", f"Layer 3: Scanning PID {pid} via PE-sieve...", True)
                    pesieve_res = auditor.scan_process_memory_pesieve(pid)
            elif pid is not None:
                self._emit_progress(3, 45.0, "STAGE 3/5", f"Layer 3: Scanning PID {pid} via PE-sieve...", True)
                pesieve_res = auditor_cls.scan_pid_pesieve(pid)

            if self._cancel_event.is_set():
                self._emit_progress(0, 0.0, "CANCELLED", "Audit cancelled by operator.", False)
                return

            self._emit_progress(4, 80.0, "STAGE 4/5", "Layer 4: Auditing OS tokens, drivers, posture & Registry...", True)
            sys_res = auditor_cls.audit_system_and_token(
                pid,
                progress_cb=lambda msg: self._emit_progress(4, 88.0, "STAGE 4/5", msg, True),
            )

            self._emit_progress(5, 95.0, "STAGE 5/5", "Layer 5: Correlating Explainable Evidence, MITRE & DRM Matrix...", True)
            matrix_res = auditor_cls.build_drm_vs_malware_matrix(
                static_res,
                hdr_res,
                pesieve_res if pid is not None else None,
                sys_res,
            )
            mitre_res = mitre_fn(static_res, hdr_res, pesieve_res, sys_res)
            findings_res = explain_fn(static_res, hdr_res, iocs_res, pesieve_res, sys_res, None)

            self.current_report = {
                "static": static_res,
                "headers": hdr_res,
                "string_iocs": iocs_res,
                "unpack_opportunities": unpack_opp,
                "evidence_findings": findings_res,
                "pesieve": pesieve_res,
                "system_audit": sys_res,
                "drm_vs_malware": matrix_res,
                "mitre_attack": mitre_res,
            }
            self.custody["acquisition_utc"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
            self._emit_js(
                "vexaOnAuditComplete",
                {
                    "report": self.current_report,
                    "custody": self.custody,
                },
            )
            self._emit_progress(5, 100.0, "COMPLETE", "Audit completed across all 5 forensic layers.", False)

        return self._begin_worker(job)

    def run_single_layer(self, layer: int, pe_path: str, pid_str: str = "") -> Dict[str, Any]:
        clean_pe = (pe_path or "").strip()
        clean_pid = (pid_str or "").strip()
        if clean_pid and (not clean_pid.isdigit() or int(clean_pid) <= 0):
            return {"started": False, "message": "PID must be a positive integer (> 0)."}
        pid = int(clean_pid) if clean_pid else None

        if layer in (1, 2) and (not clean_pe or not os.path.isfile(clean_pe)):
            return {"started": False, "message": "Select a valid PE binary first."}
        if layer == 3 and pid is None:
            return {"started": False, "message": "Enter or pick a running PID for PE-sieve memory scanning."}

        def job() -> None:
            (
                auditor_cls,
                _,
                mitre_fn,
                _,
                _,
                extract_iocs_fn,
                explain_fn,
                _,
                _,
                _,
                _,
            ) = _get_core()
            rep = dict(self.current_report)
            if layer == 1:
                self._emit_progress(1, 25.0, "LAYER 1", "Analyzing static hashes, DIE & section entropy...", True)
                rep["static"] = auditor_cls.get_cached(clean_pe).analyze_static_and_entropy()
                rep["string_iocs"] = extract_iocs_fn(clean_pe, sections=rep["static"].get("sections"))
            elif layer == 2:
                self._emit_progress(2, 35.0, "LAYER 2", "Inspecting PE headers, IAT, Imphash & VUNEs...", True)
                rep["headers"] = auditor_cls.get_cached(clean_pe).inspect_pe_headers()
            elif layer == 3 and pid is not None:
                self._emit_progress(3, 45.0, "LAYER 3", f"Scanning live PID {pid} memory via PE-sieve...", True)
                if clean_pe and os.path.isfile(clean_pe):
                    rep["pesieve"] = auditor_cls.get_cached(clean_pe).scan_process_memory_pesieve(pid)
                else:
                    rep["pesieve"] = auditor_cls.scan_pid_pesieve(pid)
            elif layer == 4:
                self._emit_progress(4, 50.0, "LAYER 4", "Auditing OS token privileges, drivers & posture...", True)
                rep["system_audit"] = auditor_cls.audit_system_and_token(pid)

            s = rep.get("static") or {}
            h = rep.get("headers") or {}
            p = rep.get("pesieve")
            sys_a = rep.get("system_audit")
            iocs_a = rep.get("string_iocs") or {}
            rep["drm_vs_malware"] = auditor_cls.build_drm_vs_malware_matrix(s, h, p, sys_a)
            rep["mitre_attack"] = mitre_fn(s, h, p, sys_a)
            rep["evidence_findings"] = explain_fn(s, h, iocs_a, p, sys_a, rep.get("unpack_result"))
            self.current_report = rep
            self._emit_js("vexaOnAuditComplete", {"report": self.current_report, "custody": self.custody})
            self._emit_progress(5, 100.0, "DONE", f"Layer {layer} telemetry updated.", False)

        return self._begin_worker(job)

    def run_static_unpack_upx(self, pe_path: str) -> Dict[str, Any]:
        clean = (pe_path or "").strip()
        if not clean or not os.path.isfile(clean):
            return {"started": False, "message": "Select a valid PE binary to unpack with UPX."}

        def job() -> None:
            unpack_fn = _get_core()[8]
            self._emit_progress(1, 30.0, "STATIC UNPACK", "Decompressing target in isolated quarantine via upx.exe...", True)
            res = unpack_fn(clean, before_report=self.current_report or None)
            if res.get("ok") and self.current_report:
                self.current_report["unpack_diff"] = res.get("diff")
            self._emit_js("vexaOnUnpackComplete", res)
            self._emit_progress(
                5,
                100.0 if res.get("ok") else 0.0,
                "COMPLETE" if res.get("ok") else "ERROR",
                "Static UPX unpack & re-audit finished." if res.get("ok") else (res.get("message") or "UPX unpack failed"),
                False,
            )

        return self._begin_worker(job)

    def run_carve_payloads(self, pe_path: str) -> Dict[str, Any]:
        clean = (pe_path or "").strip()
        if not clean or not os.path.isfile(clean):
            return {"started": False, "message": "Select a valid PE binary to scan overlays & .rsrc."}

        def job() -> None:
            explain_fn = _get_core()[6]
            carve_fn = _get_core()[9]
            self._emit_progress(2, 40.0, "CARVING", "Scanning overlay & .rsrc for embedded PEs, ZIPs & scripts...", True)
            res = carve_fn(clean, write_files=True)
            if self.current_report and res.get("ok"):
                self.current_report["carve_result"] = res
                self.current_report["evidence_findings"] = explain_fn(
                    self.current_report.get("static"),
                    self.current_report.get("headers"),
                    self.current_report.get("string_iocs"),
                    self.current_report.get("pesieve"),
                    self.current_report.get("system_audit"),
                    res,
                )
            self._emit_js("vexaOnCarveComplete", res)
            cnt = len(res.get("carved_payloads") or [])
            self._emit_progress(5, 100.0, "COMPLETE", f"Payload carver finished: {cnt} artifact(s) extracted to quarantine.", False)

        return self._begin_worker(job)

    def run_dynamic_unpack(self, pid_str: str) -> Dict[str, Any]:
        clean_pid = (pid_str or "").strip()
        if not clean_pid.isdigit() or int(clean_pid) <= 0:
            return {"started": False, "message": "Attach a valid running PID (> 0) before dynamic memory unpacking."}
        pid = int(clean_pid)

        def job() -> None:
            dyn_fn = _get_core()[10]
            self._emit_progress(3, 35.0, "DYNAMIC UNPACK", f"Dumping & reconstructing modules from PID {pid} via PE-sieve...", True)
            res = dyn_fn(pid)
            self._emit_js("vexaOnDynamicUnpackComplete", res)
            cnt = len(res.get("dumped_payloads") or [])
            self._emit_progress(
                5,
                100.0 if res.get("ok") else 0.0,
                "COMPLETE" if res.get("ok") else "ERROR",
                f"Dynamic unpack complete: {cnt} dumped payload(s) ready for inspection." if res.get("ok") else (res.get("message") or "Dynamic unpack failed"),
                False,
            )

        return self._begin_worker(job)

    def run_folder_triage(self, folder_path: str, deep_die: bool = False) -> Dict[str, Any]:
        clean_dir = (folder_path or "").strip()
        if not clean_dir or not os.path.isdir(clean_dir):
            return {"started": False, "message": "Select a valid directory for batch directory triage."}

        def job() -> None:
            auditor_cls = _get_core()[0]
            self._emit_progress(1, 5.0, "DIRECTORY TRIAGE", f"Parallel triage queued: {os.path.basename(clean_dir)}...", True)
            data = auditor_cls.scan_game_folder(
                clean_dir,
                detail_progress_cb=lambda pct, ph, msg: self._emit_progress(1, pct, ph, msg, True),
                deep_die=bool(deep_die),
                cancel_event=self._cancel_event,
            )
            self.current_folder_report = data
            self._emit_js("vexaOnFolderComplete", {"folder_report": data})
            st = data.get("stats") or {}
            if data.get("cancelled"):
                self._emit_progress(
                    0,
                    0.0,
                    "CANCELLED",
                    f"Directory triage cancelled ({st.get('pe_files_scanned', 0)} PE files audited in {data.get('elapsed_seconds', 0)}s).",
                    False,
                )
            else:
                self._emit_progress(
                    5,
                    100.0,
                    "COMPLETE",
                    f"Parallel triage finished: {st.get('pe_files_scanned', 0)} PE files in {data.get('elapsed_seconds', 0)}s ({st.get('non_mz_skipped', 0)} non-MZ skipped).",
                    False,
                )

        return self._begin_worker(job)

    def export_report(self, fmt: str, custody: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not self.current_report and not self.current_folder_report:
            return {"ok": False, "message": "Run an audit or directory triage before exporting."}
        if custody:
            self.custody.update({k: str(v) for k, v in custody.items() if k in ("case_id", "examiner", "acquisition_utc")})
        if self._window is None:
            return {"ok": False, "message": "Window not ready"}

        import webview

        auditor_cls, _, _, html_export_fn, csv_export_fn, *_ = _get_core()
        fmt_l = (fmt or "html").lower().strip()
        ext_map = {
            "html": (".html", "VEXA_Forensic_Report.html", ("HTML Forensic Report (*.html)", "All Files (*.*)")),
            "json": (".json", "VEXA_Forensic_Report.json", ("JSON Telemetry (*.json)", "All Files (*.*)")),
            "csv": (".csv", "VEXA_Triage_Summary.csv", ("CSV Summary (*.csv)", "All Files (*.*)")),
        }
        ext, default_name, ftypes = ext_map.get(fmt_l, ext_map["html"])
        out_res = self._window.create_file_dialog(
            webview.FileDialog.SAVE,
            save_filename=default_name,
            file_types=ftypes,
        )
        if not out_res:
            return {"ok": False, "cancelled": True}

        out_path = str(out_res[0] if isinstance(out_res, (list, tuple)) else out_res)
        if not out_path.lower().endswith(ext):
            out_path += ext

        combined = dict(self.current_report)
        if self.current_folder_report:
            combined["folder_triage"] = self.current_folder_report
        combined["research_continuity"] = auditor_cls.build_research_continuity_summary(
            self.current_report or None,
            self.current_folder_report or None,
        )

        try:
            if fmt_l == "html":
                saved = html_export_fn(out_path, combined, custody=self.custody)
            elif fmt_l == "csv":
                saved = csv_export_fn(out_path, combined)
            else:
                with open(out_path, "w", encoding="utf-8") as fh:
                    json.dump({"custody": self.custody, **combined}, fh, indent=2)
                saved = os.path.abspath(out_path)
            return {"ok": True, "path": saved}
        except OSError as exc:
            return {"ok": False, "message": str(exc)}


def launch_webview_gui() -> None:
    """Launch the VEXA v4.2.0 WebView2 Enterprise Digital Forensics Hub."""
    import webview
    from webview.dom import DOMEventHandler

    init_windows_app_id()
    api = VexaWebApi()
    index_path = os.path.abspath(get_resource_path(os.path.join("src", "vexa", "ui", "web", "index.html")))
    index_url = Path(index_path).as_uri()
    ico_path = get_resource_path(os.path.join("assets", "vexa_logo.ico"))

    window = webview.create_window(
        title="VEXA v4.2.0 // Enterprise Digital Forensics Hub",
        url=index_url,
        js_api=api,
        width=1360,
        height=860,
        min_size=(1060, 680),
        background_color="#09090B",
        text_select=True,
    )
    api.attach_window(window)

    def _on_drop(e: Dict[str, Any]) -> None:
        files = (e.get("dataTransfer") or {}).get("files") or []
        for f in files:
            full_path = f.get("pywebviewFullPath")
            if full_path:
                api._emit_js("vexaOnFileDropped", {"path": full_path, "is_dir": os.path.isdir(full_path)})
                break

    def _on_shown() -> None:
        try:
            hwnd = int(window.native.Handle.ToInt64()) if hasattr(window.native.Handle, "ToInt64") else int(window.native.Handle)
            apply_hwnd_icon_and_dark_titlebar(hwnd)
        except Exception:
            pass
        try:
            window.dom.document.events.drop += DOMEventHandler(_on_drop, True, True)
        except Exception:
            pass
        threading.Thread(target=_get_core, daemon=True).start()

    window.events.shown += _on_shown
    webview.start(
        gui="edgechromium",
        icon=ico_path if os.path.isfile(ico_path) else None,
        debug=False,
    )

import json
import os
import queue
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional

from vexa.help_content import HELP_TOPICS, build_combined_help_markdown, get_help_topic_text
from vexa.resource_resolver import get_resource_path
from vexa.report_generator import (
    _extract_pesieve_metrics,
    _format_sig_cell,
    export_documentation_bundle,
    export_pebear_documentation_bundle,
    format_die_summary,
)
from vexa.sec_auditor_core import BinarySecurityAuditor, PE_EXTENSIONS
from vexa.win_integration import apply_window_icons_and_dark_titlebar, init_windows_app_id

BG_ROOT = "#09090B"
BG_SURFACE = "#121215"
BG_ROW_ALT = "#0E0E11"
BG_ELEVATED = "#18181B"
BG_ROW_RWX = "#2A1215"
BG_ROW_DRM = "#241D0B"
FG_PRIMARY = "#FAFAFA"
FG_MUTED = "#A1A1AA"
ACCENT_LIME = "#CCFF00"
ACCENT_LIME_HOVER = "#D9FF33"
STATUS_WARN = "#F59E0B"
STATUS_DANGER = "#EF4444"
BORDER_RAW = "#27272A"
BORDER_CONTROL = "#71717A"
SCROLL_ARROW = "#71717A"

FONT_FAMILY_FALLBACK = "Consolas"
MAX_TEXT_BUFFER_CHARS = 120000


def _resolve_mono_family(root: tk.Misc) -> str:
    """Select JetBrains Mono when installed so hex columns and ASCII bars align cleanly."""
    try:
        installed = set(tkfont.families(root))
        if "JetBrains Mono" in installed:
            return "JetBrains Mono"
    except Exception:
        pass
    return FONT_FAMILY_FALLBACK


class AutoHideScrollbar(ttk.Scrollbar):
    """Flat dark scrollbar that automatically hides when all content fits cleanly."""

    def __init__(self, master: tk.Misc, **kwargs: Any):
        super().__init__(master, **kwargs)
        self._geom_mode: Optional[str] = None
        self._grid_kwargs: Dict[str, Any] = {}
        self._last_show_ts: float = 0.0
        self._hide_lock_until: float = 0.0

    def grid(self, **kwargs: Any) -> None:
        self._geom_mode = "grid"
        if kwargs:
            self._grid_kwargs = dict(kwargs)
            super().grid(**self._grid_kwargs)
            self.grid_remove()
        else:
            super().grid(**self._grid_kwargs)

    def set(self, first: Any, last: Any) -> None:
        span = float(last) - float(first)
        parent_sized = self.master.winfo_width() > 1 and self.master.winfo_height() > 1
        now = time.monotonic()
        if span <= 0.0 or span >= 1.0 or not parent_sized:
            # Break synchronous 2-axis tk.Text scrollbar oscillation cleanly:
            # never hide right after showing or while within a flip-lock window.
            if self._geom_mode == "grid" and self.grid_info():
                if not parent_sized or (now - self._last_show_ts >= 0.25 and now >= self._hide_lock_until):
                    self.grid_remove()
                else:
                    self._hide_lock_until = max(self._hide_lock_until, now + 0.5)
        else:
            if self._geom_mode == "grid" and not self.grid_info():
                if now - self._last_show_ts < 0.25:
                    self._hide_lock_until = now + 1.5
                self._last_show_ts = now
                super().grid(**self._grid_kwargs)
        super().set(first, last)


class VexaForensicApp(tk.Tk):
    def __init__(self):
        init_windows_app_id()
        super().__init__()

        self.mono_family = _resolve_mono_family(self)
        self.font_mono = (self.mono_family, 10)
        self.font_mono_bold = (self.mono_family, 10, "bold")
        self.font_header = (self.mono_family, 12, "bold")

        self.title("VEXA // PE & DRM FORENSIC AUDITOR [v3.0 TURBO]")
        self.geometry("1220x780")
        self.minsize(1020, 660)
        self.configure(bg=BG_ROOT)

        apply_window_icons_and_dark_titlebar(self)

        self.current_report: Dict[str, Any] = {}
        self.current_folder_report: Dict[str, Any] = {}
        self._section_inspector_cache: Dict[str, str] = {}
        self._folder_detail_cache: Dict[str, str] = {}
        self._folder_item_cache: Dict[str, Dict[str, Any]] = {}
        self._sec_rows: List[Dict[str, Any]] = []
        self._sort_state: Dict[str, bool] = {}
        self._icons: Dict[str, Optional[tk.PhotoImage]] = {}
        self._action_buttons: List[tk.Button] = []
        self._help_win: Optional[tk.Toplevel] = None
        self._proc_picker_win: Optional[tk.Toplevel] = None
        self._is_busy = False
        self._last_task_error = False
        self._task_start_ts: float = 0.0
        self._progress_percent: float = 0.0
        self._progress_phase: str = "IDLE"
        self._progress_pulse: bool = False
        self._pulse_offset: float = 0.0
        self.ui_queue: queue.Queue = queue.Queue()

        self._load_icons()
        self._configure_styles()
        self._build_top_bar()
        self._build_workspace()
        self._build_status_strip()
        self._render_standby_state()

        self.bind("<F1>", lambda _e: self.open_help_dialog())
        self.after(25, self._process_ui_queue)

    def _load_icons(self) -> None:
        icon_files = {
            "header_logo": os.path.join("assets", "vexa_header_28.png"),
            "run_audit": os.path.join("assets", "icons", "run_audit.png"),
            "browse": os.path.join("assets", "icons", "browse.png"),
            "pick_proc": os.path.join("assets", "icons", "pick_proc.png"),
            "pebear": os.path.join("assets", "icons", "pebear.png"),
            "export_json": os.path.join("assets", "icons", "export_json.png"),
            "copy": os.path.join("assets", "icons", "copy.png"),
            "layer_static": os.path.join("assets", "icons", "layer_static.png"),
            "layer_headers": os.path.join("assets", "icons", "layer_headers.png"),
            "layer_pesieve": os.path.join("assets", "icons", "layer_pesieve.png"),
            "layer_token": os.path.join("assets", "icons", "layer_token.png"),
        }
        for key, rel_p in icon_files.items():
            full_p = get_resource_path(rel_p)
            if os.path.isfile(full_p):
                try:
                    self._icons[key] = tk.PhotoImage(file=full_p)
                except Exception:
                    self._icons[key] = None
            else:
                self._icons[key] = None

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=BG_ROOT)
        style.configure("Surface.TFrame", background=BG_SURFACE)

        for sb_style in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(
                sb_style,
                gripcount=0,
                background=BORDER_RAW,
                darkcolor=BORDER_RAW,
                lightcolor=BORDER_RAW,
                troughcolor=BG_ROOT,
                bordercolor=BG_ROOT,
                arrowcolor=SCROLL_ARROW,
                relief="flat",
                borderwidth=0,
            )
            style.map(
                sb_style,
                background=[("active", "#3F3F46"), ("pressed", ACCENT_LIME)],
                arrowcolor=[("active", ACCENT_LIME)],
            )

        style.configure("TNotebook", background=BG_ROOT, borderwidth=0, tabmargins=[0, 0, 0, 0])
        style.configure(
            "TNotebook.Tab",
            background=BG_SURFACE,
            foreground=FG_MUTED,
            font=(self.mono_family, 8, "bold"),
            padding=[2, 5],
            borderwidth=1,
            bordercolor=BORDER_RAW,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_ELEVATED)],
            foreground=[("selected", ACCENT_LIME)],
        )

        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure(
            "Treeview",
            background=BG_SURFACE,
            foreground=FG_PRIMARY,
            fieldbackground=BG_SURFACE,
            font=self.font_mono,
            rowheight=26,
            borderwidth=0,
            relief="flat",
        )
        style.configure(
            "Treeview.Heading",
            background=BG_ELEVATED,
            foreground=FG_PRIMARY,
            font=self.font_mono_bold,
            relief="flat",
            borderwidth=0,
            bordercolor=BORDER_RAW,
            lightcolor=BG_ELEVATED,
            darkcolor=BG_ELEVATED,
            padding=[6, 6],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", BORDER_RAW)],
            foreground=[("active", ACCENT_LIME)],
        )
        style.map(
            "Treeview",
            background=[("selected", "#27272A")],
            foreground=[("selected", ACCENT_LIME)],
        )

    def _make_btn(
        self,
        parent: tk.Misc,
        text: str,
        cmd: Callable[[], None],
        icon_key: Optional[str] = None,
        accent: bool = False,
        track_busy: bool = False,
        anchor: str = "center",
    ) -> tk.Button:
        rest_bg = ACCENT_LIME if accent else BG_ELEVATED
        rest_fg = "#000000" if accent else FG_PRIMARY
        rest_border = ACCENT_LIME if accent else BORDER_CONTROL
        hover_bg = ACCENT_LIME_HOVER if accent else BG_ELEVATED
        hover_fg = "#000000" if accent else ACCENT_LIME
        ic = self._icons.get(icon_key) if icon_key else None

        btn = tk.Button(
            parent,
            text=text,
            image=ic,
            compound=tk.LEFT if ic else tk.NONE,
            command=cmd,
            bg=rest_bg,
            fg=rest_fg,
            activebackground=FG_PRIMARY,
            activeforeground="#000000",
            disabledforeground=FG_MUTED,
            font=self.font_mono_bold,
            relief="flat",
            bd=0,
            padx=10,
            pady=5,
            anchor=anchor,
            cursor="hand2",
            takefocus=1,
            highlightthickness=1,
            highlightbackground=rest_border,
            highlightcolor=ACCENT_LIME,
        )

        def on_enter(_e: tk.Event) -> None:
            if str(btn.cget("state")) != tk.DISABLED:
                btn.configure(bg=hover_bg, fg=hover_fg, highlightbackground=ACCENT_LIME)

        def on_leave(_e: tk.Event) -> None:
            if str(btn.cget("state")) != tk.DISABLED:
                btn.configure(bg=rest_bg, fg=rest_fg, highlightbackground=rest_border)

        def on_key(_e: tk.Event) -> str:
            if str(btn.cget("state")) != tk.DISABLED:
                btn.invoke()
            return "break"

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        btn.bind("<Return>", on_key)
        btn.bind("<space>", on_key)

        if track_busy:
            self._action_buttons.append(btn)
        return btn

    def _build_top_bar(self) -> None:
        top_container = tk.Frame(self, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        top_container.pack(fill=tk.X, padx=12, pady=(10, 6))

        row1 = tk.Frame(top_container, bg=BG_SURFACE)
        row1.pack(fill=tk.X, padx=10, pady=(8, 4))

        if self._icons.get("header_logo"):
            tk.Label(row1, image=self._icons["header_logo"], bg=BG_SURFACE).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(row1, text="VEXA//AUDIT", bg=BG_SURFACE, fg=ACCENT_LIME, font=self.font_header).pack(side=tk.LEFT)
        tk.Label(
            row1,
            text="PE & CRACK SUITE",
            bg=BG_SURFACE,
            fg=FG_MUTED,
            font=self.font_mono,
        ).pack(side=tk.LEFT, padx=8)

        self.btn_run_all = self._make_btn(
            row1, "RUN FULL AUDIT", self.run_full_pipeline, icon_key="run_audit", accent=True, track_busy=True
        )
        self.btn_run_all.pack(side=tk.RIGHT, padx=(4, 0))
        self.btn_export_docs = self._make_btn(
            row1, "EXPORT REPORT", self.export_forensic_docs, icon_key="export_json", track_busy=True
        )
        self.btn_export_docs.pack(side=tk.RIGHT, padx=4)
        self.btn_export = self._make_btn(
            row1, "EXPORT JSON", self.export_json, icon_key="export_json", track_busy=True
        )
        self.btn_export.pack(side=tk.RIGHT, padx=4)
        self.btn_pebear = self._make_btn(
            row1, "OPEN PE-BEAR", self.open_pebear, icon_key="pebear", track_busy=True
        )
        self.btn_pebear.pack(side=tk.RIGHT, padx=4)
        self.btn_help = self._make_btn(
            row1, "HELP [F1]", self.open_help_dialog, track_busy=False
        )
        self.btn_help.pack(side=tk.RIGHT, padx=4)

        divider = tk.Frame(top_container, bg=BORDER_RAW, height=1)
        divider.pack(fill=tk.X, padx=10, pady=2)

        row2 = tk.Frame(top_container, bg=BG_SURFACE)
        row2.pack(fill=tk.X, padx=10, pady=(4, 8))

        tk.Label(row2, text="TARGET PE:", bg=BG_SURFACE, fg=FG_MUTED, font=self.font_mono_bold).pack(side=tk.LEFT)
        self.pe_path_var = tk.StringVar()
        self.pe_entry = tk.Entry(
            row2,
            textvariable=self.pe_path_var,
            bg=BG_ROOT,
            fg=FG_PRIMARY,
            insertbackground=ACCENT_LIME,
            font=self.font_mono,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_CONTROL,
            highlightcolor=ACCENT_LIME,
        )
        self.pe_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8, ipady=4)
        self.pe_entry.bind("<Return>", lambda _e: self.run_full_pipeline())

        self.btn_browse = self._make_btn(
            row2, "BROWSE PE", self.browse_pe, icon_key="browse", track_busy=True
        )
        self.btn_browse.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_scan_folder = self._make_btn(
            row2, "SCAN FOLDER", self.browse_and_scan_folder, icon_key="layer_static", track_busy=True
        )
        self.btn_scan_folder.pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(row2, text="PID (OPT):", bg=BG_SURFACE, fg=FG_MUTED, font=self.font_mono_bold).pack(side=tk.LEFT)
        self.pid_var = tk.StringVar()
        self.pid_entry = tk.Entry(
            row2,
            textvariable=self.pid_var,
            bg=BG_ROOT,
            fg=FG_PRIMARY,
            insertbackground=ACCENT_LIME,
            font=self.font_mono,
            relief="flat",
            width=8,
            highlightthickness=1,
            highlightbackground=BORDER_CONTROL,
            highlightcolor=ACCENT_LIME,
        )
        self.pid_entry.pack(side=tk.LEFT, padx=8, ipady=4)
        self.pid_entry.bind("<Return>", lambda _e: self.run_pesieve_only())

        self.btn_pick_proc = self._make_btn(
            row2, "PICK PROC", self.open_process_picker, icon_key="pick_proc", track_busy=True
        )
        self.btn_pick_proc.pack(side=tk.LEFT)

    def _build_workspace(self) -> None:
        body = tk.Frame(self, bg=BG_ROOT)
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)

        rail = tk.Frame(body, bg=BG_SURFACE, width=276, highlightthickness=1, highlightbackground=BORDER_RAW)
        rail.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 8))
        rail.pack_propagate(False)

        rail_hdr = tk.Frame(rail, bg=BG_SURFACE)
        rail_hdr.pack(fill=tk.X, padx=10, pady=(10, 6))
        tk.Label(rail_hdr, text="TELEMETRY VERDICT", bg=BG_SURFACE, fg=FG_MUTED, font=self.font_mono_bold).pack(
            side=tk.LEFT
        )
        self.btn_copy_sha = self._make_btn(rail_hdr, "COPY SHA256", self.copy_sha256, icon_key="copy")
        self.btn_copy_sha.pack(side=tk.RIGHT)

        self.verdict_label = tk.Label(
            rail,
            text="STANDBY // READY",
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=self.font_header,
            pady=12,
            highlightthickness=1,
            highlightbackground=BORDER_RAW,
        )
        self.verdict_label.pack(fill=tk.X, padx=10, pady=4)

        kv_wrap = tk.Frame(rail, bg=BG_SURFACE)
        kv_wrap.pack(fill=tk.BOTH, expand=True, padx=4, pady=2)
        self.kv_text = self._create_fast_text_panel(kv_wrap, height=16, bordered=False)

        btn_box = tk.Frame(rail, bg=BG_SURFACE)
        btn_box.pack(fill=tk.X, padx=10, pady=(4, 10))
        self.btn_l1 = self._make_btn(
            btn_box, "1. STATIC + DIE SCAN", self.run_static_only,
            icon_key="layer_static", track_busy=True, anchor="w"
        )
        self.btn_l1.pack(fill=tk.X, pady=2)
        self.btn_l2 = self._make_btn(
            btn_box, "2. HEADER & IAT AUDIT", self.run_headers_only,
            icon_key="layer_headers", track_busy=True, anchor="w"
        )
        self.btn_l2.pack(fill=tk.X, pady=2)
        self.btn_l3 = self._make_btn(
            btn_box, "3. PE-SIEVE MEM SCAN", self.run_pesieve_only,
            icon_key="layer_pesieve", track_busy=True, anchor="w"
        )
        self.btn_l3.pack(fill=tk.X, pady=2)
        self.btn_l4 = self._make_btn(
            btn_box, "4. TOKEN & REG AUDIT", self.run_sysaudit_only,
            icon_key="layer_token", track_busy=True, anchor="w"
        )
        self.btn_l4.pack(fill=tk.X, pady=2)

        self.tabs = ttk.Notebook(body)
        self.tabs.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.tab_sections = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_sections, text="[01] SECTIONS & ENTROPY")

        self.die_banner_var = tk.StringVar(value="DIE / OVERLAY // Awaiting target selection")
        die_bar = tk.Frame(self.tab_sections, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        die_bar.pack(fill=tk.X, padx=8, pady=(8, 4))
        die_lbl = tk.Label(
            die_bar,
            textvariable=self.die_banner_var,
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=self.font_mono,
            anchor="w",
            justify="left",
            wraplength=420,
        )
        die_lbl.pack(fill=tk.X, padx=8, pady=6)

        tree_wrap = tk.Frame(self.tab_sections, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)
        tree_wrap.grid_rowconfigure(0, weight=1)
        tree_wrap.grid_columnconfigure(0, weight=1)

        cols = ("name", "va", "vsize", "rsize", "entropy_bar", "perms", "verdict")
        self.sec_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", selectmode="browse")
        col_meta = [
            ("name", "SECTION", 68),
            ("va", "VA", 74),
            ("vsize", "VSIZE", 72),
            ("rsize", "RSIZE", 72),
            ("entropy_bar", "ENTROPY BAR", 136),
            ("perms", "PERMS", 52),
            ("verdict", "VERDICT", 130),
        ]
        for col_id, title, width in col_meta:
            self.sec_tree.heading(col_id, text=title, anchor="w", command=lambda c=col_id: self._sort_sections(c))
            self.sec_tree.column(col_id, width=width, minwidth=55, stretch=(col_id in ("entropy_bar", "verdict")), anchor="w")

        self.sec_tree.tag_configure("odd", background=BG_SURFACE, foreground=FG_PRIMARY)
        self.sec_tree.tag_configure("even", background=BG_ROW_ALT, foreground=FG_PRIMARY)
        self.sec_tree.tag_configure("packed", foreground=STATUS_WARN)
        self.sec_tree.tag_configure("drm_vm", background=BG_ROW_DRM, foreground=STATUS_WARN)
        self.sec_tree.tag_configure("rwx_alert", background=BG_ROW_RWX, foreground=STATUS_DANGER)

        v_scroll = AutoHideScrollbar(tree_wrap, orient=tk.VERTICAL, command=self.sec_tree.yview)
        h_scroll = AutoHideScrollbar(tree_wrap, orient=tk.HORIZONTAL, command=self.sec_tree.xview)
        self.sec_tree.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)
        self.sec_tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")

        self.sec_tree.bind("<<TreeviewSelect>>", self._on_section_row_select)
        self.sec_tree.bind("<Control-c>", lambda _e: self.copy_selected_row())

        self.sec_empty_frame = tk.Frame(tree_wrap, bg=BG_SURFACE)
        self.sec_empty_title = tk.Label(
            self.sec_empty_frame,
            text="READY // STANDBY TELEMETRY",
            bg=BG_SURFACE,
            fg=ACCENT_LIME,
            font=self.font_header,
            justify="center",
        )
        self.sec_empty_title.pack(pady=(0, 6))
        self.sec_empty_label = tk.Label(
            self.sec_empty_frame,
            text="SELECT [BROWSE] TO LOAD A PE BINARY (.EXE / .DLL / .SYS) OR [PICK PROC] TO ATTACH TO A LIVE PID",
            bg=BG_SURFACE,
            fg=FG_MUTED,
            font=self.font_mono,
            justify="center",
            wraplength=480,
        )
        self.sec_empty_label.pack(pady=(0, 12))
        self.sec_empty_actions = tk.Frame(self.sec_empty_frame, bg=BG_SURFACE)
        self.btn_standby_browse = self._make_btn(
            self.sec_empty_actions, "BROWSE PE BINARY", self.browse_pe, icon_key="browse", track_busy=True
        )
        self.btn_standby_browse.pack(side=tk.LEFT, padx=4)
        self.btn_standby_folder = self._make_btn(
            self.sec_empty_actions, "SCAN GAME FOLDER", self.browse_and_scan_folder, icon_key="layer_static", track_busy=True
        )
        self.btn_standby_folder.pack(side=tk.LEFT, padx=4)
        self.btn_standby_help = self._make_btn(
            self.sec_empty_actions, "HELP & PANDUAN [F1]", self.open_help_dialog, track_busy=False
        )
        self.btn_standby_help.pack(side=tk.LEFT, padx=4)
        self.sec_empty_actions.pack()

        insp_bar = tk.Frame(self.tab_sections, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        insp_bar.pack(fill=tk.X, padx=8, pady=(4, 8))
        self.inspector_var = tk.StringVar(
            value="INSPECTOR // Click any section row above for instant O(1) hex & hash telemetry."
        )
        insp_lbl = tk.Label(
            insp_bar,
            textvariable=self.inspector_var,
            bg=BG_ELEVATED,
            fg=FG_PRIMARY,
            font=self.font_mono,
            anchor="w",
            justify="left",
            wraplength=360,
        )
        insp_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8, pady=6)
        self.btn_copy_row = self._make_btn(insp_bar, "COPY ROW", self.copy_selected_row, icon_key="copy")
        self.btn_copy_row.pack(side=tk.RIGHT, padx=4, pady=3)
        self.tabs.bind(
            "<Configure>",
            lambda e, dl=die_lbl, il=insp_lbl: (
                dl.configure(wraplength=max(e.width - 48, 260)),
                il.configure(wraplength=max(e.width - 170, 220)),
            ),
        )

        self.tab_headers = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_headers, text="[02] HEADERS & VUNE")
        hdr_top = tk.Frame(self.tab_headers, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        hdr_top.pack(fill=tk.X, padx=8, pady=(8, 4))
        self.hdr_banner_var = tk.StringVar(
            value="PE-BEAR DOSSIER // Run Layer 2 [HEADER & IAT AUDIT] or [RUN FULL AUDIT] to extract DataDirs, Sections, IAT/EAT, SIG.txt & Disasm."
        )
        self.hdr_banner_lbl = tk.Label(
            hdr_top,
            textvariable=self.hdr_banner_var,
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=self.font_mono,
            anchor="w",
            justify="left",
            wraplength=240,
        )
        self.hdr_banner_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8, pady=6)
        self.btn_export_pebear = self._make_btn(
            hdr_top, "EXPORT PE-BEAR DOC", self.export_pebear_docs, accent=True, icon_key="export_json", track_busy=True
        )
        self.btn_export_pebear.pack(side=tk.RIGHT, padx=4, pady=3)
        self.btn_hdr_open_pebear = self._make_btn(
            hdr_top, "OPEN PE-BEAR", self.open_pebear, icon_key="pebear", track_busy=True
        )
        self.btn_hdr_open_pebear.pack(side=tk.RIGHT, padx=(4, 0), pady=3)
        self.hdr_text = self._create_fast_text_panel(self.tab_headers)

        self.tab_pesieve = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_pesieve, text="[03] PE-SIEVE")
        ps_top = tk.Frame(self.tab_pesieve, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        ps_top.pack(fill=tk.X, padx=8, pady=(8, 4))
        self.ps_banner_var = tk.StringVar(
            value="PE-SIEVE DUMP // Attach PID & scan memory, or click [LOAD DUMP DIR] on any pid_<PID> folder to parse .tag hooks & PE-bear dump."
        )
        self.ps_banner_lbl = tk.Label(
            ps_top,
            textvariable=self.ps_banner_var,
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=self.font_mono,
            anchor="w",
            justify="left",
            wraplength=240,
        )
        self.ps_banner_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8, pady=6)
        self.btn_export_ps_pebear = self._make_btn(
            ps_top, "EXPORT PE-BEAR DOC", self.export_pebear_docs, accent=True, icon_key="export_json", track_busy=True
        )
        self.btn_export_ps_pebear.pack(side=tk.RIGHT, padx=4, pady=3)
        self.btn_load_dump_dir = self._make_btn(
            ps_top, "LOAD DUMP DIR", self.browse_and_load_pesieve_dump, icon_key="browse", track_busy=True
        )
        self.btn_load_dump_dir.pack(side=tk.RIGHT, padx=(4, 0), pady=3)
        self.pesieve_text = self._create_fast_text_panel(self.tab_pesieve)

        self.tab_sys = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_sys, text="[04] TOKEN & REG")
        self.sys_text = self._create_fast_text_panel(self.tab_sys)

        self.tab_drm = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_drm, text="[05] PROOF & DRM")
        self.drm_text = self._create_fast_text_panel(self.tab_drm)

        self.tab_folder = tk.Frame(self.tabs, bg=BG_SURFACE)
        self.tabs.add(self.tab_folder, text="[06] FOLDER")

        folder_top = tk.Frame(self.tab_folder, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        folder_top.pack(fill=tk.X, padx=8, pady=(8, 4))
        self.folder_banner_var = tk.StringVar(
            value="FOLDER TRIAGE // Click [SCAN FOLDER] for recursive audit."
        )
        self.folder_banner_lbl = tk.Label(
            folder_top,
            textvariable=self.folder_banner_var,
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=self.font_mono,
            anchor="w",
            justify="left",
            wraplength=400,
        )
        self.folder_banner_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8, pady=6)
        self.btn_folder_inspect = self._make_btn(
            folder_top, "INSPECT PE", self.inspect_selected_folder_item, icon_key="layer_headers", track_busy=True
        )
        self.btn_folder_inspect.pack(side=tk.RIGHT, padx=4, pady=3)

        self.tabs.bind(
            "<Configure>",
            lambda e, dl=die_lbl, il=insp_lbl, hl=self.hdr_banner_lbl, pl=self.ps_banner_lbl, fl=self.folder_banner_lbl: (
                dl.configure(wraplength=min(max(e.width - 48, 260), 620)),
                il.configure(wraplength=min(max(e.width - 170, 220), 480)),
                hl.configure(wraplength=min(max(e.width - 390, 200), 310)),
                pl.configure(wraplength=min(max(e.width - 390, 200), 310)),
                fl.configure(wraplength=min(max(e.width - 170, 220), 420)),
            ),
        )

        ftree_wrap = tk.Frame(self.tab_folder, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        ftree_wrap.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)
        ftree_wrap.grid_rowconfigure(0, weight=1)
        ftree_wrap.grid_columnconfigure(0, weight=1)

        fcols = ("score", "tier", "rel_path", "kind", "signed", "vunes", "entropy", "findings")
        self.folder_tree = ttk.Treeview(ftree_wrap, columns=fcols, show="headings", selectmode="browse")
        fcol_meta = [
            ("score", "SCORE", 44),
            ("tier", "TIER", 84),
            ("rel_path", "FILE PATH", 155),
            ("kind", "TYPE", 66),
            ("signed", "SIG", 42),
            ("vunes", "VUNES", 64),
            ("entropy", "H", 46),
            ("findings", "STATUS & KEY INDICATORS", 125),
        ]
        for cid, ctitle, cwidth in fcol_meta:
            self.folder_tree.heading(cid, text=ctitle, anchor="w")
            self.folder_tree.column(cid, width=cwidth, minwidth=36, stretch=(cid in ("rel_path", "findings")), anchor="w")

        self.folder_tree.tag_configure("odd", background=BG_SURFACE, foreground=FG_PRIMARY)
        self.folder_tree.tag_configure("even", background=BG_ROW_ALT, foreground=FG_PRIMARY)
        self.folder_tree.tag_configure("critical", background=BG_ROW_RWX, foreground=STATUS_DANGER)
        self.folder_tree.tag_configure("high", background=BG_ROW_RWX, foreground=STATUS_DANGER)
        self.folder_tree.tag_configure("drm_packed", background=BG_ROW_DRM, foreground=STATUS_WARN)
        self.folder_tree.tag_configure("review", foreground=STATUS_WARN)
        self.folder_tree.tag_configure("clean", foreground=FG_PRIMARY)

        fv_sb = AutoHideScrollbar(ftree_wrap, orient=tk.VERTICAL, command=self.folder_tree.yview)
        fh_sb = AutoHideScrollbar(ftree_wrap, orient=tk.HORIZONTAL, command=self.folder_tree.xview)
        self.folder_tree.configure(yscrollcommand=fv_sb.set, xscrollcommand=fh_sb.set)
        self.folder_tree.grid(row=0, column=0, sticky="nsew")
        fv_sb.grid(row=0, column=1, sticky="ns")
        fh_sb.grid(row=1, column=0, sticky="ew")
        self.folder_tree.bind("<<TreeviewSelect>>", self._on_folder_row_select)
        self.folder_tree.bind("<Double-1>", lambda _e: self.inspect_selected_folder_item())

        self.folder_detail_text = self._create_fast_text_panel(self.tab_folder, height=9, bordered=True)

    def _create_fast_text_panel(
        self,
        parent: tk.Misc,
        height: Optional[int] = None,
        bordered: bool = True,
    ) -> tk.Text:
        """Create a wrap=none, undo=False read-only text view with dark auto-hiding scrollbars."""
        frame = tk.Frame(
            parent,
            bg=BG_SURFACE,
            highlightthickness=1 if bordered else 0,
            highlightbackground=BORDER_RAW,
        )
        frame.pack(fill=tk.BOTH, expand=True, padx=8 if bordered else 4, pady=8 if bordered else 2)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        kwargs: Dict[str, Any] = {
            "bg": BG_SURFACE,
            "fg": FG_PRIMARY,
            "font": self.font_mono,
            "relief": "flat",
            "bd": 0,
            "highlightthickness": 0,
            "width": 20,
            "wrap": "none",
            "state": "disabled",
            "undo": False,
            "maxundo": 0,
            "insertbackground": ACCENT_LIME,
            "selectbackground": BG_ELEVATED,
            "selectforeground": ACCENT_LIME,
            "cursor": "arrow",
        }
        if height is not None:
            kwargs["height"] = height

        txt = tk.Text(frame, **kwargs)
        v_sb = AutoHideScrollbar(frame, orient=tk.VERTICAL, command=txt.yview)
        h_sb = AutoHideScrollbar(frame, orient=tk.HORIZONTAL, command=txt.xview)
        txt.configure(yscrollcommand=v_sb.set, xscrollcommand=h_sb.set)
        txt.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=(6, 0))
        v_sb.grid(row=0, column=1, sticky="ns", pady=(6, 0))
        h_sb.grid(row=1, column=0, sticky="ew", padx=(6, 0))
        return txt

    def _build_status_strip(self) -> None:
        strip = tk.Frame(self, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        strip.pack(fill=tk.X, padx=12, pady=(2, 10))

        top_row = tk.Frame(strip, bg=BG_SURFACE)
        top_row.pack(fill=tk.X, padx=8, pady=(5, 3))

        self.progress_phase_var = tk.StringVar(value="IDLE")
        self.phase_badge_lbl = tk.Label(
            top_row,
            textvariable=self.progress_phase_var,
            bg=BG_ELEVATED,
            fg=FG_MUTED,
            font=(self.mono_family, 8, "bold"),
            width=12,
            anchor="center",
            padx=4,
            pady=1,
            highlightthickness=1,
            highlightbackground=BORDER_RAW,
        )
        self.phase_badge_lbl.pack(side=tk.LEFT, padx=(0, 8))

        self.status_var = tk.StringVar(value="READY // AWAITING TARGET SELECTION")
        self.status_lbl = tk.Label(
            top_row, textvariable=self.status_var, bg=BG_SURFACE, fg=ACCENT_LIME, font=self.font_mono, anchor="w"
        )
        self.status_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.progress_pct_var = tk.StringVar(value="0% // 00:00.0")
        self.progress_pct_lbl = tk.Label(
            top_row,
            textvariable=self.progress_pct_var,
            bg=BG_SURFACE,
            fg=FG_MUTED,
            font=(self.mono_family, 9, "bold"),
            anchor="e",
            padx=4,
        )
        self.progress_pct_lbl.pack(side=tk.RIGHT)

        self.progress_canvas = tk.Canvas(
            strip,
            height=6,
            bg=BG_ELEVATED,
            highlightthickness=0,
            bd=0,
        )
        self.progress_canvas.pack(fill=tk.X, padx=8, pady=(0, 5))
        self.progress_canvas.bind("<Configure>", lambda _e: self._redraw_progress_bar())

    def _redraw_progress_bar(self) -> None:
        if not hasattr(self, "progress_canvas"):
            return
        c = self.progress_canvas
        w = max(c.winfo_width(), 1)
        h = max(c.winfo_height(), 6)
        c.delete("all")
        c.create_rectangle(0, 0, w, h, fill=BG_ELEVATED, outline="")

        fill_color = STATUS_DANGER if self._progress_phase == "ERROR" else ACCENT_LIME
        pct = max(0.0, min(100.0, self._progress_percent))
        if pct > 0.0:
            fill_w = max(2, int((pct / 100.0) * w))
            c.create_rectangle(0, 0, fill_w, h, fill=fill_color, outline="")

        if self._is_busy and self._progress_pulse:
            seg_w = max(28, int(w * 0.14))
            x0 = int((self._pulse_offset % 1.0) * (w + seg_w)) - seg_w
            x1 = min(w, x0 + seg_w)
            x0_clamped = max(0, x0)
            if x1 > x0_clamped:
                c.create_rectangle(x0_clamped, 0, x1, h, fill=STATUS_WARN, outline="")

    def _render_standby_state(self) -> None:
        self._set_readonly_text(
            self.kv_text,
            "READY // STANDBY TELEMETRY\n\n"
            "1. Click [BROWSE] for .exe/.dll/.sys\n"
            "2. Or [PICK PROC] for a live PID\n"
            "3. Click [RUN FULL AUDIT]",
        )
        self._show_sec_empty(
            "SELECT [BROWSE] TO LOAD A PE BINARY (.EXE / .DLL / .SYS) OR [PICK PROC] TO ATTACH TO A LIVE PID",
            title="READY // STANDBY TELEMETRY",
            title_color=ACCENT_LIME,
            show_actions=True,
        )
        self._set_readonly_text(
            self.hdr_text,
            "READY // HEADER, TLS & IAT REPORT\n\nClick [2. HEADER & IAT AUDIT] or [RUN FULL AUDIT] after selecting a PE binary.",
        )
        self._set_readonly_text(
            self.pesieve_text,
            "READY // PE-SIEVE IN-MEMORY RUNTIME SCAN\n\nSelect or enter a numeric PID via [PICK PROC] then run [3. PE-SIEVE MEM SCAN].",
        )
        self._set_readonly_text(
            self.sys_text,
            "READY // OS TOKEN, REGISTRY & NETWORK AUDIT\n\nClick [4. TOKEN & REG AUDIT] (optional PID audits token privileges & sockets).",
        )
        self._set_readonly_text(
            self.drm_text,
            "READY // DRM VS MALWARE COMPARISON MATRIX\n\nRun static, header, PE-sieve, or token layers to populate risk scoring.",
        )
        self._set_readonly_text(
            self.folder_detail_text,
            "READY // GAME & CRACK FOLDER TRIAGE\n\n"
            "1. Click [SCAN FOLDER] in the top bar (or [SCAN GAME FOLDER] button).\n"
            "2. Choose a game/crack root folder to scan all .exe, .dll, .sys, script (.bat/.ps1/.vbs), and .lnk files.\n"
            "3. Click any file row above for Beginner + Pro explanation, double-click to inspect deeply, or click [EXPORT REPORT] for full .md + .html docs.",
        )

    def _show_sec_empty(
        self,
        message: str,
        title: str = "READY // STANDBY TELEMETRY",
        title_color: str = ACCENT_LIME,
        show_actions: bool = False,
    ) -> None:
        self.sec_empty_title.configure(text=title, fg=title_color)
        self.sec_empty_label.configure(text=message)
        if show_actions:
            if not self.sec_empty_actions.winfo_ismapped():
                self.sec_empty_actions.pack()
        elif self.sec_empty_actions.winfo_ismapped():
            self.sec_empty_actions.pack_forget()
        self.sec_empty_frame.place(relx=0.5, rely=0.5, anchor="center")

    def _hide_sec_empty(self) -> None:
        self.sec_empty_frame.place_forget()

    @staticmethod
    def _set_readonly_text(widget: tk.Text, content: str, max_chars: int = MAX_TEXT_BUFFER_CHARS) -> None:
        if len(content) > max_chars:
            content = content[:max_chars] + "\n\n... [OUTPUT TRUNCATED FOR ZERO-LAG UI // USE 'EXPORT JSON' FOR FULL DUMP] ..."
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _on_section_row_select(self, _event: Optional[tk.Event] = None) -> None:
        sel = self.sec_tree.selection()
        if not sel:
            return
        self.inspector_var.set(self._section_inspector_cache.get(sel[0], ""))

    def copy_selected_row(self) -> None:
        sel = self.sec_tree.selection()
        if not sel:
            self.status_var.set("NO ROW SELECTED // Click a section row in [01] SECTIONS & ENTROPY first.")
            return
        detail = self._section_inspector_cache.get(sel[0], "")
        if detail:
            self.clipboard_clear()
            self.clipboard_append(detail)
            self.status_var.set("COPIED // Section telemetry copied to clipboard.")

    def copy_sha256(self) -> None:
        sha = self.current_report.get("static", {}).get("sha256")
        if sha:
            self.clipboard_clear()
            self.clipboard_append(sha)
            self.status_var.set(f"COPIED SHA256 // {sha}")
        else:
            self.status_var.set("NO SHA256 // Run Layer 1 Static Scan first.")

    def _format_elapsed(self) -> str:
        if self._task_start_ts <= 0.0:
            return "00:00.0"
        elapsed = max(0.0, time.perf_counter() - self._task_start_ts)
        mins, secs = divmod(elapsed, 60.0)
        return f"{int(mins):02d}:{secs:04.1f}"

    def _apply_progress_hud(
        self,
        percent: float,
        phase: str,
        detail: Optional[str] = None,
        pulse: bool = False,
    ) -> None:
        self._progress_percent = max(0.0, min(100.0, float(percent)))
        self._progress_phase = str(phase or "WORKING")
        self._progress_pulse = bool(pulse)
        badge_fg = (
            STATUS_DANGER if self._progress_phase == "ERROR"
            else FG_MUTED if self._progress_phase == "IDLE"
            else ACCENT_LIME
        )
        self.progress_phase_var.set(self._progress_phase[:12])
        self.phase_badge_lbl.configure(fg=badge_fg)
        self.status_lbl.configure(fg=STATUS_DANGER if self._progress_phase == "ERROR" else ACCENT_LIME)
        if detail is not None:
            self.status_var.set(detail)
        pct_fg = STATUS_DANGER if self._progress_phase == "ERROR" else (ACCENT_LIME if self._progress_percent > 0 else FG_MUTED)
        self.progress_pct_lbl.configure(fg=pct_fg)
        self.progress_pct_var.set(f"{int(round(self._progress_percent))}% // {self._format_elapsed()}")
        self._redraw_progress_bar()

    def _process_ui_queue(self) -> None:
        try:
            while True:
                msg_type, payload = self.ui_queue.get_nowait()
                if msg_type == "STATUS":
                    self.status_var.set(payload)
                elif msg_type == "PROGRESS":
                    if isinstance(payload, (tuple, list)):
                        pct = payload[0] if len(payload) > 0 else 0.0
                        ph = payload[1] if len(payload) > 1 else "WORKING"
                        det = payload[2] if len(payload) > 2 else None
                        pls = bool(payload[3]) if len(payload) > 3 else False
                        self._apply_progress_hud(pct, ph, det, pulse=pls)
                elif msg_type == "STATIC_DONE":
                    self._render_static_results(payload)
                elif msg_type == "HEADERS_DONE":
                    self._render_header_results(payload)
                elif msg_type == "PESIEVE_DONE":
                    self._render_pesieve_results(payload)
                elif msg_type == "SYSAUDIT_DONE":
                    self._render_sysaudit_results(payload)
                elif msg_type == "FOLDER_DONE":
                    self._render_folder_results(payload)
                elif msg_type == "ERROR":
                    self._last_task_error = True
                    self._apply_progress_hud(self._progress_percent, "ERROR", f"ERROR // {payload}", pulse=False)
                    messagebox.showerror("Forensic Scan Error", payload)
                elif msg_type == "UNLOCK":
                    self._set_busy_state(False)
        except queue.Empty:
            pass
        finally:
            if self._is_busy:
                self._pulse_offset = (self._pulse_offset + 0.045) % 1.0
                self.progress_pct_var.set(f"{int(round(self._progress_percent))}% // {self._format_elapsed()}")
                if self._progress_pulse:
                    self._redraw_progress_bar()
            self.after(25, self._process_ui_queue)

    def _set_busy_state(self, busy: bool) -> None:
        self._is_busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        cursor = "arrow" if busy else "hand2"
        for btn in self._action_buttons:
            btn.configure(state=state, cursor=cursor)
        self.btn_run_all.configure(text="SCANNING..." if busy else "RUN FULL AUDIT")
        if not busy and not self._last_task_error:
            self._apply_progress_hud(100.0, "DONE", None, pulse=False)
        elif not busy and self._last_task_error:
            self._progress_pulse = False
            self._redraw_progress_bar()

    def _start_async_task(
        self,
        worker_fn: Callable[[], None],
        description: str,
        target_tab: Optional[tk.Misc] = None,
    ) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        if target_tab is not None:
            self.tabs.select(target_tab)
        self._last_task_error = False
        self._task_start_ts = time.perf_counter()
        self._pulse_offset = 0.0
        self._set_busy_state(True)
        self._apply_progress_hud(4.0, "STARTING", f"WORKING // {description}", pulse=True)

        def wrapper() -> None:
            try:
                worker_fn()
            except Exception as exc:
                self.ui_queue.put(("ERROR", str(exc)))
            finally:
                self.ui_queue.put(("UNLOCK", None))

        threading.Thread(target=wrapper, daemon=True).start()

    def _notify_missing_data(self, status_msg: str, title: str, message: str) -> None:
        """Display uniform status bar and modal guidance when audit prerequisites are absent."""
        self.status_var.set(status_msg)
        messagebox.showinfo(title, message)

    def _validate_pe_path(self) -> Optional[str]:
        path = self.pe_path_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showinfo(
                "Target Missing",
                "Select a valid .exe, .dll, or .sys PE binary via [BROWSE PE] first.",
            )
            return None
        return path

    def _parse_pid(self, allow_empty: bool, empty_msg: str, invalid_msg: str) -> tuple[Optional[int], bool]:
        """Validate PID input as a positive integer (> 0), rejecting PID 0."""
        pid_str = self.pid_var.get().strip()
        if not pid_str:
            if allow_empty:
                return None, True
            messagebox.showinfo("PID Required", empty_msg)
            return None, False
        if not pid_str.isdigit() or int(pid_str) <= 0:
            messagebox.showwarning("Invalid PID", invalid_msg)
            return None, False
        return int(pid_str), True

    def _sort_sections(self, col_id: str) -> None:
        if not self._sec_rows:
            return
        reverse = not self._sort_state.get(col_id, False)
        self._sort_state[col_id] = reverse

        def sort_key(row: Dict[str, Any]) -> Any:
            if col_id == "va":
                return int(row["va"], 16)
            if col_id in ("vsize", "rsize"):
                return int(row[col_id])
            if col_id == "entropy_bar":
                return float(row["entropy"])
            return str(row.get(col_id, "")).lower()

        self._sec_rows.sort(key=sort_key, reverse=reverse)
        self._populate_sections_tree()

    def _populate_sections_tree(self) -> None:
        self.sec_tree.delete(*self.sec_tree.get_children())
        self._section_inspector_cache.clear()
        if not self._sec_rows:
            self._show_sec_empty(
                "No PE section headers found in target binary.",
                title="BINARY HAS 0 SECTIONS",
                title_color=STATUS_WARN,
                show_actions=True,
            )
            return

        self._hide_sec_empty()
        for idx, sec in enumerate(self._sec_rows):
            verdict = sec.get("verdict", "NORMAL")
            perms = sec.get("perms", "---")
            zebra_tag = "even" if (idx + 1) % 2 == 0 else "odd"
            if perms == "RWX" or "RWX" in verdict:
                tags = (zebra_tag, "rwx_alert")
            elif "DRM_VM" in verdict:
                tags = (zebra_tag, "drm_vm")
            elif "PACKED" in verdict or "VIRTUAL" in verdict:
                tags = (zebra_tag, "packed")
            else:
                tags = (zebra_tag,)

            row_id = self.sec_tree.insert(
                "",
                tk.END,
                values=(
                    sec["name"],
                    sec["va"],
                    f"{sec['vsize']:,}",
                    f"{sec['rsize']:,}",
                    sec["entropy_bar"],
                    perms,
                    verdict,
                ),
                tags=tags,
            )
            self._section_inspector_cache[row_id] = sec.get("inspector_detail", "")

    def _render_static_results(self, data: Dict[str, Any]) -> None:
        self.current_report["static"] = data

        die_scan = data.get("die_scan", {})
        if die_scan.get("status") == "missing_binary":
            die_txt = "DIE: missing diec.exe"
        elif die_scan.get("status") in ("error", "timeout"):
            die_txt = f"DIE {die_scan['status'].upper()}: {die_scan.get('message', 'unknown')}"
        elif "detects" in die_scan:
            names = [v.get("string", "") for d in die_scan.get("detects", []) for v in d.get("values", []) if v.get("string")]
            die_txt = f"DIE: {', '.join(names[:4]) or 'No packer hit'}"
        else:
            die_txt = f"DIE: {die_scan.get('raw', 'parsed')[:60]}"

        ov = data.get("overlay", {})
        ov_txt = f"YES ({ov.get('size', 0):,} B @ {ov.get('offset', '-')}, H={ov.get('entropy', 0.0)})" if ov.get("present") else "NONE"
        gt75_mb = data.get("high_entropy_gt75_mb", 0.0)
        ep_spark = (data.get("entropy_profile") or {}).get("sparkline", "-")
        self.die_banner_var.set(
            f"{die_txt}  |  ENTROPY: {data.get('overall_entropy', 0.0)}/8.0  |  >=7.5b/B: {gt75_mb}MB ({ep_spark})  |  OVERLAY: {ov_txt}"
        )

        self._sec_rows = list(data.get("sections", []))
        self._populate_sections_tree()
        self._refresh_drm_matrix()
        self._update_telemetry_rail()

    def _render_header_results(self, data: Dict[str, Any]) -> None:
        self.current_report["headers"] = data
        peb = data.get("pe_bear_dossier") or {}
        if peb.get("general"):
            gen = peb["general"]
            imps = peb.get("imports", {})
            ins_cnt = len((peb.get("disasm_at_ep") or {}).get("instructions") or [])
            sigs = ", ".join(gen.get("sig_txt_matches") or []) or "None"
            self.hdr_banner_var.set(
                f"PE-BEAR // {gen.get('magic', '-')} | EP={gen.get('entry_point_rva', '-')} ({gen.get('entry_point_section', '-')}) "
                f"| DLL={imps.get('dll_count', 0)} ({imps.get('total_apis', 0)} API) | Disasm={ins_cnt} ins | SIG.txt={sigs}"
            )
        hdr_view = dict(data)
        if "pe_bear_dossier" in hdr_view and "imported_dlls" in hdr_view:
            reordered_h: Dict[str, Any] = {
                k: v for k, v in hdr_view.items() if k not in ("pe_bear_dossier", "imported_dlls", "detected_urls")
            }
            reordered_h["pe_bear_dossier"] = hdr_view["pe_bear_dossier"]
            reordered_h["imported_dlls"] = hdr_view["imported_dlls"]
            if "detected_urls" in hdr_view:
                reordered_h["detected_urls"] = hdr_view["detected_urls"]
            hdr_view = reordered_h
        self._set_readonly_text(self.hdr_text, json.dumps(hdr_view, indent=2))
        self._refresh_drm_matrix()
        self._update_telemetry_rail()

    def _render_pesieve_results(self, data: Dict[str, Any]) -> None:
        self.current_report["pesieve"] = data
        ps_m = _extract_pesieve_metrics(data)
        da = data.get("dump_artifacts") or {}
        if ps_m or da.get("present"):
            self.ps_banner_var.set(
                f"PE-SIEVE // PID={ps_m.get('pid', da.get('pid', '-'))} | {ps_m.get('summary_badge', data.get('status', '-'))} "
                f"| DumpedPE={da.get('dumped_pe_count', 0)} Shc={da.get('dumped_shellcode_count', 0)} "
                f"| .tagHooks={len(da.get('hooked_modules_with_api_tags') or [])} mods"
            )
        ps_view: Dict[str, Any] = {k: v for k, v in data.items() if k != "report"}
        if "report" in data:
            ps_view["report"] = data["report"]
        self._set_readonly_text(self.pesieve_text, json.dumps(ps_view, indent=2))
        self._refresh_drm_matrix()
        self._update_telemetry_rail()

    def _render_sysaudit_results(self, data: Dict[str, Any]) -> None:
        self.current_report["system_audit"] = data
        self._set_readonly_text(self.sys_text, json.dumps(data, indent=2))
        self._refresh_drm_matrix()
        self._update_telemetry_rail()

    def _refresh_drm_matrix(self) -> None:
        s = self.current_report.get("static", {})
        h = self.current_report.get("headers", {})
        p = self.current_report.get("pesieve")
        sys_a = self.current_report.get("system_audit")
        if s or h or p or sys_a:
            matrix = BinarySecurityAuditor.build_drm_vs_malware_matrix(s, h, p, sys_a)
            self.current_report["drm_vs_malware"] = matrix
            self._set_readonly_text(self.drm_text, json.dumps(matrix, indent=2))

    def _update_telemetry_rail(self) -> None:
        s = self.current_report.get("static", {})
        h = self.current_report.get("headers", {})
        p = self.current_report.get("pesieve")
        sys_a = self.current_report.get("system_audit") or {}
        drm = self.current_report.get("drm_vs_malware") or {}
        flagged = h.get("flagged_iat", {})
        rwx_count = sum(1 for sec in s.get("sections", []) if "RWX" in sec.get("verdict", "") or sec.get("perms") == "RWX")
        drm_count = sum(1 for sec in s.get("sections", []) if "DRM_VM" in sec.get("verdict", ""))
        mal_score = int(drm.get("malware_risk_score", 0) or 0)
        drm_score = int(drm.get("drm_confidence_score", 0) or 0)
        val_status = str(drm.get("file_status_detail") or "")
        risk_tier = str(drm.get("risk_tier") or "")
        vune_cnt = drm.get("vune_counts") or h.get("vune_counts") or {}
        crit_proofs = int(drm.get("critical_proof_count") or h.get("critical_proof_count") or 0)
        v_ledger = drm.get("validation_ledger") or {}

        if val_status == "VERIFIED_MALICIOUS" or risk_tier == "CRITICAL":
            self.verdict_label.config(text="THREAT // VERIFIED PROOF", fg=STATUS_DANGER)
        elif h.get("signature_tampered") or val_status == "TAMPERED_BINARY":
            self.verdict_label.config(text="THREAT // TAMPERED SIG", fg=STATUS_DANGER)
        elif risk_tier == "HIGH" or val_status == "EXPLOIT_SURFACE_HIGH":
            self.verdict_label.config(text="ALERT // EXPLOIT SURFACE", fg=STATUS_WARN)
        elif drm_count > 0 or drm_score >= 40 or s.get("denuvo_residual_likely"):
            self.verdict_label.config(text="PROTECTED // DRM / VM", fg=STATUS_WARN)
        elif val_status == "UNSIGNED_APP_NO_PROOF":
            self.verdict_label.config(text="UNSIGNED // NO PROOF", fg=FG_PRIMARY)
        elif s or h or p or sys_a:
            self.verdict_label.config(text="CLEAN // VERIFIED", fg=ACCENT_LIME)

        ps_m = _extract_pesieve_metrics(p)
        da = (p.get("dump_artifacts") or {}) if isinstance(p, dict) else {}
        peb = h.get("pe_bear_dossier") or da.get("dumped_main_pe_bear") or {}
        posture = sys_a.get("security_posture") or {}
        k_drv = sys_a.get("kernel_drivers") or {}
        deep = sys_a.get("runtime_process_deep") or {}
        rwx_live = deep.get("rwx_memory_summary") or {}
        ep_spark = (s.get("entropy_profile") or {}).get("sparkline", "-")
        b_id = h.get("binary_identity") or {}
        display_target = s.get("file_path") or ps_m.get("main_image_path") or "-"

        lines = [
            f"FILE   : {os.path.basename(str(display_target))}",
            f"STATUS : {val_status or '-'} ({mal_score}/100)",
            f"PROOFS : Crit={crit_proofs} | Ver={v_ledger.get('verified_threat_count', 0)} | Unv={v_ledger.get('unverified_heuristic_count', 0)}",
            f"VUNES  : {vune_cnt.get('total', 0)} ({vune_cnt.get('high', 0)}H/{vune_cnt.get('medium', 0)}M/{vune_cnt.get('low', 0)}L)",
            f"SHA256 : {s.get('sha256', '-')[:18]}...",
            f"SIZE   : {s.get('file_size_bytes', 0):,} B",
            f"ENTROPY: {s.get('overall_entropy', 0.0)} / 8.0",
            f"H>=7.5 : {s.get('high_entropy_gt75_mb', 0.0)} MB",
            f"CURVE  : {ep_spark[:18]}",
            f"SIG    : {h.get('signature_status', '-')}",
            f"SIGNER : {(h.get('signer_subject') or 'None')[:20]}",
            f"ORIGFN : {(b_id.get('original_filename') or '-')[:20]}",
            f"OVERLAY: {'YES' if s.get('overlay', {}).get('present') else 'NO'}",
            f"EP SEC : {h.get('entry_point_section', '-')}",
            f"TLS CB : {len(h.get('tls_callbacks', []))} | RWX:{rwx_count}",
        ]
        if peb.get("general"):
            lines.append(
                f"PE-BEAR: {peb['general'].get('magic', '-')} | {(peb.get('imports') or {}).get('dll_count', 0)} DLLs"
            )
        if ps_m:
            lines.append(f"MEMSCAN: {ps_m['summary_badge']}")
        if da.get("present"):
            lines.append(
                f"DUMPS  : PE={da.get('dumped_pe_count', 0)} Shc={da.get('dumped_shellcode_count', 0)} TagMods={len(da.get('hooked_modules_with_api_tags') or [])}"
            )
        if sys_a:
            lines.append(f"POSTURE: {posture.get('posture_verdict', '-')}")
            lines.append(f"DRIVERS: {k_drv.get('total_loaded_drivers', 0)} (OutWin:{len(k_drv.get('outside_system32_drivers', []))})")
            if rwx_live:
                lines.append(f"LIVE RWX:{rwx_live.get('private_rwx_count', 0)} private")
        lines.extend(["", "[TOP VUNES ON FILE]"])
        vlist = h.get("vulnerabilities") or []
        if vlist:
            for v in vlist[:5]:
                lines.append(f"- [{v.get('severity')}] {v.get('vuln_id')}")
        else:
            lines.append("- None on Layer 2 yet")
        lines.extend(["", "[HIGH-RISK IAT CATEGORIES]"])
        if flagged:
            for k, v in flagged.items():
                lines.append(f"- {k}: {len(v)} APIs")
        elif h:
            lines.append("- None flagged")
        else:
            lines.append("- Not scanned yet")
        self._set_readonly_text(self.kv_text, "\n".join(lines))

    def browse_pe(self) -> None:
        path = filedialog.askopenfilename(
            title="Select PE Binary",
            filetypes=[
                ("PE Binaries", "*.exe *.dll *.sys *.asi *.addon *.addon64 *.addon32 *.pyd"),
                ("All Files", "*.*"),
            ],
        )
        if path:
            self.pe_path_var.set(path)
            self.status_var.set(f"TARGET READY // {os.path.basename(path)} | Click [RUN FULL AUDIT]")

    def open_process_picker(self) -> None:
        if self._proc_picker_win is not None and self._proc_picker_win.winfo_exists():
            self._proc_picker_win.lift()
            self._proc_picker_win.focus_force()
            return

        win = tk.Toplevel(self)
        self._proc_picker_win = win
        win.title("VEXA // SELECT ACTIVE PROCESS (PID)")
        win.geometry("680x460")
        win.minsize(560, 360)
        win.configure(bg=BG_ROOT)
        win.transient(self)
        win.grab_set()
        apply_window_icons_and_dark_titlebar(win)

        search_var = tk.StringVar()
        top_f = tk.Frame(win, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        top_f.pack(fill=tk.X, padx=10, pady=(10, 6))
        tk.Label(top_f, text="FILTER:", bg=BG_SURFACE, fg=ACCENT_LIME, font=self.font_mono_bold).pack(
            side=tk.LEFT, padx=(10, 6)
        )
        ent = tk.Entry(
            top_f,
            textvariable=search_var,
            bg=BG_ROOT,
            fg=FG_PRIMARY,
            insertbackground=ACCENT_LIME,
            font=self.font_mono,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_CONTROL,
            highlightcolor=ACCENT_LIME,
        )
        ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6, pady=6, ipady=3)

        tree_f = tk.Frame(win, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        tree_f.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        tree_f.grid_rowconfigure(0, weight=1)
        tree_f.grid_columnconfigure(0, weight=1)

        ptree = ttk.Treeview(tree_f, columns=("pid", "name", "exe"), show="headings", selectmode="browse")
        ptree.heading("pid", text="PID", anchor="w")
        ptree.heading("name", text="PROCESS NAME", anchor="w")
        ptree.heading("exe", text="EXECUTABLE PATH", anchor="w")
        ptree.column("pid", width=75, stretch=False)
        ptree.column("name", width=180, stretch=False)
        ptree.column("exe", width=360, stretch=True)
        ptree.tag_configure("odd", background=BG_SURFACE, foreground=FG_PRIMARY)
        ptree.tag_configure("even", background=BG_ROW_ALT, foreground=FG_PRIMARY)

        p_scroll = AutoHideScrollbar(tree_f, orient=tk.VERTICAL, command=ptree.yview)
        ptree.configure(yscrollcommand=p_scroll.set)
        ptree.grid(row=0, column=0, sticky="nsew")
        p_scroll.grid(row=0, column=1, sticky="ns")

        procs_holder: List[List[Dict[str, Any]]] = [[]]
        picker_q: queue.Queue = queue.Queue()

        def populate(flt: str = "") -> None:
            ptree.delete(*ptree.get_children())
            flt_l = flt.strip().lower()
            row_idx = 0
            for proc in procs_holder[0]:
                pid = proc["pid"]
                name = proc["name"]
                exe = proc["exe"]
                if not flt_l or flt_l in name.lower() or flt_l in str(pid) or flt_l in exe.lower():
                    tag = "even" if (row_idx + 1) % 2 == 0 else "odd"
                    ptree.insert("", tk.END, values=(pid, name, exe or "[Protected / System Path]"), tags=(tag,))
                    row_idx += 1
            children = ptree.get_children()
            if children:
                ptree.selection_set(children[0])
                ptree.focus(children[0])

        def refresh_async() -> None:
            def loader() -> None:
                picker_q.put(BinarySecurityAuditor.list_running_processes())

            threading.Thread(target=loader, daemon=True).start()

        def poll_picker() -> None:
            if not win.winfo_exists():
                return
            try:
                procs_holder[0] = picker_q.get_nowait()
                populate(search_var.get())
            except queue.Empty:
                win.after(25, poll_picker)

        def close_picker(_e: Optional[tk.Event] = None) -> None:
            self._proc_picker_win = None
            if win.winfo_exists():
                win.destroy()

        def on_pick(_e: Optional[tk.Event] = None) -> None:
            sel = ptree.selection()
            if sel:
                pid_val, _name, exe_path = ptree.item(sel[0], "values")
                self.pid_var.set(str(pid_val))
                if exe_path and os.path.isfile(exe_path) and not self.pe_path_var.get().strip():
                    self.pe_path_var.set(exe_path)
                self.status_var.set(f"ATTACHED PID {pid_val} // Ready for runtime & static scan")
                close_picker()

        search_var.trace_add("write", lambda *_: populate(search_var.get()))
        ptree.bind("<Double-1>", on_pick)
        ptree.bind("<Return>", on_pick)
        ent.bind("<Return>", on_pick)
        win.protocol("WM_DELETE_WINDOW", close_picker)
        win.bind("<Escape>", close_picker)

        self._make_btn(top_f, "SELECT PID", on_pick, accent=True).pack(side=tk.RIGHT, padx=(4, 8))
        self._make_btn(top_f, "REFRESH", lambda: (refresh_async(), win.after(25, poll_picker))).pack(
            side=tk.RIGHT, padx=2
        )

        refresh_async()
        win.after(25, poll_picker)
        ent.focus_set()

    def run_static_only(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        path = self._validate_pe_path()
        if not path:
            return

        def job() -> None:
            bname = os.path.basename(path)
            self.ui_queue.put(("PROGRESS", (20.0, "STATIC_MMAP", f"LAYER 1 // Streaming SHA-256, mmap entropy & DIE for {bname}...", True)))
            auditor = BinarySecurityAuditor.get_cached(path)
            data = auditor.analyze_static_and_entropy()
            self.ui_queue.put(("STATIC_DONE", data))
            self.ui_queue.put(("PROGRESS", (100.0, "DONE", f"COMPLETED // Layer 1 Static & Entropy Scan ({bname})", False)))

        self._start_async_task(job, "Running fast mmap static & stratified entropy scan...", target_tab=self.tab_sections)

    def run_headers_only(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        path = self._validate_pe_path()
        if not path:
            return

        def job() -> None:
            bname = os.path.basename(path)
            self.ui_queue.put(("PROGRESS", (28.0, "HEADER_VUNE", f"LAYER 2 // Parsing Authenticode, VUNEs, .text xrefs & byte proofs ({bname})...", True)))
            auditor = BinarySecurityAuditor.get_cached(path)
            data = auditor.inspect_pe_headers()
            self.ui_queue.put(("HEADERS_DONE", data))
            vc = data.get("vune_counts") or {}
            self.ui_queue.put(("PROGRESS", (100.0, "DONE", f"COMPLETED // Layer 2 Headers & VUNE Audit (VUNEs: {vc.get('total', 0)}, CritProofs: {data.get('critical_proof_count', 0)})", False)))

        self._start_async_task(job, "Inspecting PE Headers, VUNE Weaknesses, Xrefs & Byte Proofs...", target_tab=self.tab_headers)

    def run_pesieve_only(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        pid, ok = self._parse_pid(
            allow_empty=False,
            empty_msg="Enter a numeric PID > 0 or click [PICK PROC] to run PE-sieve memory scan.",
            invalid_msg="PID must be a positive integer (> 0). System Idle Process (PID 0) cannot be scanned with PE-sieve.",
        )
        if not ok or pid is None:
            return
        pe_path = self.pe_path_var.get().strip()

        def job() -> None:
            self.ui_queue.put(("PROGRESS", (25.0, "PE_SIEVE", f"LAYER 3 // Executing pe-sieve64.exe memory scan on PID {pid}...", True)))
            if pe_path and os.path.isfile(pe_path):
                data = BinarySecurityAuditor.get_cached(pe_path).scan_process_memory_pesieve(pid)
            else:
                data = BinarySecurityAuditor.scan_pid_pesieve(pid)
            self.ui_queue.put(("PESIEVE_DONE", data))
            self.ui_queue.put(("PROGRESS", (100.0, "DONE", f"COMPLETED // Layer 3 PE-sieve Memory Scan on PID {pid}", False)))

        self._start_async_task(job, f"Scanning PID {pid} memory with PE-sieve...", target_tab=self.tab_pesieve)

    def run_sysaudit_only(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        pid, ok = self._parse_pid(
            allow_empty=True,
            empty_msg="",
            invalid_msg="PID must be a positive integer (> 0) or left blank for registry-only audit.",
        )
        if not ok:
            return

        def job() -> None:
            self.ui_queue.put(("PROGRESS", (22.0, "SYS_AUDIT", "LAYER 4 // Auditing Security Posture, Drivers & Registry...", True)))
            data = BinarySecurityAuditor.audit_system_and_token(
                pid,
                progress_cb=lambda msg: self.ui_queue.put(("PROGRESS", (62.0, "SYS_AUDIT", msg, True))),
            )
            self.ui_queue.put(("SYSAUDIT_DONE", data))
            self.ui_queue.put(("PROGRESS", (100.0, "DONE", "COMPLETED // Layer 4 Token, Registry, Drivers & Network Audit", False)))

        self._start_async_task(job, "Auditing Process Tokens, Persistence Registry & Active Sockets...", target_tab=self.tab_sys)

    def run_full_pipeline(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        path = self.pe_path_var.get().strip()
        pid, ok = self._parse_pid(
            allow_empty=True,
            empty_msg="",
            invalid_msg="PID must be a positive integer (> 0) or left blank.",
        )
        if not ok:
            return
        if (not path or not os.path.isfile(path)) and pid is None:
            self._validate_pe_path()
            return

        def job() -> None:
            has_pe = bool(path and os.path.isfile(path))
            total_stages = 4 if pid is not None else 3
            stage_idx = 0

            if has_pe:
                stage_idx += 1
                self.ui_queue.put(("PROGRESS", (14.0, f"STAGE {stage_idx}/{total_stages}", "STAGE 1 // Fast mmap SHA-256, DIE & Stratified Entropy...", True)))
                auditor = BinarySecurityAuditor.get_cached(path)
                s_data = auditor.analyze_static_and_entropy()
                self.ui_queue.put(("STATIC_DONE", s_data))

                stage_idx += 1
                self.ui_queue.put(("PROGRESS", (42.0, f"STAGE {stage_idx}/{total_stages}", "STAGE 2 // Deep Header VUNEs, .text Xrefs & Proof Scan...", True)))
                h_data = auditor.inspect_pe_headers()
                self.ui_queue.put(("HEADERS_DONE", h_data))

            if pid is not None:
                stage_idx += 1
                self.ui_queue.put(("PROGRESS", (64.0, f"STAGE {stage_idx}/{total_stages}", f"STAGE {stage_idx} // Running PE-sieve In-Memory Scan on PID {pid}...", True)))
                if has_pe:
                    m_data = BinarySecurityAuditor.get_cached(path).scan_process_memory_pesieve(pid)
                else:
                    m_data = BinarySecurityAuditor.scan_pid_pesieve(pid)
                self.ui_queue.put(("PESIEVE_DONE", m_data))

            stage_idx += 1
            base_pct = 82.0 if pid is not None else 68.0
            self.ui_queue.put(("PROGRESS", (base_pct, f"STAGE {stage_idx}/{total_stages}", "FINAL STAGE // Auditing Posture, Drivers, Registry & Sockets...", True)))
            sys_data = BinarySecurityAuditor.audit_system_and_token(
                pid,
                progress_cb=lambda msg: self.ui_queue.put(("PROGRESS", (90.0, f"STAGE {stage_idx}/{total_stages}", msg, True))),
            )
            self.ui_queue.put(("SYSAUDIT_DONE", sys_data))

            self.ui_queue.put(("PROGRESS", (100.0, "COMPLETE", "FULL AUDIT COMPLETED // Calibrated Proof & VUNE telemetry ready across all tabs.", False)))

        self._start_async_task(job, "Starting Full Non-Blocking Proof & VUNE Audit...")

    def open_pebear(self) -> None:
        path = self._validate_pe_path()
        if not path:
            return
        auditor = BinarySecurityAuditor.get_cached(path)
        if not auditor.launch_pebear():
            messagebox.showinfo(
                "PE-bear Not Found",
                "PE-bear.exe was not found in bin/pe-bear/ or bin/PE - Bear/.",
            )

    def export_json(self) -> None:
        if not self.current_report and not self.current_folder_report:
            self._notify_missing_data(
                "NO DATA // Run an audit or folder scan before exporting JSON.",
                "No Audit Data",
                "Run [SCAN FOLDER], [RUN FULL AUDIT], or any scan layer first before exporting JSON.",
            )
            return
        out = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Report", "*.json")])
        if out:
            payload = dict(self.current_report)
            if self.current_folder_report:
                payload["folder_triage"] = self.current_folder_report
            payload["research_continuity"] = BinarySecurityAuditor.build_research_continuity_summary(
                self.current_report or None,
                self.current_folder_report or None,
            )
            try:
                with open(out, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                self.status_var.set(f"EXPORTED JSON // {out}")
            except OSError as exc:
                messagebox.showerror("Export Failed", f"Could not save JSON report: {exc}")

    def export_forensic_docs(self) -> None:
        if not self.current_report and not self.current_folder_report:
            self._notify_missing_data(
                "NO DATA // Run a single PE audit or [SCAN FOLDER] before exporting documentation.",
                "No Audit Data",
                "Run [SCAN FOLDER] or [RUN FULL AUDIT] first so VEXA can generate complete Beginner + Pro documentation.",
            )
            return
        out = filedialog.asksaveasfilename(
            title="Save Dual-Audience Forensic Report (.md + .html)",
            defaultextension=".md",
            initialfile="VEXA_Forensic_Report",
            filetypes=[("Markdown & HTML Bundle", "*.md"), ("HTML Report", "*.html"), ("All Files", "*.*")],
        )
        if out:
            try:
                md_path, html_path = export_documentation_bundle(
                    out,
                    single_report=self.current_report or None,
                    folder_report=self.current_folder_report or None,
                )
                self.status_var.set(f"REPORT EXPORTED // {os.path.basename(md_path)} + {os.path.basename(html_path)}")
                messagebox.showinfo(
                    "Forensic Documentation Exported",
                    f"Saved tidy Beginner + Professional documentation:\n\n1. Markdown: {md_path}\n2. HTML View: {html_path}",
                )
            except OSError as exc:
                messagebox.showerror("Documentation Export Failed", f"Could not write report files: {exc}")

    def browse_and_load_pesieve_dump(self) -> None:
        dump_dir = filedialog.askdirectory(
            title="Select PE-sieve Dump Directory (e.g. forensic_dumps/pid_3328)",
            initialdir=os.path.join(os.getcwd(), "forensic_dumps") if os.path.isdir("forensic_dumps") else os.getcwd(),
        )
        if dump_dir:
            self.load_pesieve_dump(dump_dir)

    def load_pesieve_dump(self, dump_dir_or_report: str) -> None:
        def job() -> None:
            self.ui_queue.put(("PROGRESS", (25.0, "PE-SIEVE DUMP", f"Loading dump_report + .tag hooks: {os.path.basename(dump_dir_or_report)}...", True)))
            res = BinarySecurityAuditor.load_pesieve_dump_directory(dump_dir_or_report)
            self.ui_queue.put(("PESIEVE_DONE", res))
            da = res.get("dump_artifacts") or {}
            self.ui_queue.put((
                "PROGRESS",
                (
                    100.0,
                    "DONE",
                    f"DUMP LOADED // PE={da.get('dumped_pe_count', 0)} Shc={da.get('dumped_shellcode_count', 0)} TagMods={len(da.get('hooked_modules_with_api_tags') or [])}",
                    False,
                ),
            ))

        self._start_async_task(
            job,
            f"Loading PE-sieve dump & PE-bear virtual dossier: {dump_dir_or_report}",
            target_tab=self.tab_pesieve,
        )

    def export_pebear_docs(self) -> None:
        has_hdr_peb = bool((self.current_report.get("headers") or {}).get("pe_bear_dossier"))
        has_dump = bool(self.current_report.get("pesieve"))
        if not has_hdr_peb and not has_dump:
            self._notify_missing_data(
                "NO PE-BEAR DOSSIER // Run Layer 2 [HEADER & IAT AUDIT] or [LOAD DUMP DIR] first.",
                "No PE-bear Dossier Ready",
                "Run [2. HEADER & IAT AUDIT], [RUN FULL AUDIT], or [LOAD DUMP DIR] in Tab [03] first.",
            )
            return

        target_src = (
            (self.current_report.get("static") or {}).get("file_path")
            or _extract_pesieve_metrics(self.current_report.get("pesieve")).get("main_image_path")
            or "Target"
        )
        stem = os.path.splitext(os.path.basename(str(target_src)))[0] or "Target"
        out = filedialog.asksaveasfilename(
            title="Save PE-bear & PE-sieve Structural Documentation (.md + .html)",
            defaultextension=".md",
            initialfile=f"VEXA_PEBear_Dossier_{stem}",
            filetypes=[("Markdown & HTML Bundle", "*.md"), ("HTML Report", "*.html"), ("All Files", "*.*")],
        )
        if out:
            try:
                md_path, html_path = export_pebear_documentation_bundle(out, self.current_report)
                self.status_var.set(f"PE-BEAR DOC EXPORTED // {os.path.basename(md_path)} + {os.path.basename(html_path)}")
                messagebox.showinfo(
                    "PE-bear Documentation Exported",
                    f"Saved PE-bear + PE-sieve Dossier:\n\n1. Markdown: {md_path}\n2. HTML View: {html_path}",
                )
            except OSError as exc:
                messagebox.showerror("PE-bear Doc Export Failed", f"Could not write PE-bear documentation: {exc}")

    def browse_and_scan_folder(self) -> None:
        folder = filedialog.askdirectory(title="Select Game / Crack Folder to Audit Recursively")
        if folder:
            self.run_folder_scan(folder)

    def run_folder_scan(self, folder_path: str) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        if not folder_path or not os.path.isdir(folder_path):
            messagebox.showinfo("Folder Missing", "Select a valid directory to scan recursively.")
            return

        def job() -> None:
            data = BinarySecurityAuditor.scan_game_folder(
                folder_path,
                detail_progress_cb=lambda pct, ph, msg: self.ui_queue.put(("PROGRESS", (pct, ph, msg, ph == "DIE_SCAN"))),
            )
            self.ui_queue.put(("FOLDER_DONE", data))
            st = data["stats"]
            self.ui_queue.put((
                "PROGRESS",
                (
                    100.0,
                    "DONE",
                    f"FOLDER AUDIT DONE // PE:{st['pe_files_scanned']} Script:{st['script_files_scanned']} "
                    f"| VUNEs:{st.get('total_vunes_found', 0)} | CRIT:{st['tier_counts'].get('CRITICAL', 0)}",
                    False,
                ),
            ))

        self._start_async_task(
            job,
            f"Scanning folder recursively with VUNE & proof audit: {folder_path}",
            target_tab=self.tab_folder,
        )

    def _render_folder_results(self, data: Dict[str, Any]) -> None:
        self.current_folder_report = data
        stats = data.get("stats", {})
        tiers = stats.get("tier_counts", {})
        banner = (
            f"VERDICT: {data.get('overall_verdict', '-')}  |  "
            f"PE:{stats.get('pe_files_scanned', 0)} SCR:{stats.get('script_files_scanned', 0)} "
            f"UNSIG-OK:{stats.get('unsigned_no_proof_count', 0)} VUNES:{stats.get('total_vunes_found', 0)}  |  "
            f"CRIT:{tiers.get('CRITICAL', 0)} HIGH:{tiers.get('HIGH', 0)} "
            f"REV/DRM:{tiers.get('REVIEW', 0) + tiers.get('DRM_OR_PACKED', 0)} CLEAN:{tiers.get('CLEAN', 0)}"
        )
        self.folder_banner_var.set(banner)

        self.folder_tree.delete(*self.folder_tree.get_children())
        self._folder_detail_cache.clear()
        self._folder_item_cache.clear()

        for idx, item in enumerate(data.get("files", [])):
            tier = item.get("risk_tier", "CLEAN")
            zebra = "even" if (idx + 1) % 2 == 0 else "odd"
            tier_tag_map = {
                "CRITICAL": "critical",
                "HIGH": "high",
                "DRM_OR_PACKED": "drm_packed",
                "REVIEW": "review",
                "CLEAN": "clean",
            }
            tags = (zebra, tier_tag_map.get(tier, "clean"))
            fsd = item.get("file_status_detail") or tier
            summary_findings = f"[{fsd}] " + "; ".join(item.get("findings", [])[:2])
            sig_cell = _format_sig_cell(
                item.get("signature_status"),
                item.get("signed"),
                item.get("signature_tampered"),
            )
            vc = item.get("vune_counts") or {}
            vt = int(vc.get("total", 0) or 0)
            vune_cell = f"{vc.get('high', 0)}H/{vc.get('medium', 0)}M/{vc.get('low', 0)}L" if vt > 0 else "0V"
            row_id = self.folder_tree.insert(
                "",
                tk.END,
                values=(
                    item.get("risk_score", 0),
                    tier,
                    item.get("rel_path", item.get("file_name", "-")),
                    item.get("kind", "-"),
                    sig_cell,
                    vune_cell,
                    item.get("overall_entropy", 0.0),
                    summary_findings,
                ),
                tags=tags,
            )
            sig_status = item.get("signature_status", sig_cell)
            signer_subj = item.get("signer_subject") or "None"
            bid = item.get("binary_identity") or {}
            id_summary = (
                f"Company={bid.get('company_name') or '-'} | Product={bid.get('product_name') or '-'} | "
                f"OrigName={bid.get('original_filename') or '-'} | UAC={bid.get('manifest_uac_level') or '-'} | "
                f"/GS={bid.get('has_gs_security_cookie')}"
            )
            detail_lines = [
                f"FILE        : {item.get('rel_path', item.get('file_name', '-'))} ({item.get('size_bytes', 0):,} B)",
                f"STATUS      : {fsd} | Tier={tier} ({item.get('risk_score', 0)}/100) | Auth: {sig_status} (Signer: {signer_subj}, Tampered: {bool(item.get('signature_tampered'))})",
                f"PEMULA NOTE : {item.get('beginner_note', '-')}",
                f"IDENTITY    : {id_summary}",
                f"SHA-256     : {item.get('sha256', '-')}",
                f"ENTROPY     : {item.get('overall_entropy', 0.0)}/8.0 | >=7.5b/B: {item.get('high_entropy_gt75_mb', 0.0)} MB | Curve: {item.get('entropy_sparkline', '-')}",
                f"OVERLAY     : {item.get('overlay_size', 0):,} B (H={item.get('overlay_entropy', 0.0)})",
                f"DIE DETECTS : {format_die_summary(item.get('die_scan'))}",
                f"FINDINGS    : {' | '.join(item.get('findings', []))}",
            ]
            vunes = item.get("vulnerabilities") or []
            if vunes:
                detail_lines.append(f"VUNES ({len(vunes)}):")
                for v in vunes:
                    detail_lines.append(
                        f"  * [{v.get('severity', '-')}] {v.get('vuln_id', '-')}: {v.get('title', '-')} @ {v.get('location', '-')} | Proof: {v.get('proof', '-')}"
                    )
            else:
                detail_lines.append("VUNES       : None detected")

            proofs = item.get("evidence_proofs") or []
            if proofs:
                detail_lines.append(f"PROOFS ({len(proofs)} verified artifacts):")
                for pr in proofs[:12]:
                    detail_lines.append(
                        f"  + [{pr.get('severity', '-')}] {pr.get('proof_id', '-')} ({pr.get('section', '-')} @ {pr.get('file_offset', '-')} RVA {pr.get('rva', '-')}): {pr.get('snippet', '-')}"
                    )

            v_ledger = item.get("validation_ledger") or {}
            unver = v_ledger.get("unverified_heuristics") or []
            if unver:
                detail_lines.append(f"DOWNGRADED HEURISTICS ({len(unver)} not escalated without proof):")
                for u in unver[:6]:
                    detail_lines.append(f"  - {u.get('signal', '-')}: {u.get('reason', '-')}")

            if item.get("detected_urls"):
                detail_lines.append("URLS        : " + ", ".join(u.get("url", "") for u in item["detected_urls"][:5]))
            if item.get("flagged_iat"):
                detail_lines.append(f"FLAGGED IAT : {json.dumps(item['flagged_iat'])}")
            self._folder_detail_cache[row_id] = "\n".join(detail_lines)
            self._folder_item_cache[row_id] = item

        children = self.folder_tree.get_children()
        if children:
            self.folder_tree.selection_set(children[0])
            self._on_folder_row_select()
        else:
            self._set_readonly_text(
                self.folder_detail_text,
                f"FOLDER SUMMARY: {data.get('beginner_summary', '')}\n\nNo executable or script files found inside {data.get('folder_path', '')}.",
            )

    def _on_folder_row_select(self, _event: Optional[tk.Event] = None) -> None:
        sel = self.folder_tree.selection()
        if not sel:
            return
        self._set_readonly_text(self.folder_detail_text, self._folder_detail_cache.get(sel[0], ""))

    def inspect_selected_folder_item(self) -> None:
        if self._is_busy:
            self.status_var.set("BUSY // Another scan is currently running in background...")
            return
        sel = self.folder_tree.selection()
        if not sel:
            self.status_var.set("NO FILE SELECTED // Select a row in [06] FOLDER first.")
            return
        item = self._folder_item_cache.get(sel[0], {})
        fpath = item.get("file_path", "")
        if item.get("extension") not in PE_EXTENSIONS or not fpath or not os.path.isfile(fpath):
            messagebox.showinfo(
                "Non-PE Item",
                "Deep Layers 1-2 PE inspection applies to .exe/.dll/.sys binaries. Review text/script findings below.",
            )
            return
        self.pe_path_var.set(fpath)

        def job() -> None:
            bname = os.path.basename(fpath)
            self.ui_queue.put(("PROGRESS", (20.0, "INSPECT_STATIC", f"DEEP INSPECT [1/2] // Loading Layer 1 Static for {bname}...", True)))
            auditor = BinarySecurityAuditor.get_cached(fpath)
            s_data = auditor.analyze_static_and_entropy()
            self.ui_queue.put(("STATIC_DONE", s_data))
            self.ui_queue.put(("PROGRESS", (65.0, "INSPECT_VUNE", f"DEEP INSPECT [2/2] // Loading VUNEs, Xrefs & Proofs for {bname}...", True)))
            h_data = auditor.inspect_pe_headers()
            self.ui_queue.put(("HEADERS_DONE", h_data))
            self.ui_queue.put(("PROGRESS", (100.0, "DONE", f"DEEP INSPECT DONE // {bname} loaded into Layers 1-2 & 5.", False)))

        self._start_async_task(job, f"Deep inspecting {os.path.basename(fpath)}...", target_tab=self.tab_sections)

    def open_help_dialog(self, initial_topic: str = "01_PREP") -> None:
        if self._help_win is not None and self._help_win.winfo_exists():
            self._help_win.lift()
            self._help_win.focus_force()
            return

        win = tk.Toplevel(self)
        self._help_win = win
        win.title("VEXA // HELP, PERSIAPAN & PANDUAN FITUR [F1]")
        win.geometry("960x640")
        win.minsize(780, 520)
        win.configure(bg=BG_ROOT)
        win.transient(self)
        apply_window_icons_and_dark_titlebar(win)

        body = tk.Frame(win, bg=BG_ROOT)
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        nav = tk.Frame(body, bg=BG_SURFACE, width=250, highlightthickness=1, highlightbackground=BORDER_RAW)
        nav.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 8))
        nav.pack_propagate(False)

        tk.Label(nav, text="PANDUAN & TOPIK HELP", bg=BG_SURFACE, fg=ACCENT_LIME, font=self.font_header).pack(
            anchor="w", padx=10, pady=(10, 4)
        )
        tk.Label(
            nav,
            text="Pilih topik untuk panduan fitur, persiapan, cara pakai, & arti hasil:",
            bg=BG_SURFACE,
            fg=FG_MUTED,
            font=self.font_mono,
            wraplength=228,
            justify="left",
        ).pack(anchor="w", padx=10, pady=(0, 8))

        right = tk.Frame(body, bg=BG_ROOT)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        hdr = tk.Frame(right, bg=BG_ELEVATED, highlightthickness=1, highlightbackground=BORDER_RAW)
        hdr.pack(fill=tk.X, pady=(0, 8))
        topic_title_var = tk.StringVar()
        tk.Label(hdr, textvariable=topic_title_var, bg=BG_ELEVATED, fg=ACCENT_LIME, font=self.font_header).pack(
            side=tk.LEFT, padx=10, pady=8
        )

        text_wrap = tk.Frame(right, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER_RAW)
        text_wrap.pack(fill=tk.BOTH, expand=True)
        text_wrap.grid_rowconfigure(0, weight=1)
        text_wrap.grid_columnconfigure(0, weight=1)

        help_text = tk.Text(
            text_wrap,
            bg=BG_SURFACE,
            fg=FG_PRIMARY,
            font=self.font_mono,
            relief="flat",
            bd=0,
            highlightthickness=0,
            wrap="word",
            state="disabled",
            undo=False,
            maxundo=0,
            selectbackground=BG_ELEVATED,
            selectforeground=ACCENT_LIME,
            cursor="arrow",
        )
        hv_sb = AutoHideScrollbar(text_wrap, orient=tk.VERTICAL, command=help_text.yview)
        help_text.configure(yscrollcommand=hv_sb.set)
        help_text.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=8)
        hv_sb.grid(row=0, column=1, sticky="ns", pady=8)

        active_topic = [initial_topic]
        nav_buttons: Dict[str, tk.Button] = {}

        def show_topic(tid: str) -> None:
            active_topic[0] = tid
            content = get_help_topic_text(tid)
            title = dict(HELP_TOPICS).get(tid, tid)
            topic_title_var.set(title)
            self._set_readonly_text(help_text, content)
            for k, btn in nav_buttons.items():
                if k == tid:
                    btn.configure(bg=ACCENT_LIME, fg="#000000", highlightbackground=ACCENT_LIME)
                else:
                    btn.configure(bg=BG_ELEVATED, fg=FG_PRIMARY, highlightbackground=BORDER_CONTROL)

        def copy_current_topic() -> None:
            self.clipboard_clear()
            self.clipboard_append(help_text.get("1.0", "end-1c"))
            self.status_var.set("HELP COPIED // Current Help topic copied to clipboard.")

        def copy_all_help() -> None:
            self.clipboard_clear()
            self.clipboard_append(build_combined_help_markdown())
            self.status_var.set("HELP COPIED // Complete VEXA Help guide copied to clipboard.")

        for tid, title in HELP_TOPICS:
            btn = tk.Button(
                nav,
                text=title,
                command=lambda t=tid: show_topic(t),
                bg=BG_ELEVATED,
                fg=FG_PRIMARY,
                activebackground=FG_PRIMARY,
                activeforeground="#000000",
                font=self.font_mono_bold,
                relief="flat",
                bd=0,
                padx=8,
                pady=6,
                anchor="w",
                cursor="hand2",
                takefocus=1,
                highlightthickness=1,
                highlightbackground=BORDER_CONTROL,
                highlightcolor=ACCENT_LIME,
            )
            btn.pack(fill=tk.X, padx=8, pady=3)
            nav_buttons[tid] = btn

        def close_help() -> None:
            self._help_win = None
            if win.winfo_exists():
                win.destroy()

        self._make_btn(hdr, "COPY ALL", copy_all_help, track_busy=False).pack(side=tk.RIGHT, padx=(4, 8), pady=4)
        self._make_btn(hdr, "COPY TOPIC", copy_current_topic, icon_key="copy", track_busy=False).pack(
            side=tk.RIGHT, padx=4, pady=4
        )
        self._make_btn(
            hdr, "REFRESH CHECK", lambda: show_topic(active_topic[0]), accent=True, track_busy=False
        ).pack(side=tk.RIGHT, padx=4, pady=4)

        win.protocol("WM_DELETE_WINDOW", close_help)
        win.bind("<Escape>", lambda _e: close_help())
        show_topic(initial_topic if initial_topic in nav_buttons else HELP_TOPICS[0][0])
        win.focus_set()


if __name__ == "__main__":
    app = VexaForensicApp()
    app.mainloop()

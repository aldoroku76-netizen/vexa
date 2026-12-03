"""External DFIR engine discovery, status reporting, and process launching."""

import os
import subprocess
from typing import Any, Dict, Optional

from vexa.utils.paths import resolve_external_tool

ENGINE_SPECS: Dict[str, Dict[str, Any]] = {
    "diec": {
        "display_name": "Detect-It-Easy (diec)",
        "short_label": "DIE",
        "tool_folder": "die",
        "alt_folders": ("Detect It Easy",),
        "exe_name": "diec.exe",
        "release_url": "https://github.com/horsicq/Detect-It-Easy/releases",
        "author": "horsicq",
        "license": "MIT",
    },
    "pe-bear": {
        "display_name": "PE-bear",
        "short_label": "PE-BEAR",
        "tool_folder": "pe-bear",
        "alt_folders": ("PE - Bear", "PE-bear"),
        "exe_name": "PE-bear.exe",
        "release_url": "https://github.com/hasherezade/pe-bear/releases",
        "author": "hasherezade",
        "license": "GPL-2.0",
    },
    "pe-sieve64": {
        "display_name": "PE-sieve",
        "short_label": "PE-SIEVE",
        "tool_folder": "pe-sieve",
        "alt_folders": ("",),
        "exe_name": "pe-sieve64.exe",
        "exe_names": ("pe-sieve64.exe", "pe-sieve.exe"),
        "release_url": "https://github.com/hasherezade/pe-sieve/releases",
        "author": "hasherezade",
        "license": "BSD-2-Clause",
    },
    "upx": {
        "display_name": "UPX (Ultimate Packer for eXecutables)",
        "short_label": "UPX",
        "tool_folder": "upx",
        "alt_folders": ("UPX",),
        "exe_name": "upx.exe",
        "release_url": "https://github.com/upx/upx/releases",
        "author": "Markus Oberhumer, Laszlo Molnar & John Reiser",
        "license": "GPL-2.0",
    },
}


def resolve_engine(engine_key: str) -> Optional[str]:
    """Resolve an external Hub engine path dynamically on every call."""
    spec = ENGINE_SPECS.get(engine_key)
    if not spec:
        return None
    names = spec.get("exe_names") or spec["exe_name"]
    return resolve_external_tool(
        tool_folder=spec["tool_folder"],
        candidate_names=names,
        alt_folders=spec["alt_folders"],
        pref_key=engine_key,
    )


def engine_status() -> Dict[str, Dict[str, Any]]:
    """Return real-time availability and resolved paths for diec, pe-bear, and pe-sieve64."""
    out: Dict[str, Dict[str, Any]] = {}
    for key, spec in ENGINE_SPECS.items():
        resolved = resolve_engine(key)
        available = bool(resolved and os.path.isfile(resolved))
        out[key] = {
            "key": key,
            "display_name": spec["display_name"],
            "short_label": spec["short_label"],
            "exe_name": spec["exe_name"],
            "available": available,
            "status": "READY" if available else "MISSING",
            "path": resolved or "",
            "release_url": spec["release_url"],
            "author": spec["author"],
            "license": spec["license"],
        }
    return out


def launch_pebear_process(target_path: Optional[str] = None) -> Dict[str, Any]:
    """Launch external PE-bear.exe with optional target binary and local cwd for SIG.txt/Qt DLLs."""
    pebear_path = resolve_engine("pe-bear")
    if not pebear_path or not os.path.isfile(pebear_path):
        return {
            "ok": False,
            "missing": True,
            "engine": "pe-bear",
            "message": "PE-bear.exe was not found in external bin/ directory. Use Locate Executable to configure its path.",
            "release_url": ENGINE_SPECS["pe-bear"]["release_url"],
        }

    clean_target = (target_path or "").strip()
    args = [pebear_path]
    mode = "standalone"
    if clean_target and os.path.isfile(clean_target):
        args.append(os.path.abspath(clean_target))
        mode = "target"

    subprocess.Popen(args, cwd=os.path.dirname(pebear_path))
    return {
        "ok": True,
        "mode": mode,
        "path": pebear_path,
        "target": args[1] if len(args) > 1 else "",
    }

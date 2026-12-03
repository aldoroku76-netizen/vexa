"""Dynamic external PE-sieve resolver and memory scanner runner (no import-time hardcoded paths)."""

import os
import subprocess
import time
from typing import Any, Dict, List, Optional, Sequence

from vexa.utils.paths import resolve_external_tool

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
PESIEVE_RELEASE_URL = "https://github.com/hasherezade/pe-sieve/releases"
DEFAULT_PESIEVE_TIMEOUT_S = 150


def resolve_pesieve_executable() -> Optional[str]:
    """Dynamically resolve pe-sieve64.exe or pe-sieve.exe on each call."""
    return resolve_external_tool(
        tool_folder="pe-sieve",
        candidate_names=["pe-sieve64.exe", "pe-sieve.exe"],
        alt_folders=("",),
        pref_key="pe-sieve64",
    )


def run_pesieve_command(
    pid: int,
    dump_dir: str,
    extra_args: Optional[Sequence[str]] = None,
    timeout: int = DEFAULT_PESIEVE_TIMEOUT_S,
) -> Dict[str, Any]:
    """Invoke PE-sieve against a live PID using dynamic path resolution and local cwd."""
    if not isinstance(pid, int) or pid <= 0:
        return {
            "ok": False,
            "message": "PID must be a positive integer (> 0).",
            "scan_duration_seconds": 0.0,
            "failure_classification": "Error [Invalid PID]",
        }

    t0 = time.perf_counter()
    exe = resolve_pesieve_executable()
    if not exe or not os.path.isfile(exe):
        return {
            "ok": False,
            "missing": True,
            "engine": "pe-sieve64",
            "message": "pe-sieve64.exe / pe-sieve.exe not found in bin/pe-sieve/ or bin/. Locate executable or download from hasherezade/pe-sieve releases.",
            "release_url": PESIEVE_RELEASE_URL,
            "scan_duration_seconds": round(time.perf_counter() - t0, 2),
            "failure_classification": "Missing Binary",
        }

    os.makedirs(dump_dir, exist_ok=True)
    cmd: List[str] = [exe, "/pid", str(pid)]
    if extra_args:
        cmd.extend(extra_args)
    else:
        cmd.extend(["/dmode", "3", "/imp", "3", "/dir", dump_dir, "/json"])

    try:
        proc = subprocess.run(
            cmd,
            cwd=os.path.dirname(exe),
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "message": f"pe-sieve timed out after {timeout}s scanning PID {pid}.",
            "exe_used": exe,
            "scan_duration_seconds": round(time.perf_counter() - t0, 2),
            "failure_classification": "Timeout [Large RWX Process]",
        }

    duration_s = round(time.perf_counter() - t0, 2)
    combined_low = f"{proc.stdout}\n{proc.stderr}".lower()
    if any(
        tok in combined_low
        for tok in ("access is denied", "access denied", "cannot open", "could not open", "openprocess", "0xc0000022", "protected process")
    ) or (proc.returncode in (5, 0xC0000022) and "{" not in proc.stdout):
        classification = "Access Denied [Ring-0 Anti-Cheat Block]"
    elif proc.returncode == 0 or "{" in proc.stdout:
        classification = "Completed"
    else:
        classification = f"Completed [rc={proc.returncode}]"

    return {
        "ok": True,
        "exe_used": exe,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "dump_dir": dump_dir,
        "scan_duration_seconds": duration_s,
        "failure_classification": classification,
    }

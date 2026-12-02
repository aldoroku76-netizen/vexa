"""Internal resource and external binary path resolution for VEXA Forensic Hub."""

import os
import sys


def _repo_root() -> str:
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def get_resource_path(relative_path: str) -> str:
    """Resolve internal bundled assets (assets/, ui/web/) from _MEIPASS or repo root."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = os.path.join(meipass, relative_path)
        if os.path.exists(candidate):
            return candidate
    repo_candidate = os.path.join(_repo_root(), relative_path)
    if os.path.exists(repo_candidate):
        return repo_candidate
    if meipass:
        return os.path.join(meipass, relative_path)
    return repo_candidate


def get_external_bin_path(relative_path: str) -> str:
    """Resolve external bin/ engines in order: exe sibling -> repo root -> _MEIPASS."""
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    repo_dir = _repo_root()
    candidates = [
        os.path.join(exe_dir, relative_path),
        os.path.join(repo_dir, relative_path),
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, relative_path))

    for path in candidates:
        if os.path.exists(path):
            return path

    is_frozen = bool(getattr(sys, "frozen", False))
    return candidates[0] if is_frozen else candidates[1]

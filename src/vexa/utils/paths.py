"""Internal resource, user preference, and external binary path resolution for VEXA Forensic Hub."""

import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Union


def _repo_root() -> str:
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _exe_dir() -> str:
    return os.path.dirname(os.path.abspath(sys.executable))


def get_prefs_path() -> str:
    """Resolve portable vexa_prefs.json when frozen and writable, else %LOCALAPPDATA%\\VEXA\\prefs.json."""
    if getattr(sys, "frozen", False):
        exe_d = _exe_dir()
        portable_path = os.path.join(exe_d, "vexa_prefs.json")
        if os.path.isfile(portable_path):
            return portable_path
        try:
            probe = os.path.join(exe_d, ".vexa_write_probe")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("1")
            os.remove(probe)
            return portable_path
        except OSError:
            pass

    local_app = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(local_app, "VEXA", "prefs.json")


def load_user_prefs() -> Dict[str, Any]:
    """Load persisted UI and external-tool override preferences."""
    defaults: Dict[str, Any] = {"hide_fast_tutorial": False, "tool_paths": {}}
    path = get_prefs_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                defaults.update(raw)
                if not isinstance(defaults.get("tool_paths"), dict):
                    defaults["tool_paths"] = {}
        except (OSError, json.JSONDecodeError):
            pass
    return defaults


def save_user_prefs(updates: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Merge and persist user preferences safely."""
    merged = load_user_prefs()
    if isinstance(updates, dict):
        if "hide_fast_tutorial" in updates:
            merged["hide_fast_tutorial"] = bool(updates["hide_fast_tutorial"])
        if isinstance(updates.get("tool_paths"), dict):
            tp = dict(merged.get("tool_paths") or {})
            for k, v in updates["tool_paths"].items():
                if v:
                    tp[str(k)] = str(v)
                else:
                    tp.pop(str(k), None)
            merged["tool_paths"] = tp
    path = get_prefs_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2)
        return {"ok": True, "path": path, "prefs": merged}
    except OSError as exc:
        return {"ok": False, "message": str(exc), "prefs": merged}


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
    """Resolve external bin/ engines in order: exe sibling -> up to 2 parents -> repo root -> _MEIPASS."""
    exe_d = _exe_dir()
    p1 = os.path.dirname(exe_d)
    p2 = os.path.dirname(p1)
    candidates = [
        os.path.join(exe_d, relative_path),
        os.path.join(p1, relative_path),
        os.path.join(p2, relative_path),
        os.path.join(_repo_root(), relative_path),
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, relative_path))

    for path in candidates:
        if os.path.exists(path):
            return path

    is_frozen = bool(getattr(sys, "frozen", False))
    return candidates[0] if is_frozen else os.path.join(_repo_root(), relative_path)


def _walk_find_any_exe(root_dir: str, targets_lower: Sequence[str]) -> Optional[str]:
    if not os.path.isdir(root_dir):
        return None
    for cur_dir, _dirnames, filenames in os.walk(root_dir):
        lower_map = {fn.lower(): fn for fn in filenames}
        for target in targets_lower:
            actual = lower_map.get(target)
            if actual:
                full_p = os.path.join(cur_dir, actual)
                if os.path.isfile(full_p):
                    return os.path.abspath(full_p)
    return None


def resolve_external_tool(
    tool_folder: str,
    candidate_names: Union[str, Sequence[str]],
    alt_folders: Sequence[str] = (),
    pref_key: Optional[str] = None,
) -> Optional[str]:
    """
    Resolve an external reverse-engineering executable dynamically in priority order:
      1. Valid user override saved in vexa_prefs.json / prefs.json (stale paths ignored)
      2. os.path.dirname(sys.executable)\\bin\\<tool_folder>\\ (direct + nested)
      3. Walk up to 2 parent directories from sys.executable (plus repo root & _MEIPASS)
      4. Recursive glob fallback inside \\bin\\<tool_folder>\\**\\<exe_name>
    """
    names: List[str] = (
        [candidate_names]
        if isinstance(candidate_names, str)
        else [str(n) for n in candidate_names if n]
    )
    if not names:
        return None

    # 1: Valid user override in preferences (ignore stale/non-existent paths)
    prefs = load_user_prefs()
    tool_paths = prefs.get("tool_paths") or {}
    lookup_keys = [k for k in (pref_key, tool_folder, *names) if k]
    for lk in lookup_keys:
        override = tool_paths.get(lk)
        if isinstance(override, str) and override.strip() and os.path.isfile(override.strip()):
            return os.path.abspath(override.strip())

    folders: List[str] = []
    for f in (tool_folder, *alt_folders):
        if f is not None and f not in folders:
            folders.append(f)

    exe_d = _exe_dir()
    parent1 = os.path.dirname(exe_d)
    parent2 = os.path.dirname(parent1)
    raw_roots: List[str] = [exe_d, parent1, parent2, _repo_root()]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        raw_roots.append(meipass)

    seen_roots: List[str] = []
    norm_seen = set()
    for r in raw_roots:
        abs_r = os.path.abspath(r)
        nr = os.path.normcase(abs_r)
        if nr not in norm_seen:
            norm_seen.add(nr)
            seen_roots.append(abs_r)

    targets_lower = [n.lower() for n in names]

    # 2-4: Check each root in strict priority (exe_dir -> up 2 parents -> repo_root -> _MEIPASS)
    for root in seen_roots:
        for folder in folders:
            for name in names:
                rel = os.path.join("bin", folder, name) if folder else os.path.join("bin", name)
                cand = os.path.join(root, rel)
                if os.path.isfile(cand):
                    return os.path.abspath(cand)
        for folder in folders:
            if folder:
                hit = _walk_find_any_exe(os.path.join(root, "bin", folder), targets_lower)
                if hit:
                    return hit
        hit_bin = _walk_find_any_exe(os.path.join(root, "bin"), targets_lower)
        if hit_bin:
            return hit_bin

    return None

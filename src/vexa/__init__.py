"""VEXA Forensic Hub: Windows PE, DRM virtualization, and in-memory forensic orchestrator."""

from typing import Any

from vexa.utils.paths import get_external_bin_path, get_resource_path, resolve_external_tool

__version__ = "4.2.0"
__author__ = "Timotius"

__all__ = [
    "__version__",
    "__author__",
    "BinarySecurityAuditor",
    "InvalidPEFormatError",
    "get_resource_path",
    "get_external_bin_path",
    "resolve_external_tool",
]


def __getattr__(name: str) -> Any:
    if name in ("BinarySecurityAuditor", "InvalidPEFormatError"):
        from vexa import sec_auditor_core

        return getattr(sec_auditor_core, name)
    raise AttributeError(f"module 'vexa' has no attribute {name!r}")

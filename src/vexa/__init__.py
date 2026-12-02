"""VEXA Forensic Suite: Windows PE, DRM virtualization, and in-memory forensic auditor."""

from vexa.resource_resolver import get_resource_path
from vexa.sec_auditor_core import BinarySecurityAuditor, InvalidPEFormatError

__version__ = "3.2.0"

__all__ = [
    "__version__",
    "BinarySecurityAuditor",
    "InvalidPEFormatError",
    "get_resource_path",
]

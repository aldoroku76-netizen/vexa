"""Backward-compatible path resolver re-exports for VEXA modules."""

from vexa.utils.paths import get_external_bin_path, get_resource_path

__all__ = ["get_external_bin_path", "get_resource_path"]

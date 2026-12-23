"""carrier_carve — pluggable hidden-payload carrier decoder."""
from __future__ import annotations

from .core import (
    VERSION,
    Candidate,
    Plugin,
    extract_iocs,
    get_plugin,
    list_plugins,
    register_plugin,
    scan_bytes,
    scan_path,
    to_stix,
)

# Importing the built-in plugins registers them in the global registry.
from . import plugins as plugins  # noqa: F401

__version__ = VERSION

__all__ = [
    "VERSION",
    "Candidate",
    "Plugin",
    "extract_iocs",
    "get_plugin",
    "list_plugins",
    "register_plugin",
    "scan_bytes",
    "scan_path",
    "to_stix",
    "plugins",
]

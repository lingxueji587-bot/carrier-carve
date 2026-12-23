"""Built-in carrier-carve plugins.

Importing this package registers all built-in plugins in the global registry.
"""
from __future__ import annotations

from .marker_rc4 import MarkerRC4
from .image_tail_xor import ImageTailXor
from .dword_chain_xor import DwordChainXor
from .ehost import Ehost
from .tad import Tad
from .single_byte_xor import SingleByteXor
from ..core import register_plugin

BUILTIN_PLUGINS = [MarkerRC4(), ImageTailXor(), DwordChainXor(), Ehost(), Tad(), SingleByteXor()]

for _p in BUILTIN_PLUGINS:
    register_plugin(_p)

__all__ = [
    "BUILTIN_PLUGINS",
    "MarkerRC4",
    "ImageTailXor",
    "DwordChainXor",
    "Ehost",
    "Tad",
    "SingleByteXor",
]

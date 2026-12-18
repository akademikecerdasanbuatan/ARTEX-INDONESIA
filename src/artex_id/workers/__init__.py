"""Worker registry. The full set of things ARTEX-ID can do lives here."""
from __future__ import annotations

from .base import ToolAdapter
from .manual import ManualFindingAdapter
from .recon_nmap import NmapReconAdapter
from .web_nuclei import NucleiWebAdapter

REGISTRY: dict[str, ToolAdapter] = {
    a.name: a
    for a in (NmapReconAdapter(), NucleiWebAdapter(), ManualFindingAdapter())
}

__all__ = ["REGISTRY", "ToolAdapter"]

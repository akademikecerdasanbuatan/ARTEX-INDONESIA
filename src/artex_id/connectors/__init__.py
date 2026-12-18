"""SIEM/SOAR connectors for the purple-team feed."""
from __future__ import annotations

from pathlib import Path

from .base import SiemDispatcher, SiemSink
from .cef import CefSink
from .jsonl_sink import JsonlSink
from .webhook_sink import WebhookSink

__all__ = ["SiemDispatcher", "SiemSink", "JsonlSink", "CefSink", "WebhookSink", "build_dispatcher"]


def build_dispatcher(siem_cfg: dict | None, workdir: str | Path) -> SiemDispatcher:
    """Build a dispatcher from the `siem:` block of engagement.yaml."""
    cfg = siem_cfg or {}
    workdir = Path(workdir)
    disp = SiemDispatcher()
    if cfg.get("jsonl", True):
        disp.add(JsonlSink(workdir / "purple_feed.jsonl"))
    if cfg.get("cef_syslog", False):
        disp.add(CefSink(path=workdir / "purple_feed.cef"))
    wh = cfg.get("webhook") or {}
    if wh.get("enabled", False) and wh.get("url"):
        disp.add(WebhookSink(url=wh["url"], auth_header=wh.get("auth_header", ""), enabled=True))
    return disp

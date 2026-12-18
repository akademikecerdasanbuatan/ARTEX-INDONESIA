"""
Asset graph + exploration graph.

The planner and workers share two graphs (as ARTEX does):

  * asset graph       — what exists in scope (hosts, services, urls...).
  * exploration graph — what has been tried and what came of it, so a
                        later worker never repeats a failed test. Failed
                        attempts are kept on purpose.

Both are plain in-memory structures here; in production you would back
them with a store that the inspectable console reads from.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Asset


@dataclass
class Attempt:
    action_id: str
    tool: str
    target: str
    ok: bool
    summary: str


class KnowledgeGraph:
    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.attempts: list[Attempt] = []

    # --- assets --------------------------------------------------------
    def add_asset(self, asset: Asset) -> Asset:
        # de-dupe by identifier
        for a in self.assets.values():
            if a.identifier == asset.identifier and a.kind == asset.kind:
                a.attributes.update(asset.attributes)
                return a
        self.assets[asset.asset_id] = asset
        return asset

    def assets_of(self, kind: str) -> list[Asset]:
        return [a for a in self.assets.values() if a.kind == kind]

    # --- exploration ---------------------------------------------------
    def record_attempt(self, attempt: Attempt) -> None:
        self.attempts.append(attempt)

    def already_tried(self, tool: str, target: str) -> bool:
        return any(a.tool == tool and a.target == target for a in self.attempts)

    def summary(self) -> dict:
        return {
            "assets": len(self.assets),
            "attempts": len(self.attempts),
            "failures": sum(1 for a in self.attempts if not a.ok),
        }

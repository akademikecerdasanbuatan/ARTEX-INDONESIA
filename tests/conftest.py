"""Shared fixtures. Adds src/ to the path and builds throwaway RoEs."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from artex_id.models import RiskTier, RulesOfEngagement, ScopeRule  # noqa: E402

PROJECT_ROOT = ROOT


@pytest.fixture
def make_roe():
    """Factory for a windowless, long-valid RoE so policy tests are
    independent of wall-clock time."""
    def _make(scope_rules=None, max_auto_tier=RiskTier.ACTIVE_LOW,
              forbidden=None, excluded=None):
        return RulesOfEngagement(
            engagement_id="ENG-TEST",
            client_name="Test",
            authorized_by="Tester",
            authorization_ref="ST/TEST/1",
            valid_from="2026-01-01T00:00:00+00:00",
            valid_until="2099-01-01T00:00:00+00:00",
            scope_rules=scope_rules if scope_rules is not None else [
                ScopeRule("cidr", "10.10.0.0/24", True),
                ScopeRule("domain", "lab.example", True),
                ScopeRule("host", "10.10.0.254", False),
            ],
            max_auto_tier=max_auto_tier,
            forbidden_tiers=forbidden if forbidden is not None else [RiskTier.DESTRUCTIVE],
            excluded_http_methods=excluded if excluded is not None else ["DELETE", "PUT", "PATCH"],
            allowed_windows=[],
        )
    return _make


@pytest.fixture
def roe(make_roe):
    return make_roe()

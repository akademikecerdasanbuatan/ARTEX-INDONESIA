from pathlib import Path

import pytest

from artex_id.config_loader import ConfigError, load_roe, load_sandbox, load_seed_hosts
from artex_id.profiles import list_profiles, profile_path
from artex_id.scope import ScopeGuard

ROOT = Path(__file__).resolve().parents[1]


def test_demo_config_loads():
    roe = load_roe(ROOT / "config" / "demo.yaml")
    assert roe.engagement_id
    assert any(r.allow for r in roe.scope_rules)


@pytest.mark.parametrize("name", list(list_profiles()))
def test_all_profiles_load(name):
    p = profile_path(name)
    roe = load_roe(p)
    assert roe.max_auto_tier is not None
    assert load_seed_hosts(p)                       # each profile seeds hosts
    sb = load_sandbox(p)
    assert sb is not None and sb.cfg.twin_scope     # each profile has a twin


def test_perbankan_denylist_blocks_core():
    p = ROOT / "config" / "profiles" / "perbankan.yaml"
    sg = ScopeGuard(load_roe(p))
    assert sg.is_in_scope("10.0.0.5")[0] is False      # core banking host
    assert sg.is_in_scope("10.0.0.99")[0] is False     # core segment
    assert sg.is_in_scope("uat.ibank.bank.example")[0] is True
    assert sg.is_in_scope("10.200.10.10")[0] is True   # twin


def test_loader_fail_closed_missing_auth(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("engagement_id: X\nscope_rules:\n  - {kind: host, pattern: a, allow: true}\n")
    with pytest.raises(ConfigError):
        load_roe(f)


def test_loader_fail_closed_no_allow(tmp_path):
    f = tmp_path / "bad2.yaml"
    f.write_text(
        "engagement_id: X\nclient_name: c\nauthorized_by: a\nauthorization_ref: r\n"
        "valid_from: '2026-01-01T00:00:00+00:00'\nvalid_until: '2099-01-01T00:00:00+00:00'\n"
        "scope_rules:\n  - {kind: host, pattern: a, allow: false}\n")
    with pytest.raises(ConfigError):
        load_roe(f)


def test_loader_bad_tier(tmp_path):
    f = tmp_path / "bad3.yaml"
    f.write_text(
        "engagement_id: X\nclient_name: c\nauthorized_by: a\nauthorization_ref: r\n"
        "valid_from: '2026-01-01T00:00:00+00:00'\nvalid_until: '2099-01-01T00:00:00+00:00'\n"
        "max_auto_tier: NONSENSE\n"
        "scope_rules:\n  - {kind: host, pattern: a, allow: true}\n")
    with pytest.raises(ConfigError):
        load_roe(f)

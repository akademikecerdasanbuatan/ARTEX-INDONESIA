from artex_id.models import ScopeRule
from artex_id.scope import ScopeGuard, ScopeError
import pytest


def test_default_deny(roe):
    sg = ScopeGuard(roe)
    assert sg.is_in_scope("8.8.8.8")[0] is False
    assert sg.is_in_scope("")[0] is False


def test_allow_cidr_and_domain(roe):
    sg = ScopeGuard(roe)
    assert sg.is_in_scope("10.10.0.5")[0] is True
    assert sg.is_in_scope("lab.example")[0] is True
    assert sg.is_in_scope("api.lab.example")[0] is True  # subdomain


def test_deny_wins_over_allow(roe):
    sg = ScopeGuard(roe)
    # 10.10.0.254 is inside the allowed /24 but explicitly denied
    ok, why = sg.is_in_scope("10.10.0.254")
    assert ok is False and "deny" in why


def test_url_and_hostport_parsing(make_roe):
    roe = make_roe(scope_rules=[ScopeRule("url_prefix", "https://lab.example/api/", True),
                                ScopeRule("domain", "lab.example", True)])
    sg = ScopeGuard(roe)
    assert sg.is_in_scope("https://lab.example/api/x")[0] is True
    assert sg.is_in_scope("lab.example:8080")[0] is True


def test_assert_raises(roe):
    sg = ScopeGuard(roe)
    with pytest.raises(ScopeError):
        sg.assert_in_scope("8.8.8.8")

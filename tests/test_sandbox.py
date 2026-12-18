from artex_id.models import RiskTier
from artex_id.sandbox import HostMap, NetMap, Sandbox, SandboxConfig, NullTwinProvider


def _sb():
    return Sandbox(SandboxConfig(
        enabled=True, require_twin_at_tier=RiskTier.ACTIVE_HIGH,
        twin_scope=["10.200.0.0/24"],
        host_mappings=[HostMap("web.prod.example", "10.200.0.50")],
        net_mappings=[NetMap("203.0.113.0/24", "10.200.0.0/24")]))


def test_must_use_twin_threshold():
    sb = _sb()
    assert sb.must_use_twin(RiskTier.ACTIVE_LOW) is False
    assert sb.must_use_twin(RiskTier.ACTIVE_HIGH) is True
    assert sb.must_use_twin(RiskTier.EXPLOIT) is True


def test_net_map_preserves_offset():
    assert _sb().map_to_twin("203.0.113.10") == "10.200.0.10"


def test_url_map_preserves_scheme_port_path():
    assert _sb().map_to_twin("http://203.0.113.10:8080/login") == "http://10.200.0.10:8080/login"


def test_host_map_explicit():
    assert _sb().map_to_twin("web.prod.example") == "10.200.0.50"


def test_no_mapping_returns_none():
    assert _sb().map_to_twin("192.168.1.1") is None


def test_is_twin_target():
    sb = _sb()
    assert sb.is_twin_target("10.200.0.10") is True
    assert sb.is_twin_target("203.0.113.10") is False


def test_null_provider_reports_isolated():
    st = NullTwinProvider(_sb().cfg).status()
    assert st["isolated"] is True and st["twin_scope"] == ["10.200.0.0/24"]

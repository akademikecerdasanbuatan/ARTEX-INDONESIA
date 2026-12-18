from artex_id.server.auth import Authenticator, Identity, hash_password, verify_password


def test_password_hash_roundtrip():
    h = hash_password("S3cret!")
    assert verify_password("S3cret!", h) is True
    assert verify_password("wrong", h) is False


def test_rbac_rank():
    assert Identity("a", "admin").can("approver") is True
    assert Identity("a", "approver").can("admin") is False
    assert Identity("a", "viewer").can("viewer") is True
    assert Identity("a", "viewer").can("approver") is False


def _auth():
    return Authenticator({
        "mode": "builtin", "session_secret_env": "NONEXISTENT_ENV",
        "users": [{"username": "lead1", "role": "approver", "password_hash": hash_password("pw")}],
    })


def test_login_and_session_verify():
    a = _auth()
    tok = a.login("lead1", "pw")
    assert tok
    ident = a.identity({"Cookie": f"artex_session={tok}"})
    assert ident and ident.username == "lead1" and ident.role == "approver"


def test_bad_login_returns_none():
    assert _auth().login("lead1", "nope") is None


def test_tampered_cookie_rejected():
    a = _auth()
    assert a.identity({"Cookie": "artex_session=abc.deadbeef"}) is None


def test_proxy_header_group_mapping():
    a = Authenticator({"mode": "proxy_header", "proxy_header": {
        "user_header": "X-Forwarded-User", "groups_header": "X-Forwarded-Groups",
        "group_role_map": {"soc-admin": "admin", "soc-lead": "approver", "soc-analyst": "viewer"}}})
    ident = a.identity({"X-Forwarded-User": "alice", "X-Forwarded-Groups": "soc-analyst,soc-lead"})
    assert ident.role == "approver"          # highest wins
    assert a.identity({}) is None            # no header -> no identity

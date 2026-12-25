import pytest

from artex_id.pii import mask_obj, mask_text


@pytest.mark.parametrize("text,label,value", [
    ("KTP 3174054107900001 terdaftar", "[NIK]", "3174054107900001"),          # woman: day + 40
    ("npwp 01.234.567.8-901.000 ok", "[NPWP]", "01.234.567.8-901.000"),
    ("bayar 4111 1111 1111 1111 ya", "[KARTU]", "4111 1111 1111 1111"),
    ("kirim ke siti.a+b@bank.co.id.", "[EMAIL]", "siti.a+b@bank.co.id"),
    ("/u?e=siti%40bank.example", "[EMAIL]", "siti%40bank"),
    ("hub +62 812-3456-7890 / x", "[TELEPON]", "812-3456"),
    ("hub 081234567890", "[TELEPON]", "081234567890"),
    ('{"nama_lengkap": "Siti Aminah", "x": 1}', "[NAMA]", "Siti"),
    (r'"{\"nama\":\"Siti Aminah\"}"', "[NAMA]", "Siti"),
    ("no_rekening=1234567890&b=2", "[REKENING]", "1234567890"),
    ('"saldo": 15000000,', "[SALDO]", "15000000"),
    ("alamat: 'Jl. Melati 5'", "[ALAMAT]", "Melati"),
    ("user=a&password=hunter2&z=1", "[RAHASIA]", "hunter2"),
    ("GET / HTTP/1.1\r\nAuthorization: Bearer abc.def\r\nHost: x", "[RAHASIA]", "abc.def"),
    ("Cookie: a=1; sid=xyz", "[RAHASIA]", "xyz"),
    ("t eyJhbGciOi.eyJzdWIiOi.c2lnbmF0", "[RAHASIA]", "eyJzdWIiOi"),
])
def test_personal_data_and_secrets_are_masked(text, label, value):
    out = mask_text(text)
    assert label in out and value not in out
    assert mask_text(out) == out


def test_cookie_attributes_stay_because_they_are_the_finding():
    assert mask_text("Set-Cookie: sid=abc; Path=/; HttpOnly") == "Set-Cookie: sid=[RAHASIA]; Path=/; HttpOnly"


@pytest.mark.parametrize("text", [
    "10.50.10.20:8443", "https://uat.bank.example/api/v1?page=2", "nginx/1.25.3 CVE-2026-12345",
    "4111 1111 1111 1112",                       # fails the card checksum
    "1766684113000", "2026-12-25T18:27:13Z", "tanpa atribut Secure", "namespace: default",
])
def test_technical_evidence_is_left_alone(text):
    assert mask_text(text) == text


def test_mask_obj_reaches_nested_strings():
    assert mask_obj({"a": ["nik=3174054107900001", 5]}) == {"a": ["nik=[NIK]", 5]}


def test_large_hostile_input_is_fast():
    import time
    t = time.perf_counter()
    for chunk in ("a" * 200_000, "nama=" * 40_000, "1 " * 100_000, '"' * 200_000, "a@" * 100_000, 'nama="' * 30_000):
        mask_text(chunk)
    assert time.perf_counter() - t < 20

"""
Masking of personal data and secrets in captured evidence (UU 27/2022 PDP).

A scan of a bank's web application can return real customer data. The report
has to show THAT a response leaked it, never the data itself, so values are
replaced by a label such as [NIK] before anything is stored. The original is
not kept anywhere and cannot be recovered; retest against the target instead.

What it recognises: values with a fixed shape (NIK, NPWP, payment card, email,
Indonesian mobile number, JWT), HTTP credentials, and values next to a telling
field name (nama, rekening, password, ...). What it cannot recognise: a name
or address in running text. A human still reviews evidence before it is shared.
"""
from __future__ import annotations

import re

SECRET = "[RAHASIA]"

# Field name -> label, for `"field": "value"`, `field=value` and `field: value`.
_FIELDS = {
    SECRET: r"pass(?:word|wd|phrase)?|pwd|sandi|kata[_-]?sandi|secret|client[_-]?secret|"
            r"(?:access|refresh|id|auth|csrf|session)?[_-]?token|api[_-]?key|session(?:[_-]?id)?|"
            r"pin|cvv2?|cvc|otp",
    "[NAMA]": r"nama(?:[_-]?(?:lengkap|nasabah|pemilik|ibu(?:[_-]?kandung)?))?|"
              r"full[_-]?name|(?:first|last|customer|holder|account)[_-]?name",
    "[REKENING]": r"(?:no|nomor)?[_-]?rek(?:ening)?|(?:no|nomor)[_-]?rek(?:ening)?|"
                  r"(?:account|acct)[_-]?(?:no|num|number)|iban",
    "[NIK]": r"nik|(?:no|nomor)?[_-]?ktp",
    "[NPWP]": r"npwp",
    "[TANGGAL-LAHIR]": r"(?:tanggal|tgl)[_-]?lahir|dob|birth[_-]?date|date[_-]?of[_-]?birth",
    "[ALAMAT]": r"alamat(?:[_-]?(?:rumah|ktp|domisili))?|home[_-]?address",
    "[SALDO]": r"saldo|balance",
}
# A quoted value runs to its closing quote; a bare one to the next separator.
_VALUE = r"""(?:\\"[^"\\]{0,2000}\\"|"(?:[^"\\]|\\.){0,2000}"|'(?:[^'\\]|\\.){0,2000}'|[^\s&;,"'<>{}\[\]]{1,2000})"""
_FIELD_RES = [
    (label, re.compile(rf"""(?<![A-Za-z0-9])((?:{names})(?:\\?["'])?\s{{0,3}}[:=]\s{{0,3}})({_VALUE})""", re.I))
    for label, names in _FIELDS.items()
]

_HEADER = re.compile(r"(?im)^((?:proxy-)?authorization|cookie|x-api-key|x-auth-token)(:[ \t]*)[^\r\n]+")
# Only the value: the attributes (Secure, HttpOnly) are often the finding.
_SET_COOKIE = re.compile(r"(?im)^(set-cookie:[ \t]*[^=;\r\n]{1,200}=)[^;\r\n]*")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}(?:@|%40)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}", re.I)
_NPWP = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)")
# 6 digits of region, birth date DDMMYY (women: day + 40), 4 digits of sequence.
_NIK = re.compile(r"(?<!\d)[1-9]\d{5}(?:0[1-9]|[12]\d|3[01]|4[1-9]|[56]\d|7[01])(?:0[1-9]|1[0-2])\d{6}(?!\d)")
_CARD = re.compile(r"(?<!\d)[2-6]\d{3}(?:[ -]?\d){10,15}(?!\d)")
_PHONE = re.compile(r"(?<![\d.])(?:\+?62|0)[ -]?8\d{1,3}(?:[ -]?\d{3,4}){2}\d{0,2}(?!\d)")


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    odd, even = digits[-1::-2], digits[-2::-2]
    return (sum(odd) + sum(sum(divmod(2 * d, 10)) for d in even)) % 10 == 0


def _mask_value(label: str, value: str) -> str:
    quote = '\\"' if value.startswith('\\"') else value[0] if value[0] in "\"'" else ""
    inner = value[len(quote):-len(quote)] if quote else value
    if not inner or re.fullmatch(r"\[[A-Z-]+\]", inner):    # empty or already masked
        return value
    return f"{quote}{label}{quote}"


def mask_text(text: str) -> str:
    """Return `text` with personal data and secrets replaced by labels.
    Masking twice changes nothing more."""
    if not text:
        return text
    text = _HEADER.sub(rf"\1\2{SECRET}", text)
    text = _SET_COOKIE.sub(rf"\1{SECRET}", text)
    text = _JWT.sub(SECRET, text)
    for label, rx in _FIELD_RES:
        text = rx.sub(lambda m, label=label: m[1] + _mask_value(label, m[2]), text)
    text = _EMAIL.sub("[EMAIL]", text)
    text = _NPWP.sub("[NPWP]", text)
    text = _CARD.sub(lambda m: "[KARTU]" if _luhn(m[0]) else m[0], text)
    text = _NIK.sub("[NIK]", text)
    return _PHONE.sub("[TELEPON]", text)


def mask_obj(obj):
    """mask_text on every string inside parsed JSON."""
    if isinstance(obj, str):
        return mask_text(obj)
    if isinstance(obj, list):
        return [mask_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {k: mask_obj(v) for k, v in obj.items()}
    return obj

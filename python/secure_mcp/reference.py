"""A pure-Python implementation of the Rust core's token rules and redaction.

It isn't used to serve requests. It exists for two jobs:
1. differential testing: two independent implementations of the same rules must reach the same
   verdict on every token in a corpus of crafted and randomly corrupted tokens
   (`tests/test_differential.py`), which catches a check that one of them quietly skips;
2. the benchmark that justifies having a Rust core at all (`bench/bench_core.py`).

EdDSA only (the dev authorization server's algorithm); RS256 is covered by the Rust unit tests.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FORBIDDEN_HEADERS = ("jwk", "jku", "x5u", "x5c", "crit")
MAX_TOKEN_BYTES = 8 * 1024


class Rejected(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _b64(part: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part) or len(part) % 4 == 1:
        raise Rejected("malformed")
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        raise Rejected("malformed")
    # canonical encoding only: unused trailing bits must be zero, so one token has one spelling
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != part:
        raise Rejected("malformed")
    return raw


def _obj(raw: bytes) -> dict:
    try:
        v = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise Rejected("malformed")
    if not isinstance(v, dict):
        raise Rejected("malformed")
    return v


def _int(p: dict, name: str):
    v = p.get(name)
    if v is None and name not in p:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not -(2**63) <= v < 2**63:
        raise Rejected("malformed")
    return v


def _str(p: dict, name: str) -> str:
    if name not in p:
        raise Rejected("missing_claim")
    v = p[name]
    if not isinstance(v, str) or not v:
        raise Rejected("malformed")
    return v


class RefVerifier:
    def __init__(self, audience: str, issuer: str, jwks: dict, leeway: int = 30, max_lifetime: int = 900) -> None:
        self.audience, self.issuer, self.leeway, self.max_lifetime = audience, issuer, leeway, max_lifetime
        self.keys = {}
        for k in jwks["keys"]:
            if k.get("kty") == "OKP" and k.get("crv") == "Ed25519":
                self.keys[k["kid"]] = Ed25519PublicKey.from_public_bytes(_b64(k["x"]))

    def verify(self, token: str, now: int) -> dict:
        if len(token.encode()) > MAX_TOKEN_BYTES:
            raise Rejected("malformed")
        parts = token.split(".")
        if len(parts) != 3:
            raise Rejected("malformed")
        header, payload, sig = _obj(_b64(parts[0])), _obj(_b64(parts[1])), _b64(parts[2])
        if any(h in header for h in FORBIDDEN_HEADERS):
            raise Rejected("forbidden_header")
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() not in ("at+jwt", "application/at+jwt"):
            raise Rejected("bad_type")
        alg = header.get("alg")
        if alg not in ("EdDSA", "RS256"):
            raise Rejected("alg_not_allowed")
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise Rejected("malformed")
        if _str(payload, "iss") != self.issuer:
            raise Rejected("unknown_issuer")
        if alg != "EdDSA":  # this issuer only signs with EdDSA
            raise Rejected("alg_not_allowed")
        key = self.keys.get(kid)
        if key is None:
            raise Rejected("unknown_key")
        try:
            if len(sig) != 64:
                raise InvalidSignature
            key.verify(sig, f"{parts[0]}.{parts[1]}".encode())
        except InvalidSignature:
            raise Rejected("bad_signature")
        exp, iat = _int(payload, "exp"), _int(payload, "iat")
        if exp is None or iat is None:
            raise Rejected("missing_claim")
        if now > exp + self.leeway:
            raise Rejected("expired")
        nbf = _int(payload, "nbf")
        if nbf is not None and nbf > now + self.leeway:
            raise Rejected("not_yet_valid")
        if iat > now + self.leeway:
            raise Rejected("issued_in_future")
        if exp - iat > self.max_lifetime:
            raise Rejected("lifetime_too_long")
        if "aud" not in payload:
            raise Rejected("missing_claim")
        aud = payload["aud"]
        if isinstance(aud, str):
            ok = aud == self.audience
        elif isinstance(aud, list):
            ok = self.audience in [a for a in aud if isinstance(a, str)]
        else:
            raise Rejected("malformed")
        if not ok:
            raise Rejected("wrong_audience")
        scope = payload.get("scope", "")
        if not isinstance(scope, str):
            raise Rejected("malformed")
        jti = payload.get("jti")
        if jti is not None and not isinstance(jti, str):
            raise Rejected("malformed")
        return {"iss": self.issuer, "sub": _str(payload, "sub"), "client_id": _str(payload, "client_id"),
                "scopes": scope.split(), "exp": exp, "iat": iat, "jti": jti}


def _luhn(s: str) -> bool:
    ds = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(ds) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def make_redactor(patterns: list[tuple[str, bool, str]]):
    # Python's `re` needs the inline flag at the very start, which is where the patterns put it.
    rules = [(kind, secret, re.compile(p)) for kind, secret, p in patterns]

    def redact(text: str, reveal_pii: bool) -> tuple[str, dict[str, int]]:
        found: dict[str, int] = {}
        for kind, secret, rx in rules:
            if not secret and reveal_pii:
                continue
            n = 0

            def sub(m: re.Match) -> str:
                nonlocal n
                if kind == "card_number" and not _luhn(m.group(0)):
                    return m.group(0)
                n += 1
                return f"[REDACTED:{kind}]"

            text = rx.sub(sub, text)
            if n:
                found[kind] = found.get(kind, 0) + n
        return text, found

    return redact

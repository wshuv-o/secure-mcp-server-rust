"""The Rust core and the Python reference must agree on every token and every redaction."""
import json
import random
import time

import pytest

from secure_mcp import _core
from secure_mcp.authserver import SigningKey, b64u
from secure_mcp.reference import RefVerifier, Rejected, make_redactor

ISS, AUD = "https://auth.test", "https://mcp.test/mcp"
NOW = int(time.time())
KEY = SigningKey.generate()
OTHER = SigningKey(kid=KEY.kid, key=SigningKey.generate().key)


def rust_verdict(v, token):
    try:
        return ("ok", v.verify(token, NOW)["sub"])
    except _core.TokenRejected as e:
        return ("rejected", e.args[0])


def ref_verdict(v, token):
    try:
        return ("ok", v.verify(token, NOW)["sub"])
    except Rejected as e:
        return ("rejected", e.code)


def base(**over):
    c = {"iss": ISS, "aud": AUD, "sub": "alice", "client_id": "c", "scope": "a b", "iat": NOW - 5, "exp": NOW + 295}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def crafted():
    yield KEY.sign(base())
    yield KEY.sign(base(aud=["x", AUD]))
    yield KEY.sign(base(aud=["x"]))
    yield KEY.sign(base(aud=7))
    for claim in ("aud", "sub", "client_id", "exp", "iat", "iss"):
        yield KEY.sign(base(**{claim: None}))
    yield KEY.sign(base(exp=NOW - 31))
    yield KEY.sign(base(exp=NOW - 30))
    yield KEY.sign(base(nbf=NOW + 31))
    yield KEY.sign(base(iat=NOW + 31))
    yield KEY.sign(base(exp=NOW + 5000))
    yield KEY.sign(base(exp=float(NOW + 100)))
    yield KEY.sign(base(exp=True))
    yield KEY.sign(base(scope=["a"]))
    yield KEY.sign(base(jti=5))
    yield KEY.sign(base(sub=""))
    yield KEY.sign(base(iss="https://evil"))
    yield KEY.sign(base(), header={"typ": "JWT"})
    yield KEY.sign(base(), header={"typ": "AT+JWT"})
    yield KEY.sign(base(), header={"alg": "RS256"})
    yield KEY.sign(base(), header={"alg": "none"})
    yield KEY.sign(base(), header={"kid": "nope"})
    yield KEY.sign(base(), header={"kid": 3})
    for h in ("jwk", "jku", "x5u", "x5c", "crit"):
        yield KEY.sign(base(), header={h: "x"})
    yield OTHER.sign(base())
    yield "a.b"
    yield "a.b.c.d"
    yield "...."
    yield "x" * 9000
    yield f"{b64u(b'[1]')}.{b64u(b'{}')}.AA"
    yield f"{b64u(json.dumps({'alg': 'EdDSA', 'typ': 'at+jwt', 'kid': KEY.kid}).encode())}.not-json.AA"


def corrupted(n=400, seed=7):
    rng = random.Random(seed)
    good = KEY.sign(base())
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/"
    for _ in range(n):
        chars = list(good)
        for _ in range(rng.randint(1, 3)):
            chars[rng.randrange(len(chars))] = rng.choice(alphabet)
        yield "".join(chars)


@pytest.fixture(scope="module")
def verifiers():
    rust = _core.Verifier(AUD)
    rust.add_issuer(ISS, json.dumps({"keys": [KEY.jwk()]}), ["EdDSA"], 30, 900)
    return rust, RefVerifier(AUD, ISS, {"keys": [KEY.jwk()]})


def test_crafted_tokens_agree(verifiers):
    rust, ref = verifiers
    tokens = list(crafted())
    for t in tokens:
        assert rust_verdict(rust, t) == ref_verdict(ref, t), t[:120]
    verdicts = {rust_verdict(rust, t)[1] for t in tokens}
    assert len(verdicts) >= 12, f"the corpus should exercise most rules, got {verdicts}"


def test_corrupted_tokens_agree_and_never_pass(verifiers):
    rust, ref = verifiers
    good_sub = rust_verdict(rust, KEY.sign(base()))
    accepted = 0
    for t in corrupted():
        r = rust_verdict(rust, t)
        assert r == ref_verdict(ref, t), t
        accepted += r == good_sub
    # A corrupted token is only accepted if the corruption cancelled out (e.g. hit a padding bit).
    assert accepted <= 5, accepted


def test_redaction_agrees():
    ref_redact = make_redactor(_core.redaction_patterns())
    samples = [
        "mail ana@example.com, +880 1711 223344, card 4111 1111 1111 1111, order 4111 1111 1111 1112",
        "AKIAIOSFODNN7EXAMPLE ghp_" + "a" * 36 + " sk-ant-" + "b" * 30 + " xoxb-1234567890-abc",
        "Bearer " + "z" * 40 + " and eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlc2ln",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY----- tail",
        "nothing to see here 2026-11-08 12:30:45, ticket 99812",
        "ünïcødé ana@exämple.com +44 7911 123456",
    ]
    for s in samples:
        for reveal in (False, True):
            assert _core.redact(s, reveal) == ref_redact(s, reveal), (s, reveal)

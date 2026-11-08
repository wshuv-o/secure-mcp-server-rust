"""Rust core vs the pure-Python reference, on the work done for every MCP request.

    python bench/bench_core.py

Both sides use the same rules. The Python side already uses a C/Rust-backed library for the
Ed25519 maths (`cryptography`), so this measures what the Rust core really adds: parsing, the
checks, policy evaluation and regex redaction without the interpreter in the loop.
"""
import json
import statistics
import time
import timeit

from secure_mcp import _core
from secure_mcp.authserver import SigningKey
from secure_mcp.backend import SEED
from secure_mcp.reference import RefVerifier, make_redactor
from secure_mcp.server import DEFAULT_POLICY

ISS, AUD = "https://auth.test", "https://mcp.test/mcp"
key = SigningKey.generate()
now = int(time.time())
token = key.sign({"iss": ISS, "aud": AUD, "sub": "alice", "client_id": "c", "scope": "customers:read refunds:write",
                  "iat": now, "exp": now + 300, "jti": "j"})

rust_v = _core.Verifier(AUD)
rust_v.add_issuer(ISS, json.dumps({"keys": [key.jwk()]}), ["EdDSA"])
ref_v = RefVerifier(AUD, ISS, {"keys": [key.jwk()]})

record = json.dumps({"id": "c_0003", **SEED["c_0003"]}) * 4  # ~2 KB tool result
ref_redact = make_redactor(_core.redaction_patterns())
policy = _core.Policy.from_toml(DEFAULT_POLICY.read_text("utf-8"))
args = json.dumps({"customer_id": "c_0001", "amount_cents": 2500, "reason": "late delivery"})


def per_call_us(fn, number=2000, repeat=7):
    return statistics.median(timeit.repeat(fn, number=number, repeat=repeat)) / number * 1e6


rows = [
    ("verify token (EdDSA)", per_call_us(lambda: rust_v.verify(token, now)), per_call_us(lambda: ref_v.verify(token, now))),
    ("redact 2 KB tool result", per_call_us(lambda: _core.redact(record, False), 500),
     per_call_us(lambda: ref_redact(record, False), 500)),
]
policy_us = per_call_us(lambda: policy.authorize("issue_refund", ["customers:read", "refunds:write"], args), 20000)

print("| Step | Rust core | Python reference | Speed-up |")
print("|---|---|---|---|")
for name, r, p in rows:
    print(f"| {name} | {r:.1f} µs | {p:.1f} µs | {p / r:.1f}x |")
print(f"| authorize a tool call (policy) | {policy_us:.1f} µs | n/a | |")

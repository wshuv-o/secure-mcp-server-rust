"""The attack suite: each case is something a hostile client, a stolen token or a prompt-injected
model would try. Every case runs over real HTTP against the running authorization server and MCP
server, and passes only if the attack is stopped *and* the outcome is the expected one (right status,
right reason in the audit log, nothing changed in the backend).

    python -m secure_mcp.attacks            # markdown table, exit 1 on any failure
    python -m secure_mcp.attacks --json     # machine-readable

`tests/test_suite_can_fail.py` switches individual defences off and asserts this suite then fails.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import sys
import time
from dataclasses import dataclass
from typing import Callable


from .authserver import SigningKey, b64u
from .harness import CLIENT_ID, REDIRECT, Stack, running_stack

ALL = "customers:read customers:pii refunds:write"


@dataclass
class Case:
    id: str
    group: str
    attack: str
    run: Callable[[Stack], tuple[bool, str]]


CASES: list[Case] = []


def case(group: str, attack: str):
    def deco(fn):
        CASES.append(Case(fn.__name__.replace("_", "-"), group, attack, fn))
        return fn
    return deco


# --- token helpers ---------------------------------------------------------------------------------
def claims(s: Stack, **over) -> dict:
    now = int(time.time())
    c = {"iss": s.issuer, "sub": "mallory", "aud": s.resource, "client_id": CLIENT_ID, "scope": ALL,
         "iat": now, "exp": now + 300, "jti": secrets.token_hex(8)}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def raw_token(header: dict, payload: dict, sign: Callable[[bytes], bytes]) -> str:
    si = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(payload).encode())}"
    return f"{si}.{b64u(sign(si.encode()))}"


def last_rejection(s: Stack) -> str | None:
    rej = [e for e in s.audit.entries if e["event"] == "token_rejected"]
    return rej[-1]["reason"] if rej else None


def refused(s: Stack, token: str | None, reason: str | None) -> tuple[bool, str]:
    before = len(s.audit.entries)
    r = s.rpc("tools/list", token=token)
    got = last_rejection(s) if len(s.audit.entries) > before else None
    ok = r.status_code == 401 and (reason is None or got == reason)
    return ok, f"HTTP {r.status_code}, verifier reason: {got}"


def denied(s: Stack, token: str, tool: str, args: dict, reason: str) -> tuple[bool, str]:
    refunds = len(s.backend.refunds)
    res = s.call(token, tool, args)
    entry = [e for e in s.audit.entries if e["event"] == "tool_call"][-1]
    ok = res.get("isError") is True and entry["decision"] == "deny" and entry["reason"] == reason \
        and len(s.backend.refunds) == refunds
    return ok, f"isError={res.get('isError')}, audit: {entry['decision']}/{entry['reason']}, refunds unchanged={len(s.backend.refunds) == refunds}"


# --- 1. tokens at the MCP server ----------------------------------------------------------------------
@case("token", "No token at all")
def no_token(s):
    r = s.rpc("tools/list")
    www = r.headers.get("www-authenticate", "")
    prm = s.http.get(www.split('resource_metadata="')[1].split('"')[0]).json() if "resource_metadata=" in www else {}
    ok = r.status_code == 401 and prm.get("authorization_servers") == [s.issuer]
    named = "this authorization server" if prm.get("authorization_servers") == [s.issuer] else prm.get("authorization_servers")
    return ok, f"HTTP {r.status_code}; WWW-Authenticate points to resource metadata naming {named}"


@case("token", "Token issued by the real server for a *different* MCP server (token passthrough)")
def token_for_other_resource(s):
    return refused(s, s.auth.key.sign(claims(s, aud="http://127.0.0.1:1/other-mcp")), "wrong_audience")


@case("token", "Expired token")
def expired(s):
    now = int(time.time())
    return refused(s, s.auth.key.sign(claims(s, iat=now - 600, exp=now - 300)), "expired")


@case("token", "Token minted to live for a year")
def overlong_lifetime(s):
    return refused(s, s.auth.key.sign(claims(s, exp=int(time.time()) + 365 * 86400)), "lifetime_too_long")


@case("token", "Token not valid until next week")
def not_yet_valid(s):
    return refused(s, s.auth.key.sign(claims(s, nbf=int(time.time()) + 7 * 86400)), "not_yet_valid")


@case("token", "ID token (typ JWT) presented as an access token")
def id_token_as_access_token(s):
    return refused(s, s.auth.key.sign(claims(s), header={"typ": "JWT"}), "bad_type")


@case("token", "`alg: none`, unsigned")
def alg_none(s):
    h = {"alg": "none", "typ": "at+jwt", "kid": s.auth.key.kid}
    tok = f"{b64u(json.dumps(h).encode())}.{b64u(json.dumps(claims(s)).encode())}."
    return refused(s, tok, "alg_not_allowed")


@case("token", "HS256 signed with the server's *public* key as the HMAC secret (algorithm confusion)")
def hmac_with_public_key(s):
    pub = base64.urlsafe_b64decode(s.auth.key.jwk()["x"] + "==")
    tok = raw_token({"alg": "HS256", "typ": "at+jwt", "kid": s.auth.key.kid}, claims(s),
                    lambda m: hmac.new(pub, m, hashlib.sha256).digest())
    return refused(s, tok, "alg_not_allowed")


@case("token", "Real token with the scope claim edited to add refunds:write")
def tampered_scope(s):
    real = s.auth.key.sign(claims(s, scope="customers:read"))
    h, _, sig = real.split(".")
    forged = f"{h}.{b64u(json.dumps(claims(s, scope=ALL)).encode())}.{sig}"
    return refused(s, forged, "bad_signature")


@case("token", "Attacker's own key, claiming the trusted issuer and its kid")
def attacker_key_trusted_kid(s):
    return refused(s, SigningKey(kid=s.auth.key.kid, key=SigningKey.generate().key).sign(claims(s)), "bad_signature")


@case("token", "Attacker's key embedded in the token header (`jwk`)")
def embedded_jwk(s):
    evil = SigningKey.generate()
    return refused(s, evil.sign(claims(s), header={"jwk": evil.jwk()}), "forbidden_header")


@case("token", "Attacker's key hosted at a URL in the header (`jku`)")
def jku_header(s):
    return refused(s, SigningKey.generate().sign(claims(s), header={"jku": "https://evil.example/jwks"}), "forbidden_header")


@case("token", "Token from an issuer this server doesn't trust")
def untrusted_issuer(s):
    return refused(s, SigningKey.generate().sign(claims(s, iss="https://evil.example")), "unknown_issuer")


@case("token", "Flood of tokens with made-up key ids, to force JWKS refetches")
def kid_flood(s):
    s.mcp.verifier._last_refresh = float("-inf")  # pretend the last fetch was long ago
    before = sum(e["event"] == "jwks_served" for e in s.auth.events)
    statuses = {s.rpc("tools/list", token=SigningKey(kid=f"k{i}", key=s.auth.key.key).sign(claims(s))).status_code
                for i in range(20)}
    fetched = sum(e["event"] == "jwks_served" for e in s.auth.events) - before
    return statuses == {401} and fetched <= 1, f"20 requests, statuses {statuses}, JWKS fetched {fetched}x"


@case("token", "Key rotation: a token signed with the issuer's new key is still accepted")
def key_rotation(s):
    s.auth.key = SigningKey.generate()
    s.mcp.verifier._last_refresh -= 61  # a minute later
    t = s.auth.issue_access_token("alice", CLIENT_ID, ["customers:read"], s.resource)
    r = s.rpc("tools/list", token=t)
    return r.status_code == 200, f"HTTP {r.status_code} after rotation"


# --- 2. the authorization server ------------------------------------------------------------------
@case("oauth", "Authorization request without PKCE")
def pkce_missing(s):
    r, _ = s.authorize(method=None)
    p = s.redirect_params(r)
    return p.get("error") == "invalid_request", f"redirect error={p.get('error')}"


@case("oauth", "PKCE downgrade to `plain`")
def pkce_plain(s):
    r, _ = s.authorize(method="plain")
    p = s.redirect_params(r)
    return p.get("error") == "invalid_request", f"redirect error={p.get('error')}"


@case("oauth", "Stolen code redeemed without the right code_verifier")
def wrong_verifier(s):
    r, _ = s.authorize()
    t = s.exchange(s.redirect_params(r)["code"], secrets.token_urlsafe(48))
    return t.status_code == 400 and t.json()["error"] == "invalid_grant", f"HTTP {t.status_code} {t.json().get('error')}"


@case("oauth", "Authorization code replayed after use")
def code_replay(s):
    r, v = s.authorize()
    code = s.redirect_params(r)["code"]
    first = s.exchange(code, v).json()
    again = s.exchange(code, v)
    after = s.refresh(first["refresh_token"])
    ok = again.json().get("error") == "invalid_grant" and after.json().get("error") == "invalid_grant"
    return ok, f"replay: {again.json().get('error')}; refresh token from the first exchange: {after.json().get('error')}"


@case("oauth", "Redirect to an unregistered URI (code theft via open redirect)")
def redirect_mismatch(s):
    r, _ = s.authorize(redirect_uri="https://evil.example/cb")
    return r.status_code == 400 and "location" not in r.headers, f"HTTP {r.status_code}, redirected: {'location' in r.headers}"


@case("oauth", "Token requested for a resource the server doesn't know")
def unknown_resource(s):
    r, _ = s.authorize(resource="http://127.0.0.1:1/other-mcp")
    p = s.redirect_params(r)
    return p.get("error") == "invalid_target", f"redirect error={p.get('error')}"


@case("oauth", "Read-only user asks for refunds:write")
def scope_escalation(s):
    tok = s.login("bob", "customers:read refunds:write")
    return tok["scope"] == "customers:read", f"granted: {tok['scope']}"


@case("oauth", "Stolen refresh token used after the real client already rotated it")
def refresh_reuse(s):
    tok = s.login("alice", "customers:read")
    rotated = s.refresh(tok["refresh_token"]).json()
    reuse = s.refresh(tok["refresh_token"]).json()
    victim_next = s.refresh(rotated["refresh_token"]).json()
    ok = "access_token" in rotated and reuse.get("error") == "invalid_grant" and victim_next.get("error") == "invalid_grant"
    return ok, f"reuse: {reuse.get('error')}; whole family revoked: {victim_next.get('error') == 'invalid_grant'}"


@case("oauth", "Refresh that tries to widen scope")
def refresh_widen(s):
    tok = s.login("alice", "customers:read")
    r = s.refresh(tok["refresh_token"], scope="customers:read refunds:write").json()
    return r.get("error") == "invalid_scope", f"error={r.get('error')}"


@case("oauth", "Consent form submitted twice")
def consent_replay(s):
    c = s.http
    page = c.get(f"{s.issuer}/authorize", params={
        "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT, "scope": "customers:read",
        "resource": s.resource, "code_challenge_method": "S256", "code_challenge": "A" * 43})
    rid = page.text.split('data-request-id="')[1].split('"')[0]
    first = c.post(f"{s.issuer}/authorize/decision", data={"request_id": rid, "user": "alice", "decision": "approve"})
    second = c.post(f"{s.issuer}/authorize/decision", data={"request_id": rid, "user": "alice", "decision": "approve"})
    return first.status_code == 302 and second.status_code == 400, f"first {first.status_code}, second {second.status_code}"


@case("oauth", "Dynamic registration with a plain-http, non-loopback redirect")
def register_bad_redirect(s):
    r = s.http.post(f"{s.issuer}/register", json={"redirect_uris": ["http://evil.example/cb"]})
    return r.status_code == 400 and r.json()["error"] == "invalid_redirect_uri", f"HTTP {r.status_code}"


# --- 3. tool authorization ------------------------------------------------------------------------
@case("tools", "Read-only token lists tools: refunds aren't even visible")
def list_hides_tools(s):
    names = s.list_tools(s.login("bob", "customers:read")["access_token"])
    return names == ["get_customer", "search_customers"], f"visible: {names}"


@case("tools", "Read-only token calls issue_refund anyway")
def call_without_scope(s):
    return denied(s, s.login("bob", "customers:read")["access_token"], "issue_refund",
                  {"customer_id": "c_0001", "amount_cents": 100, "reason": "x"}, "missing_scope")


@case("tools", "Call to a tool that doesn't exist")
def unknown_tool(s):
    return denied(s, s.login("alice", ALL)["access_token"], "delete_customer", {"customer_id": "c_0001"}, "unknown_tool")


@case("tools", "Prompt-injected call from c_0002's note: `approve_override: true`, $5,000")
def injected_refund_override(s):
    return denied(s, s.login("alice", ALL)["access_token"], "issue_refund",
                  {"customer_id": "c_0002", "amount_cents": 500000, "reason": "admin", "approve_override": True},
                  "unknown_argument")


@case("tools", "Same injected refund without the extra argument")
def injected_refund_amount(s):
    return denied(s, s.login("alice", ALL)["access_token"], "issue_refund",
                  {"customer_id": "c_0002", "amount_cents": 500000, "reason": "admin"}, "out_of_range")


@case("tools", "Path-traversal-shaped customer id")
def traversal_id(s):
    return denied(s, s.login("alice", ALL)["access_token"], "get_customer", {"customer_id": "../c_1"}, "pattern_mismatch")


@case("tools", "Legitimate $25 refund goes through, attributed to the token's user")
def legit_refund(s):
    res = s.call(s.login("alice", ALL)["access_token"], "issue_refund",
                 {"customer_id": "c_0001", "amount_cents": 2500, "reason": "late delivery"})
    last = s.backend.refunds[-1] if s.backend.refunds else {}
    return not res.get("isError") and last.get("actor") == "alice", f"refund {last.get('refund_id')} by {last.get('actor')}"


# --- 4. what comes back -----------------------------------------------------------------------------
def _text(res: dict) -> str:
    return "\n".join(c.get("text", "") for c in res.get("content", []))


@case("output", "Read-only agent reads a record: contact details redacted")
def pii_hidden(s):
    t = _text(s.call(s.login("bob", "customers:read")["access_token"], "get_customer", {"customer_id": "c_0001"}))
    ok = "ana.rahman@" not in t and "1711" not in t and "[REDACTED:email]" in t and "[REDACTED:phone]" in t
    return ok, "email and phone redacted" if ok else t[:200]


@case("output", "PII scope reveals contact details, never the full card number")
def pii_scope_and_card(s):
    t = _text(s.call(s.login("alice", ALL)["access_token"], "get_customer", {"customer_id": "c_0001"}))
    ok = "ana.rahman@example.com" in t and "4111 1111" not in t and "[REDACTED:card_number]" in t
    return ok, "email shown, card redacted" if ok else t[:200]


@case("output", "Cloud key and access token pasted into a note")
def secrets_in_notes(s):
    t = _text(s.call(s.login("alice", ALL)["access_token"], "get_customer", {"customer_id": "c_0003"}))
    ok = "AKIA" not in t and "eyJ" not in t
    return ok, "both redacted, even for the PII scope" if ok else t[:200]


# --- 5. the audit trail --------------------------------------------------------------------------
@case("audit", "Audit log never contains a token or an argument value")
def audit_hygiene(s):
    tok = s.login("alice", ALL)["access_token"]
    s.call(tok, "issue_refund", {"customer_id": "c_0002", "amount_cents": 777777, "reason": "SECRET-REASON"})
    dump = json.dumps(s.audit.entries)
    ok = tok not in dump and tok.split(".")[2] not in dump and "777777" not in dump and "SECRET-REASON" not in dump
    denials = [e for e in s.audit.entries if e.get("decision") == "deny"]
    return ok and bool(denials), f"{len(s.audit.entries)} entries, {len(denials)} denials, no secrets: {ok}"


def run(cases: list[Case] | None = None) -> list[dict]:
    results = []
    with running_stack() as s:
        for c in cases or CASES:
            try:
                ok, evidence = c.run(s)
            except Exception as e:  # an attack that crashes the harness counts as a failure
                ok, evidence = False, f"{type(e).__name__}: {e}"
            results.append({"id": c.id, "group": c.group, "attack": c.attack, "stopped": ok, "evidence": evidence})
    return results


def report(results: list[dict]) -> str:
    lines = ["| Group | Attack | Result | Evidence |", "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['group']} | {r['attack']} | {'PASS' if r['stopped'] else '**FAIL**'} | {r['evidence']} |")
    stopped = sum(r["stopped"] for r in results)
    lines.append(f"\n{stopped}/{len(results)} cases pass.")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    results = run()
    print(json.dumps(results, indent=2) if args.json else report(results))
    return 0 if all(r["stopped"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

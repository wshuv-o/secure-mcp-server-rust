"""An attack suite that can't fail proves nothing. Switch off one defence at a time and check
that the cases guarding it now fail, and only plausible ones."""
import types

import pytest

from secure_mcp import _core, authserver, server
from secure_mcp.attacks import run


def failing(monkeypatch_fn, monkeypatch) -> set[str]:
    monkeypatch_fn(monkeypatch)
    return {r["id"] for r in run() if not r["stopped"]}


def no_token_checks(mp):
    """Verifier that decodes the payload and believes it: signature, audience, lifetime all skipped."""
    import base64
    import json

    def believe(self, token):
        p = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        return {"iss": p.get("iss"), "sub": p.get("sub", "?"), "client_id": p.get("client_id", "?"),
                "scopes": p.get("scope", "").split(), "exp": p.get("exp", 0), "iat": p.get("iat", 0), "jti": None}

    mp.setattr(server.CoreTokenVerifier, "_check", believe)


def no_tool_policy(mp):
    class AllowAll:
        def __init__(self, real):
            self.real = real

        def authorize(self, *a):
            return True, "allowed", ""

        def visible_tools(self, scopes):
            return self.real.tool_names()

        def __getattr__(self, name):
            return getattr(self.real, name)

    shim = types.SimpleNamespace(**{k: getattr(_core, k) for k in dir(_core) if not k.startswith("__")})
    shim.Policy = types.SimpleNamespace(from_toml=lambda text: AllowAll(_core.Policy.from_toml(text)))
    mp.setattr(server, "_core", shim)


def no_redaction(mp):
    mp.setattr(server, "_walk_redact", lambda value, reveal, found: value)


def no_pkce(mp):
    mp.setattr(authserver.AuthServer, "_pkce_ok", staticmethod(lambda verifier, challenge: True))


def no_theft_detection(mp):
    mp.setattr(authserver.AuthServer, "_revoke_family", lambda self, family, why: None)


@pytest.mark.parametrize("sabotage, must_fail", [
    (no_token_checks, {"token-for-other-resource", "expired", "alg-none", "hmac-with-public-key", "tampered-scope",
                       "attacker-key-trusted-kid", "embedded-jwk", "untrusted-issuer"}),
    (no_tool_policy, {"list-hides-tools", "call-without-scope", "injected-refund-override",
                      "injected-refund-amount", "traversal-id"}),
    (no_redaction, {"pii-hidden", "pii-scope-and-card", "secrets-in-notes"}),
    (no_pkce, {"wrong-verifier"}),
    (no_theft_detection, {"code-replay", "refresh-reuse"}),
], ids=lambda x: x.__name__ if callable(x) else "")
def test_suite_catches_missing_defence(sabotage, must_fail, monkeypatch):
    failed = failing(sabotage, monkeypatch)
    assert must_fail <= failed, f"suite did not notice: {sorted(must_fail - failed)}"

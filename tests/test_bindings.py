"""The Python surface of the Rust core, and the server's fail-closed startup checks."""
import json

import pytest

from secure_mcp import _core
from secure_mcp.server import DEFAULT_POLICY, build_server


async def _no_keys() -> str:
    return json.dumps({"keys": []})


def test_bad_policy_refuses_to_load():
    with pytest.raises(ValueError, match="anchored"):
        _core.Policy.from_toml('[tools.t]\nscopes=["a"]\nargs.x={type="string",max_len=3,pattern="abc"}')


def test_bad_jwks_and_algorithms_are_refused():
    v = _core.Verifier("https://mcp.test")
    with pytest.raises(ValueError, match="unsupported algorithm"):
        v.add_issuer("https://a", '{"keys": []}', ["HS256"])
    with pytest.raises(ValueError, match="not JSON"):
        v.add_issuer("https://a", "nope", ["EdDSA"])


def test_rejection_carries_a_code():
    v = _core.Verifier("https://mcp.test")
    v.add_issuer("https://a", '{"keys": []}', ["EdDSA"])
    with pytest.raises(_core.TokenRejected) as e:
        v.verify("x.y", 0)
    assert e.value.args[0] == "malformed"


def test_authorize_with_invalid_json_is_denied():
    p = _core.Policy.from_toml(DEFAULT_POLICY.read_text("utf-8"))
    assert p.authorize("search_customers", ["customers:read"], "{not json") == (False, "bad_arguments", "")
    assert p.pii_scope == "customers:pii"


def test_server_refuses_to_start_when_a_tool_has_no_policy():
    policy = DEFAULT_POLICY.read_text("utf-8").split("[tools.issue_refund]")[0]
    with pytest.raises(RuntimeError, match="no policy for \\['issue_refund'\\]"):
        build_server(resource_url="http://127.0.0.1:1/mcp", issuer="http://127.0.0.1:2", fetch_jwks=_no_keys,
                     policy_text=policy)

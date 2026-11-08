"""Run the authorization server and the MCP server on local ports, and drive them like a real client.

Used by the attack suite and the tests. Everything goes over real HTTP, through the same
middleware a production deployment would use.
"""
from __future__ import annotations

import json
import re
import secrets
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator
from urllib.parse import parse_qs, urlsplit

import httpx
import uvicorn

from .authserver import AuthServer, Client, pkce_challenge
from .backend import Backend
from .server import AuditLog, GuardedServer, build_server

USERS = {
    "alice": {"customers:read", "customers:pii", "refunds:write"},  # support lead
    "bob": {"customers:read"},                                       # read-only support agent
}
CLIENT_ID = "support-console"
REDIRECT = "http://127.0.0.1:53682/callback"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "MCP-Protocol-Version": "2025-06-18"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Server(uvicorn.Server):
    def install_signal_handlers(self) -> None:  # running in a thread
        pass


@contextmanager
def _serve(app, port: int) -> Iterator[None]:
    server = _Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.time() + 10
    while not server.started:
        if time.time() > deadline or not t.is_alive():
            raise RuntimeError(f"server on port {port} did not start")
        time.sleep(0.02)
    try:
        yield
    finally:
        server.should_exit = True
        t.join(timeout=5)


@dataclass
class Stack:
    auth: AuthServer
    mcp: GuardedServer
    audit: AuditLog
    backend: Backend
    issuer: str
    resource: str
    http: httpx.Client  # one client for the whole run: creating one per request costs ~0.3 s on Windows

    # --- OAuth client side ---------------------------------------------------------------------
    def authorize(self, *, user: str = "alice", scope: str = "customers:read", client_id: str = CLIENT_ID,
                  redirect_uri: str = REDIRECT, resource: str | None = None, verifier: str | None = None,
                  method: str | None = "S256", challenge: str | None = None,
                  decision: str = "approve") -> tuple[httpx.Response, str]:
        """Runs the browser leg. Returns the final response and the PKCE verifier used."""
        verifier = verifier or secrets.token_urlsafe(48)
        params = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
                  "scope": scope, "state": "st-" + secrets.token_hex(4), "resource": resource or self.resource}
        if method is not None:
            params["code_challenge_method"] = method
            params["code_challenge"] = challenge if challenge is not None else (
                verifier if method == "plain" else pkce_challenge(verifier))
        r = self.http.get(f"{self.issuer}/authorize", params=params)
        m = re.search(r'data-request-id="([^"]+)"', r.text)
        if r.status_code != 200 or not m:
            return r, verifier
        r = self.http.post(f"{self.issuer}/authorize/decision",
                           data={"request_id": m.group(1), "user": user, "decision": decision})
        return r, verifier

    @staticmethod
    def redirect_params(r: httpx.Response) -> dict[str, str]:
        loc = r.headers.get("location", "")
        return {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}

    def exchange(self, code: str, verifier: str, *, client_id: str = CLIENT_ID, redirect_uri: str = REDIRECT,
                 **extra: str) -> httpx.Response:
        return self.http.post(f"{self.issuer}/token", data={
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "client_id": client_id, "redirect_uri": redirect_uri, **extra})

    def refresh(self, refresh_token: str, *, client_id: str = CLIENT_ID, **extra: str) -> httpx.Response:
        return self.http.post(f"{self.issuer}/token", data={
            "grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id, **extra})

    def login(self, user: str = "alice", scope: str = "customers:read") -> dict:
        r, verifier = self.authorize(user=user, scope=scope)
        tokens = self.exchange(self.redirect_params(r)["code"], verifier)
        tokens.raise_for_status()
        return tokens.json()

    # --- MCP client side -----------------------------------------------------------------------
    def rpc(self, method: str, params: dict | None = None, token: str | None = None) -> httpx.Response:
        headers = dict(MCP_HEADERS)
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return self.http.post(self.resource, headers=headers, content=json.dumps(body))

    def list_tools(self, token: str) -> list[str]:
        r = self.rpc("tools/list", token=token)
        r.raise_for_status()
        return sorted(t["name"] for t in r.json()["result"]["tools"])

    def call(self, token: str, tool: str, args: dict[str, Any]) -> dict:
        r = self.rpc("tools/call", {"name": tool, "arguments": args}, token=token)
        r.raise_for_status()
        return r.json()["result"]


@contextmanager
def running_stack(**auth_overrides: Any) -> Iterator[Stack]:
    as_port, rs_port = _free_port(), _free_port()
    issuer = f"http://127.0.0.1:{as_port}"
    resource = f"http://127.0.0.1:{rs_port}/mcp"
    auth = AuthServer(issuer=issuer, resources={resource}, users=USERS,
                      clients={CLIENT_ID: Client(CLIENT_ID, [REDIRECT], set().union(*USERS.values()), "Support console")},
                      **auth_overrides)

    async def fetch_jwks() -> str:
        async with httpx.AsyncClient(timeout=5) as c:
            return (await c.get(f"{issuer}/jwks")).text

    audit, backend = AuditLog(), Backend()
    mcp = build_server(resource_url=resource, issuer=issuer, fetch_jwks=fetch_jwks, audit=audit, backend=backend)
    with _serve(auth.app(), as_port), _serve(mcp.streamable_http_app(stateless_http=True, json_response=True), rs_port):
        with httpx.Client(timeout=10, follow_redirects=False) as http:
            yield Stack(auth, mcp, audit, backend, issuer, resource, http)


if __name__ == "__main__":  # quick smoke run
    with running_stack() as s:
        t = s.login("alice", "customers:read customers:pii refunds:write")
        print(s.list_tools(t["access_token"]))
        print(json.dumps(s.call(t["access_token"], "get_customer", {"customer_id": "c_0003"}), indent=1)[:800])

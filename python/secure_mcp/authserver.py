"""A small OAuth 2.1 authorization server for development and for the attack suite.

In production you'd point the MCP server at your identity provider (Keycloak, Auth0, Entra ID,
Okta) instead; the resource server only needs the issuer URL and its JWKS. This one exists so the
whole flow can be exercised end to end, and so its rules are visible:

- authorization code flow only, and PKCE with S256 is required (no `plain`, no implicit, no password grant)
- the client must name the `resource` (RFC 8707) it wants a token for; the token's `aud` is that
  resource and nothing else, so a token for one MCP server is useless at another
- redirect URIs match exactly; an unknown client or redirect URI gets an error page, never a redirect
- codes are single use and live 60 s; replaying a code revokes every token issued from it
- refresh tokens rotate on use; presenting an already-used one revokes the whole family (theft detection)
- granted scope = what was asked ∩ what the client may ask for ∩ what the user is entitled to
- codes and refresh tokens are stored hashed
- dynamic client registration (RFC 7591) for public clients, with loopback or https redirects only

The login step is a dev stand-in: pick a user and approve. The pending request id is random and
single use, so the approval form can't be replayed or forged from another site without it.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlencode, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")  # base64url(sha256) without padding


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def pkce_challenge(verifier: str) -> str:
    return b64u(hashlib.sha256(verifier.encode()).digest())


@dataclass
class SigningKey:
    kid: str
    key: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(kid=uuid.uuid4().hex[:12], key=Ed25519PrivateKey.generate())

    def jwk(self) -> dict:
        raw = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {"kty": "OKP", "crv": "Ed25519", "kid": self.kid, "alg": "EdDSA", "use": "sig", "x": b64u(raw)}

    def sign(self, payload: dict, header: dict | None = None) -> str:
        h = {"alg": "EdDSA", "typ": "at+jwt", "kid": self.kid, **(header or {})}
        signing_input = f"{b64u(json.dumps(h, separators=(',', ':')).encode())}.{b64u(json.dumps(payload, separators=(',', ':')).encode())}"
        return f"{signing_input}.{b64u(self.key.sign(signing_input.encode()))}"


@dataclass
class Client:
    client_id: str
    redirect_uris: list[str]
    allowed_scopes: set[str]
    name: str = ""


@dataclass
class _Code:
    client_id: str
    redirect_uri: str
    challenge: str
    scope: list[str]
    resource: str
    sub: str
    expires: float
    family: str
    used: bool = False


@dataclass
class _Refresh:
    client_id: str
    scope: list[str]
    resource: str
    sub: str
    expires: float
    family: str
    used: bool = False


def _loopback_or_https(uri: str) -> bool:
    try:
        u = urlsplit(uri)
    except ValueError:
        return False
    if u.fragment or not u.hostname:
        return False
    if u.scheme == "https":
        return True
    # RFC 8252 §7.3: native apps listen on a loopback port chosen at runtime
    return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")


@dataclass
class AuthServer:
    issuer: str
    resources: set[str]
    users: dict[str, set[str]]
    clients: dict[str, Client] = field(default_factory=dict)
    scopes: set[str] = field(default_factory=set)
    key: SigningKey = field(default_factory=SigningKey.generate)
    code_ttl: int = 60
    access_ttl: int = 300
    refresh_ttl: int = 86_400
    clock: Callable[[], float] = time.time

    def __post_init__(self) -> None:
        self.scopes = self.scopes or set().union(*self.users.values())
        self._pending: dict[str, tuple[float, dict]] = {}
        self._codes: dict[str, _Code] = {}
        self._refresh: dict[str, _Refresh] = {}
        self._revoked_families: set[str] = set()
        self.events: list[dict] = []  # what the attack suite inspects

    # --- helpers -------------------------------------------------------------------------------
    def _event(self, kind: str, **kw) -> None:
        self.events.append({"event": kind, **kw})

    def metadata(self) -> dict:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "registration_endpoint": f"{self.issuer}/register",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": sorted(self.scopes),
            "authorization_response_iss_parameter_supported": True,
        }

    def jwks(self) -> dict:
        return {"keys": [self.key.jwk()]}

    def issue_access_token(self, sub: str, client_id: str, scope: list[str], resource: str) -> str:
        now = int(self.clock())
        return self.key.sign({
            "iss": self.issuer, "sub": sub, "aud": resource, "client_id": client_id,
            "scope": " ".join(sorted(scope)), "iat": now, "exp": now + self.access_ttl, "jti": uuid.uuid4().hex,
        })

    def _tokens(self, sub: str, client_id: str, scope: list[str], resource: str, family: str) -> JSONResponse:
        refresh = secrets.token_urlsafe(32)
        self._refresh[_hash(refresh)] = _Refresh(client_id, scope, resource, sub, self.clock() + self.refresh_ttl, family)
        body = {
            "access_token": self.issue_access_token(sub, client_id, scope, resource),
            "token_type": "Bearer", "expires_in": self.access_ttl,
            "refresh_token": refresh, "scope": " ".join(sorted(scope)),
        }
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    @staticmethod
    def _pkce_ok(verifier: str, challenge: str) -> bool:
        return bool(VERIFIER_RE.match(verifier)) and secrets.compare_digest(pkce_challenge(verifier), challenge)

    def _revoke_family(self, family: str, why: str) -> None:
        self._revoked_families.add(family)
        self._event("family_revoked", family=family, reason=why)

    @staticmethod
    def _token_error(error: str, description: str) -> JSONResponse:
        return JSONResponse({"error": error, "error_description": description}, status_code=400,
                            headers={"Cache-Control": "no-store"})

    @staticmethod
    def _error_page(message: str) -> HTMLResponse:
        return HTMLResponse(f"<h1>Authorization error</h1><p>{html.escape(message)}</p>", status_code=400)

    def _redirect(self, redirect_uri: str, **params: str) -> RedirectResponse:
        params = {k: v for k, v in params.items() if v}
        params["iss"] = self.issuer  # RFC 9207: lets the client detect mix-up attacks
        sep = "&" if urlsplit(redirect_uri).query else "?"
        return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

    # --- endpoints -----------------------------------------------------------------------------
    async def well_known(self, request: Request) -> Response:
        return JSONResponse(self.metadata())

    async def jwks_endpoint(self, request: Request) -> Response:
        self._event("jwks_served")
        return JSONResponse(self.jwks(), headers={"Cache-Control": "max-age=300"})

    async def register(self, request: Request) -> Response:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        uris = body.get("redirect_uris") if isinstance(body, dict) else None
        if not isinstance(uris, list) or not uris or len(uris) > 5 or not all(isinstance(u, str) for u in uris):
            return JSONResponse({"error": "invalid_redirect_uri", "error_description": "1-5 redirect_uris required"}, status_code=400)
        if not all(_loopback_or_https(u) for u in uris):
            return JSONResponse({"error": "invalid_redirect_uri", "error_description": "redirect URIs must be https or loopback"}, status_code=400)
        if body.get("token_endpoint_auth_method", "none") != "none":
            return JSONResponse({"error": "invalid_client_metadata", "error_description": "only public clients (PKCE) are supported"}, status_code=400)
        client = Client(client_id=f"dyn_{secrets.token_urlsafe(12)}", redirect_uris=list(uris),
                        allowed_scopes=set(self.scopes), name=str(body.get("client_name", ""))[:100])
        self.clients[client.client_id] = client
        self._event("client_registered", client_id=client.client_id)
        return JSONResponse({
            "client_id": client.client_id, "client_id_issued_at": int(self.clock()),
            "redirect_uris": client.redirect_uris, "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
        }, status_code=201)

    async def authorize(self, request: Request) -> Response:
        q = request.query_params
        client = self.clients.get(q.get("client_id", ""))
        if client is None:
            return self._error_page("unknown client")
        redirect_uri = q.get("redirect_uri", "")
        if redirect_uri not in client.redirect_uris:
            # Never redirect to a URI we can't vouch for: that would be an open redirect leaking the code.
            return self._error_page("redirect_uri is not registered for this client")
        state = q.get("state", "")
        if q.get("response_type") != "code":
            return self._redirect(redirect_uri, error="unsupported_response_type", state=state)
        challenge, method = q.get("code_challenge", ""), q.get("code_challenge_method", "")
        if not challenge or method != "S256" or not CHALLENGE_RE.match(challenge):
            return self._redirect(redirect_uri, error="invalid_request",
                                  error_description="PKCE with code_challenge_method=S256 is required", state=state)
        resource = q.get("resource", "")
        if resource not in self.resources:
            return self._redirect(redirect_uri, error="invalid_target", error_description="unknown resource", state=state)
        requested = q.get("scope", "").split()
        if not requested or not set(requested) <= self.scopes:
            return self._redirect(redirect_uri, error="invalid_scope", state=state)
        request_id = secrets.token_urlsafe(24)
        self._pending[request_id] = (self.clock() + 600, {
            "client_id": client.client_id, "redirect_uri": redirect_uri, "state": state,
            "challenge": challenge, "resource": resource, "scope": requested,
        })
        users = "".join(f'<option value="{html.escape(u)}">{html.escape(u)}</option>' for u in sorted(self.users))
        page = f"""<!doctype html><title>Sign in</title>
<h1>{html.escape(client.name or client.client_id)} wants access</h1>
<p>Resource: <code>{html.escape(resource)}</code><br>Scopes: <code>{html.escape(' '.join(requested))}</code></p>
<form method="post" action="/authorize/decision">
<input type="hidden" name="request_id" value="{request_id}" data-request-id="{request_id}">
<label>Dev user <select name="user">{users}</select></label>
<button name="decision" value="approve">Approve</button> <button name="decision" value="deny">Deny</button>
</form>"""
        return HTMLResponse(page, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                                           "Content-Security-Policy": "frame-ancestors 'none'"})

    async def decision(self, request: Request) -> Response:
        form = await request.form()
        entry = self._pending.pop(str(form.get("request_id", "")), None)
        if entry is None or entry[0] < self.clock():
            return self._error_page("this sign-in request is unknown, used or expired")
        p = entry[1]
        if form.get("decision") != "approve":
            return self._redirect(p["redirect_uri"], error="access_denied", state=p["state"])
        user = str(form.get("user", ""))
        if user not in self.users:
            return self._error_page("unknown user")
        client = self.clients[p["client_id"]]
        granted = sorted(set(p["scope"]) & client.allowed_scopes & self.users[user])
        if not granted:
            return self._redirect(p["redirect_uri"], error="access_denied",
                                  error_description="user has none of the requested scopes", state=p["state"])
        code = secrets.token_urlsafe(32)
        self._codes[_hash(code)] = _Code(p["client_id"], p["redirect_uri"], p["challenge"], granted,
                                         p["resource"], user, self.clock() + self.code_ttl, family=uuid.uuid4().hex)
        self._event("code_issued", sub=user, client_id=p["client_id"], scope=granted, requested=p["scope"])
        return self._redirect(p["redirect_uri"], code=code, state=p["state"])

    async def token(self, request: Request) -> Response:
        form = await request.form()
        grant = form.get("grant_type")
        if grant == "authorization_code":
            return self._code_grant(form)
        if grant == "refresh_token":
            return self._refresh_grant(form)
        return self._token_error("unsupported_grant_type", "use authorization_code or refresh_token")

    def _code_grant(self, form) -> Response:
        code = self._codes.get(_hash(str(form.get("code", ""))))
        if code is None:
            return self._token_error("invalid_grant", "unknown code")
        if code.used:
            # OAuth 2.1 §4.1.3: a replayed code means it leaked; revoke what it produced.
            self._revoke_family(code.family, "authorization code replayed")
            return self._token_error("invalid_grant", "code already used")
        code.used = True  # burn it on first presentation, whatever happens next
        if code.expires < self.clock():
            return self._token_error("invalid_grant", "code expired")
        if form.get("client_id") != code.client_id or form.get("redirect_uri") != code.redirect_uri:
            return self._token_error("invalid_grant", "client_id or redirect_uri does not match")
        if not self._pkce_ok(str(form.get("code_verifier", "")), code.challenge):
            return self._token_error("invalid_grant", "PKCE verification failed")
        if form.get("resource") not in (None, code.resource):
            return self._token_error("invalid_target", "resource differs from the one authorized")
        self._event("tokens_issued", sub=code.sub, client_id=code.client_id, family=code.family)
        return self._tokens(code.sub, code.client_id, code.scope, code.resource, code.family)

    def _refresh_grant(self, form) -> Response:
        rt = self._refresh.get(_hash(str(form.get("refresh_token", ""))))
        if rt is None:
            return self._token_error("invalid_grant", "unknown refresh token")
        if rt.family in self._revoked_families:
            return self._token_error("invalid_grant", "token family revoked")
        if rt.used:
            self._revoke_family(rt.family, "refresh token reused")
            return self._token_error("invalid_grant", "refresh token already used")
        if form.get("client_id") != rt.client_id:
            return self._token_error("invalid_grant", "client_id does not match")
        if rt.expires < self.clock():
            return self._token_error("invalid_grant", "refresh token expired")
        if form.get("resource") not in (None, rt.resource):
            return self._token_error("invalid_target", "resource differs from the one authorized")
        scope = rt.scope
        if form.get("scope"):
            asked = str(form.get("scope")).split()
            if not set(asked) <= set(rt.scope):
                return self._token_error("invalid_scope", "a refresh can narrow scope, never widen it")
            scope = sorted(asked)
        rt.used = True
        return self._tokens(rt.sub, rt.client_id, scope, rt.resource, rt.family)

    def app(self) -> Starlette:
        return Starlette(routes=[
            Route("/.well-known/oauth-authorization-server", self.well_known),
            Route("/jwks", self.jwks_endpoint),
            Route("/register", self.register, methods=["POST"]),
            Route("/authorize", self.authorize),
            Route("/authorize/decision", self.decision, methods=["POST"]),
            Route("/token", self.token, methods=["POST"]),
        ])

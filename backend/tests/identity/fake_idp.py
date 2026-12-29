"""An OpenID Connect provider in the test process that signs real tokens.

Discovery, authorization, token and JWKS endpoints follow OpenID Connect Core 1.0 and
Discovery 1.0. Knobs let a test break exactly one thing at a time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

ISSUER = "https://idp.test"
CLIENT_ID = "fortknoxx-client"
CLIENT_SECRET = "s3cret-of-the-fake-provider-0123456789"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeIdp:
    def __init__(self) -> None:
        self.key = RSAKey.generate_key(2048, {"kid": "k1", "use": "sig"}, private=True)
        self.claims: dict[str, Any] = {
            "sub": "alice", "email": "alice@acme.test", "email_verified": True,
            "name": "Alice", "groups": ["appsec"],
        }  # fmt: skip
        self.override: dict[str, Any] = {}  # claim -> value; None removes it
        self.alg = "RS256"
        self.advertised = ["RS256"]
        self.metadata_override: dict[str, Any] = {}
        self.signing_key: RSAKey | None = None  # a key the provider never published
        self.omit_id_token = False
        self.codes: dict[str, dict[str, str]] = {}
        self.token_requests: list[dict[str, str]] = []
        self.down = False
        self.app = Starlette(routes=[
            Route("/.well-known/openid-configuration", self._discovery),
            Route("/jwks", self._jwks),
            Route("/token", self._token, methods=["POST"]),
        ])  # fmt: skip

    async def _discovery(self, request: Request) -> JSONResponse:
        if self.down:
            return JSONResponse({"error": "down"}, status_code=503)
        return JSONResponse({
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": self.advertised,
            **self.metadata_override,
        })  # fmt: skip

    async def _jwks(self, request: Request) -> JSONResponse:
        return JSONResponse({"keys": [self.key.as_dict(private=False)]})

    def authorize(self, url: str) -> str:
        """The browser's visit to the provider: returns the callback URL it is sent back to."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert url.startswith(f"{ISSUER}/authorize?"), url
        assert query["response_type"] == "code" and query["client_id"] == CLIENT_ID
        assert query["code_challenge_method"] == "S256" and "openid" in query["scope"].split()
        code = secrets.token_urlsafe(16)
        self.codes[code] = query
        return f"{query['redirect_uri']}?{urlencode({'code': code, 'state': query['state']})}"

    def _refuse(self, error: str) -> JSONResponse:
        return JSONResponse({"error": error}, status_code=400)

    async def _token(self, request: Request) -> JSONResponse:
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        self.token_requests.append(form)
        basic = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        if request.headers.get("authorization") != f"Basic {basic}":
            return self._refuse("invalid_client")
        asked = self.codes.pop(form.get("code", ""), None)  # a code works once
        if asked is None or form.get("redirect_uri") != asked["redirect_uri"]:
            return self._refuse("invalid_grant")
        challenge = _b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
        if challenge != asked["code_challenge"]:
            return self._refuse("invalid_grant")
        body = {"access_token": secrets.token_urlsafe(16), "token_type": "Bearer", "expires_in": 300}
        if not self.omit_id_token:
            body["id_token"] = self.id_token(asked.get("nonce"))
        return JSONResponse(body)

    def id_token(self, nonce: str | None) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": nonce,
                  **self.claims, **self.override}  # fmt: skip
        claims = {k: v for k, v in claims.items() if v is not None}
        if self.alg in ("none", "HS256"):
            head = _b64(json.dumps({"alg": self.alg, "kid": "k1"}).encode())
            signed = f"{head}.{_b64(json.dumps(claims).encode())}"
            if self.alg == "none":
                return f"{signed}."
            mac = hmac.new(CLIENT_SECRET.encode(), signed.encode(), hashlib.sha256).digest()
            return f"{signed}.{_b64(mac)}"
        return jwt.encode({"alg": self.alg, "kid": "k1"}, claims, self.signing_key or self.key)

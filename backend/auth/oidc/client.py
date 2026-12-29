"""The only place that imports Authlib, plus the checks Authlib 1.9 leaves to us."""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.base_client import MismatchingStateError, OAuthError
from authlib.integrations.starlette_client import OAuth
from joserfc.errors import JoseError
from starlette.requests import Request
from starlette.responses import RedirectResponse

from .claims import Refused
from .config import OidcSettings, is_https_or_loopback

logger = logging.getLogger(__name__)

# joserfc accepts "none" when the provider lists it, and HS* keyed by public material.
_SAFE_ALGORITHMS = frozenset(f"{f}{n}" for f in ("RS", "PS", "ES") for n in (256, 384, 512)) | {"EdDSA"}
# Authlib passes the whole discovery document to its HTTP client as arguments, so a
# "verify": false in it would switch TLS checking off.
_METADATA = frozenset({
    "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
    "id_token_signing_alg_values_supported", "_loaded_at", "jwks",
})  # fmt: skip
_STATUS_SECONDS = 60


class ProviderUnavailable(RuntimeError):
    """The provider cannot be reached, or describes itself in a way that cannot be trusted."""


class OidcClient:
    def __init__(
        self, settings: OidcSettings, cache: Any, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.settings = settings
        extra = {"transport": transport} if transport else {}
        oauth = OAuth(cache=cache)
        oauth.register(
            "idp", client_id=settings.client_id, client_secret=settings.client_secret,
            server_metadata_url=f"{settings.issuer.rstrip('/')}/.well-known/openid-configuration",
            client_kwargs={"scope": settings.scopes, "code_challenge_method": "S256", "timeout": 10, **extra},
        )  # fmt: skip
        self.app = oauth.idp
        self.app.framework.expires_in = 600
        self._status: tuple[float, str] | None = None

    def _problem(self, metadata: dict[str, Any]) -> str | None:
        if metadata.get("issuer") != self.settings.issuer:
            return "it names another issuer"
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not is_https_or_loopback(str(metadata.get(name, ""))):
                return f"{name} is not https"
        if not metadata.get("id_token_signing_alg_values_supported"):
            return "it offers no signing algorithm that is safe to accept"
        return None

    async def _ensure_metadata(self) -> None:
        held = self.app.server_metadata
        if "_loaded_at" in held:
            return
        try:
            metadata = await self.app.load_server_metadata()
        except (httpx.HTTPError, ValueError, AuthlibBaseError) as exc:
            logger.warning("sso: discovery failed: %s", type(exc).__name__)
            raise ProviderUnavailable("discovery failed") from exc
        for key in set(metadata) - _METADATA:
            del metadata[key]
        metadata.pop("jwks", None)  # keys come from jwks_uri only
        offered = metadata.get("id_token_signing_alg_values_supported") or ["RS256"]
        metadata["id_token_signing_alg_values_supported"] = [a for a in offered if a in _SAFE_ALGORITHMS]
        if problem := self._problem(metadata):
            metadata.clear()  # ask again next time
            logger.error("sso: the discovery document cannot be used: %s", problem)
            raise ProviderUnavailable(problem)

    async def status(self) -> str:
        if self._status and time.monotonic() - self._status[0] < _STATUS_SECONDS:
            return self._status[1]
        try:
            await self._ensure_metadata()
            found = "ready"
        except ProviderUnavailable:
            found = "unreachable"
        self._status = (time.monotonic(), found)
        return found

    async def redirect(self, request: Request) -> RedirectResponse:
        """To the provider, with state, nonce and a PKCE challenge."""
        await self._ensure_metadata()
        extra = {"acr_values": " ".join(self.settings.acr_values)} if self.settings.acr_values else {}
        return await self.app.authorize_redirect(request, self.settings.redirect_uri, **extra)

    async def _exchange(self, request: Request) -> dict[str, Any]:
        wanted = {
            "iss": {"essential": True, "values": [self.settings.issuer]},
            "aud": {"essential": True, "values": [self.settings.client_id]},
            "exp": {"essential": True},
            "sub": {"essential": True},
        }
        token = await self.app.authorize_access_token(request, claims_options=wanted, leeway=60)
        # Set only when there was an id_token and we had asked for a nonce.
        claims = token.get("userinfo")
        if not claims or not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise Refused("invalid_token")
        return dict(claims)

    async def claims(self, request: Request) -> dict[str, Any]:
        """The verified ID token claims of this callback, or ``Refused`` with a fixed code."""
        try:
            await self._ensure_metadata()
            return await self._exchange(request)
        except MismatchingStateError as exc:
            raise Refused("state_mismatch") from exc
        except OAuthError as exc:
            code = "provider_refused" if request.query_params.get("error") else "invalid_token"
            raise self._refusal(code, exc) from exc
        except (ProviderUnavailable, httpx.HTTPError) as exc:
            raise self._refusal("provider_unreachable", exc) from exc
        except (JoseError, AuthlibBaseError, ValueError, KeyError, TypeError) as exc:
            raise self._refusal("invalid_token", exc) from exc

    @staticmethod
    def _refusal(code: str, exc: Exception) -> Refused:
        # The class only: provider error text can carry tokens and claims.
        logger.warning("sso: sign-in refused (%s): %s", code, type(exc).__name__)
        return Refused(code)

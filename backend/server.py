"""FortKnoxx API entrypoint: builds the FastAPI app and wires the routers.

Route handlers live in ``api/routes``, scan orchestration in
``services/scan_pipeline``, startup/shutdown in ``api/lifespan``.
"""

# Environment variables must load before any module reads them at import time.
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

import logging  # noqa: E402
import os  # noqa: E402

from fastapi import FastAPI  # noqa: E402
from starlette.middleware.cors import CORSMiddleware  # noqa: E402

from api.hardening import add_security_headers, docs_kwargs, install_hardening  # noqa: E402
from api.lifespan import build_lifespan, create_mongo  # noqa: E402
from api.router_registry import build_routers  # noqa: E402
from api.sso_setup import install_sso  # noqa: E402
from api.versioning import ApiV1AliasMiddleware  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

client, db = create_mongo()

app = FastAPI(
    title="FortKnoxx Security Intelligence Platform",
    description=(
        "Unified security scanning API: SAST, DAST, SCA, IaC, secrets and container "
        "scanning, plus business-logic, LLM and auth analysis engines."
    ),
    version="1.0.0",
    lifespan=build_lifespan(client, db),
    **docs_kwargs(),
)

# OpenTelemetry tracing: a no-op unless OTEL_EXPORTER_OTLP_ENDPOINT is set.
try:
    from utils.telemetry import init_telemetry

    init_telemetry(app=app)
except Exception as _otel_exc:  # noqa: BLE001 - tracing is optional
    logger.debug("OTel init skipped: %s", _otel_exc)

public_router, api_router = build_routers()
app.include_router(public_router)
app.include_router(api_router)

install_hardening(app)
install_sso(app)  # does nothing unless FORTKNOXX_OIDC_ISSUER is set

# /api/v1/* is an alias of /api/* (SIE section 7): one route table, two prefixes.
app.add_middleware(ApiV1AliasMiddleware)


def _cors_origins() -> list[str]:
    """Explicit allowlist. ``*`` is refused because credentials are enabled:
    Starlette would then reflect ANY origin, letting any website make
    authenticated calls with the user's session cookie."""
    raw = os.environ.get("CORS_ORIGINS", "http://localhost:3000")
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    if "*" in origins:
        logger.error(
            "CORS_ORIGINS='*' is not allowed with credentials; falling back to http://localhost:3000"
        )
        origins = [o for o in origins if o != "*"] or ["http://localhost:3000"]
    return origins


app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=_cors_origins(),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Idempotency-Key", "X-CSRF-Token"],
)
add_security_headers(app)

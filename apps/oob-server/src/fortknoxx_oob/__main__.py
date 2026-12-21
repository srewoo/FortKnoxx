"""Entry point: `fortknoxx-oob` / `python -m fortknoxx_oob`."""

from __future__ import annotations

import uvicorn

from .app import create_app
from .config import Settings


def main() -> None:
    settings = Settings.from_env()
    if not settings.registration_tokens:
        raise SystemExit("FORTKNOXX_OOB_TOKENS is empty: refusing to start with no way to register sessions")
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_config=None)


if __name__ == "__main__":
    main()

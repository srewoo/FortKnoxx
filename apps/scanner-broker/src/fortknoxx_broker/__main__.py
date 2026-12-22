"""Entry point: `fortknoxx-broker` / `python -m fortknoxx_broker`."""

from __future__ import annotations

import uvicorn

from .app import create_app
from .config import Settings
from .logging_setup import configure


def main() -> None:
    configure()
    settings = Settings.from_env()
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_config=None)


if __name__ == "__main__":
    main()

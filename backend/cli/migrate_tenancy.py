"""Run the tenancy migration by hand (it also runs at every startup).

MONGO_URL=... DB_NAME=... python -m cli.migrate_tenancy
"""

from __future__ import annotations

import asyncio
import logging

from api.lifespan import create_mongo
from services.tenancy import migrate


async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    client, db = create_mongo()
    try:
        stamped = await migrate(db)
    finally:
        client.close()
    print(f"stamped: {stamped}" if stamped else "nothing to do: every document already has a tenant")


if __name__ == "__main__":
    asyncio.run(main())

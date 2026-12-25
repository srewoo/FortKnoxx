"""The backend refuses an open database, and says why a login failed."""

from __future__ import annotations

import asyncio

import pytest
from pymongo.errors import OperationFailure, ServerSelectionTimeoutError

from db_client.mongo_guard import (
    DatabaseSetupError,
    check_database_access,
    require_credentials,
)

OPT_OUT = "FORTKNOXX_ALLOW_UNAUTHENTICATED_DB"


@pytest.fixture(autouse=True)
def _no_opt_out(monkeypatch):
    monkeypatch.delenv(OPT_OUT, raising=False)


@pytest.mark.parametrize(
    "url",
    [
        "mongodb://mongo:27017",
        "mongodb://10.0.0.5:27017/?authSource=admin",
        "mongodb://db.internal",
        "mongodb+srv://cluster.example.net/db",
        "mongodb://localhost:27017,db.internal:27017",  # one remote member is enough
        "mongodb://0.0.0.0:27017",
        "mongodb://localhost.evil.example:27017",
        "mongodb://127.0.0.1.evil.example",
        "mongodb://@mongo:27017",  # empty user
        "mongodb://:secret@mongo:27017",
        "mongodb://mongo:27017/?appName=a@localhost",  # "@" outside the host part
    ],
)
def test_a_remote_database_without_credentials_is_refused(url):
    with pytest.raises(DatabaseSetupError, match=OPT_OUT):
        require_credentials(url)


@pytest.mark.parametrize(
    "url",
    [
        "mongodb://localhost:27017",
        "mongodb://127.0.0.1:27017/fortknox",
        "mongodb://127.1.2.3",
        "mongodb://[::1]:27017",
        "mongodb://LOCALHOST",
        "mongodb://%2Ftmp%2Fmongodb-27017.sock",
        "mongodb://app:s3cret@mongo:27017/?authSource=admin",
        "mongodb+srv://app:p%40ss@cluster.example.net",
        "mongodb://mongo:27017/?authMechanism=MONGODB-X509&tls=true",
    ],
)
def test_local_or_authenticated_databases_are_allowed(url):
    require_credentials(url)


def test_the_opt_out_is_explicit(monkeypatch):
    monkeypatch.setenv(OPT_OUT, "1")
    with pytest.raises(DatabaseSetupError):
        require_credentials("mongodb://mongo:27017")
    monkeypatch.setenv(OPT_OUT, "true")
    require_credentials("mongodb://mongo:27017")


def test_the_error_never_repeats_the_password():
    with pytest.raises(DatabaseSetupError) as err:
        require_credentials("mongodb://:hunter2@mongo:27017")
    assert "hunter2" not in str(err.value)


def test_create_mongo_exits_on_an_open_remote_database(monkeypatch, caplog):
    from api.lifespan import create_mongo

    monkeypatch.setenv("MONGO_URL", "mongodb://mongo:27017")
    monkeypatch.setenv("DB_NAME", "x")
    with pytest.raises(SystemExit):
        create_mongo()
    assert OPT_OUT in caplog.text


class _Db:
    def __init__(self, error: Exception | None = None):
        self.error = error

    async def list_collection_names(self):
        if self.error:
            raise self.error
        return []


# Codes and messages as mongo:7 returns them (captured from a real server).
@pytest.mark.parametrize(
    "error",
    [
        OperationFailure("Authentication failed.", 18),
        OperationFailure("Command listCollections requires authentication", 13),
    ],
)
def test_a_refused_login_names_the_upgrade_runbook(error):
    with pytest.raises(DatabaseSetupError, match="docs/runbooks/mongo-enable-auth.md"):
        asyncio.run(check_database_access(_Db(error)))


def test_an_unreachable_database_is_reported_as_unreachable():
    with pytest.raises(DatabaseSetupError, match="Cannot reach MongoDB"):
        asyncio.run(check_database_access(_Db(ServerSelectionTimeoutError("no server"))))


def test_a_working_database_passes():
    asyncio.run(check_database_access(_Db()))

# Runbook: turn on MongoDB authentication for an existing install

## TL;DR

- **Symptom:** after upgrading, the backend exits with `MongoDB refused the
  login in MONGO_URL`, or compose stops with `required variable
  MONGO_ROOT_PASSWORD is missing`.
- **Cause:** the `mongo_data` volume was created without a login. MongoDB only
  creates the `MONGO_INITDB_*` user on an empty volume.
- **Fix:** set the two variables in `.env`, run `./scripts/mongo_enable_auth.sh`,
  then check for tokens you did not create.

## Fix

```bash
# 1. Back up first (the database is still open on the old stack).
docker compose exec -T mongo mongodump --archive > fortknoxx-before-auth.archive

# 2. Add the login to .env (hex, because it is placed in a URL).
printf '\nMONGO_ROOT_USERNAME=fortknoxx\nMONGO_ROOT_PASSWORD=%s\n' "$(openssl rand -hex 24)" >> .env

# 3. Create the user on the existing volume, then start everything.
#    --remove-orphans also removes the Redis container, which nothing used.
./scripts/mongo_enable_auth.sh
docker compose up -d --build --remove-orphans
docker volume ls --quiet --filter name=redis_data   # safe to delete: docker volume rm <name>
```

Take the backup in step 1 before you pull the new version. With the new
compose file and no user yet, `mongodump` is refused. The backup holds your
findings: store it like a secret and delete it when you are done.

## Check for misuse

Older compose files published MongoDB on every network interface with no
login. If other machines could reach port 27017, treat the data as exposed.

```bash
docker compose exec mongo sh -c 'mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" \
  -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin "$0" --eval \
  "db.api_tokens.find({}, {_id:1, name:1, role:1, kind:1, created_at:1, revoked_at:1}).toArray()"' fortknox_db
```

Replace `fortknox_db` if you set `DB_NAME`. Delete any token or runner
(`db.runners`) you do not recognise. If you find one, also replace the API keys
and git tokens saved in Settings, and rotate `ENCRYPTION_MASTER_KEY`.

## Verification

```bash
docker compose exec mongo mongosh --quiet fortknox_db --eval 'db.getCollectionNames()'
# expected: MongoServerError: Command listCollections requires authentication
curl -sf http://localhost:8000/api/health
```

## Change the password later

Changing `.env` alone does not change the user. Run this, then update `.env`
and `docker compose up -d`:

```bash
docker compose exec mongo sh -c 'mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" \
  -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin admin --eval \
  "db.changeUserPassword(\"$MONGO_INITDB_ROOT_USERNAME\", passwordPrompt())"'
```

## Rollback

The script adds one user and changes no data. To go back to the previous
release, check it out and run `docker compose up -d`: it starts MongoDB without
`--auth`, and the extra user is ignored. That reopens the database, so block
port 27017 at the firewall first.

## Last updated

2026-12-24.

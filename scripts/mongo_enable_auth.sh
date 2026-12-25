#!/usr/bin/env bash
# Adds the login from .env to a MongoDB volume that was created without one.
# Data is not touched. Safe to run again. See docs/runbooks/mongo-enable-auth.md.
#
# Extra arguments go to every "docker compose" call, e.g. --env-file prod.env
set -euo pipefail

cd "$(dirname "$0")/.."
compose() { docker compose "${args[@]}" "$@"; }
args=("$@")
[ ${#args[@]} -gt 0 ] || args=(--ansi auto)

# Nothing may write while the database is being changed.
compose stop backend scan-worker
# --wait: the healthcheck passes once mongod (now with --auth) answers.
compose up -d --wait mongo

# The credentials stay inside the container: never on this command line.
# With --auth and no users, MongoDB lets a connection from its own machine
# create the first one (the "localhost exception"); nobody else can.
compose exec -T mongo mongosh --quiet --norc admin --eval '
const user = process.env.MONGO_INITDB_ROOT_USERNAME;
const pwd = process.env.MONGO_INITDB_ROOT_PASSWORD;
function login() {
  try { db.auth(user, pwd); return true; }
  catch (e) { if (e.code === 18) return false; throw e; }
}
if (login()) { print("The login in .env already works. Nothing to do."); quit(0); }
try {
  db.createUser({ user: user, pwd: pwd, roles: [{ role: "root", db: "admin" }] });
} catch (e) {
  if (e.code !== 13) throw e;
  print("This database already has users, and the login in .env is not one of them.");
  print("Nothing was changed. Put the right MONGO_ROOT_USERNAME/PASSWORD in .env.");
  quit(1);
}
if (!login()) { print("The new user cannot log in."); quit(1); }
print("Login created. Start the stack with: docker compose up -d --build --remove-orphans");
'

# FortKnoxx OOB server

Self-hosted out-of-band interaction server (improvedVersion.md, task 4.4). A
scanner embeds a unique callback URL or hostname in a payload. If the target
fetches it, this server records the interaction; the scanner polls and treats a
hit as proof (blind SSRF, XXE, `jku`/`x5u` JWT fetch, LLM tool fetches).

## Not interactsh

This service is **not protocol-compatible with interactsh**. The interactsh
client protocol registers an RSA public key and polls for AES-encrypted,
RSA-wrapped interaction batches, using its own correlation-id/nonce layout and
a DNS/SMTP/LDAP listener set. None of that is implemented here. Adding an
interactsh provider would mean: (1) a second `OOBProvider` implementation in
`backend/engines/api_testing/` that performs interactsh registration (RSA key
generation, `/register`, `/poll`, `/deregister`) and decrypts poll responses,
and (2) running or pointing at an interactsh server with its own DNS zone.
The `OOBProvider` protocol is the seam for that.

## API

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /v1/sessions` | `Bearer <registration token>` | Body `{ttl_seconds?}`. Returns `{session_id, secret, expires_at}`. |
| `POST /v1/sessions/{id}/payloads` | `Bearer <session secret>` | Returns `{cid, url, hostname}`; `cid` is 128 random bits, lowercase hex. |
| `GET /v1/sessions/{id}/interactions?cid=` | session secret | Returns interactions; they are kept until TTL. |
| `DELETE /v1/sessions/{id}` | session secret | Purges the session, its cids and interactions. |
| `ANY /i/{cid}` and `/i/{cid}/{rest:path}` | none | Records the hit; always returns `200 "ok\n"`, also for unknown cids. |
| `ANY` on `Host: {cid}.{FORTKNOXX_OOB_DOMAIN}` | none | Same, for hostname-style payloads (not on `/v1/*` or `/healthz`). |
| `GET /healthz` | none | Liveness. |

Unknown session and wrong secret both return 401 with the same body.
Recorded per hit: timestamp, method, path+query, remote address, allowlisted
headers (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` values
masked as `***`), body prefix (max 4 KiB, `body_truncated` flag) and the
SHA-256 of that stored prefix. The remote address is the TCP peer; behind a
reverse proxy it is the proxy (`X-Forwarded-For` is recorded as a header but
not trusted).

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `FORTKNOXX_OOB_TOKENS` | (required) | Comma-separated registration tokens. Empty = server refuses to start. |
| `FORTKNOXX_OOB_PUBLIC_BASE` | `http://127.0.0.1:8080` | Base used to build `url`. |
| `FORTKNOXX_OOB_DOMAIN` | unset | Enables `{cid}.{domain}` hostnames and Host-header capture. Needs wildcard DNS (`*.domain`) pointing at this server. |
| `FORTKNOXX_OOB_SESSION_TTL_S` | 3600 | Default session TTL. |
| `FORTKNOXX_OOB_MAX_SESSION_TTL_S` | 86400 | Ceiling (hard-limited to 24h). |
| `FORTKNOXX_OOB_INTERACTION_TTL_S` | 3600 | Per-interaction TTL (also bounded by the session). |
| `FORTKNOXX_OOB_MAX_SESSIONS` | 1000 | Hard cap; 503 when full. |
| `FORTKNOXX_OOB_MAX_INTERACTIONS` | 500 | Per session; oldest dropped. |
| `FORTKNOXX_OOB_CID_RATE_PER_S` / `_IP_RATE_PER_S` | 5 / 20 | Token-bucket refill (burst 20 / 100). Over-limit hits get the normal 200 but are not recorded. |
| `FORTKNOXX_OOB_HOST` / `_PORT` | `0.0.0.0` / 8080 | Bind address. |

Other caps: 1000 payloads per session (429), body 4 KiB. Expired data is purged
every 30 s and lazily on access. Logs are JSON on stdout; request bodies and
secrets are never logged (cids appear only as an 8-char prefix).

## Storage and scaling

Storage sits behind the `Storage` protocol (`storage.py`); the shipped backend
is in-memory. **Run a single replica.** With several replicas a hit recorded by
one is invisible to a poll served by another, and sessions are not shared; a
multi-replica deployment needs a Redis implementation of `Storage` (keys with
TTL, per-session capped lists) and shared rate-limit state.

## Deployment notes

Terminate TLS in front of it; the registration token and session secret travel
as bearer tokens. Treat tokens as secrets (`FORTKNOXX_OOB_TOKENS` from a secrets
manager). Do not expose `/v1/*` more widely than the scanner needs.

## Skipped: DNS listener

There is no DNS server. A UDP/TCP 53 listener needs either a new dependency or
a hand-written resolver, and it is not trivial to harden. Consequence: payloads
that only trigger a DNS lookup (no HTTP request) are not observed. Host-header
capture covers HTTP requests to `{cid}.{domain}`. A DNS listener would record
queries for `*.{domain}` into the same `Storage` via a new `via="dns"` source.

## Develop

```
cd apps/oob-server
pip install -e '.[dev]'   # or use backend/venv
pytest && ruff check .
fortknoxx-oob             # FORTKNOXX_OOB_TOKENS=... required
```

# FortKnoxx OOB server

Self-hosted out-of-band interaction server (improvedVersion.md, task 4.4). A
scanner embeds a unique callback URL or hostname in a payload. If the target
fetches it (or, with the DNS listener on, looks the hostname up), this server
records the interaction and the scanner polls for it (blind SSRF, XXE, `jku`/`x5u`
JWT fetch, LLM tool fetches). What each kind of hit proves is different: see
[What a DNS hit proves](#what-a-dns-hit-proves).

**No scan in this build uses it yet.** The client is in
`backend/engines/api_testing/oob.py`, but nothing constructs it from
`FORTKNOXX_OOB_URL`, so running this server does not add blind SSRF or XXE checks.

## Not interactsh

This service is **not protocol-compatible with interactsh**. The interactsh
client protocol registers an RSA public key and polls for AES-encrypted,
RSA-wrapped interaction batches, using its own correlation-id/nonce layout and
a DNS/SMTP/LDAP listener set. Only a small DNS listener of our own is implemented
here; the protocol, SMTP and LDAP are not. Adding an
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
| DNS query (UDP and TCP) for any name under `{cid}.{domain}` | none | Records a `via: "dns"` hit. Only when the DNS listener is on. |

Each interaction's `via` is `path`, `host` or `dns`. For `dns`, `method` is the
query type (`A`, `AAAA`, ...), `path` the name asked for in lower case,
`remote_addr` the resolver that asked (usually not the target itself), and
`headers` and `body` are empty. The target chooses the looked-up name, so
non-printable bytes and dots inside a label are escaped (`\010`, `\.`).

An identical lookup (same name and type) is recorded once, and DNS records are
capped apart from HTTP ones, so they cannot push out an HTTP hit.

The poll response also has `dropped`: callbacks for your cids that the rate
limits discarded. If it is not 0, an empty list does not mean "no callback".
The session response has `warnings`: `public_base_unreachable` means
`FORTKNOXX_OOB_PUBLIC_BASE` is a loopback address (the default), which only a
target on the server's own machine can reach. The server also logs it at start.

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
| `FORTKNOXX_OOB_HOST` / `_PORT` | `0.0.0.0` / 8080 | Bind address (the DNS listener uses the same host). |
| `FORTKNOXX_OOB_DNS_ENABLED` | `0` | `1` starts the DNS listener. Needs `_DOMAIN` and `_DNS_ANSWER_IP`; the server refuses to start otherwise, or when the port is taken. |
| `FORTKNOXX_OOB_DNS_ANSWER_IP` | unset | Address returned for every name in the zone: this server's address as targets see it. IPv4 answers `A`, IPv6 answers `AAAA`. |
| `FORTKNOXX_OOB_DNS_PORT` | `10053` | UDP and TCP port. Unprivileged on purpose: map 53 to it outside. |
| `FORTKNOXX_OOB_DNS_TTL` | `60` | TTL of the answers, in seconds. |

Other caps: 1000 payloads per session (429), body 4 KiB. Expired data is purged
every 30 s and lazily on access. Logs are JSON on stdout; request bodies and
secrets are never logged (cids appear only as an 8-char prefix). DNS has its own
rate-limit buckets with the same settings, one per source for payload hostnames
and one for every other name: a source over the limit gets no reply, and a cid
over the limit is still answered but not recorded. With compose's port forwarding
many clients can share one source address; raise the limit if `dropped` shows up.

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

### With docker compose

The `oob-server` service is off unless asked for, and listens on loopback only
until you say otherwise. In `.env`:

```
FORTKNOXX_OOB_TOKEN=<python -c "import secrets;print(secrets.token_urlsafe(32))">
FORTKNOXX_OOB_URL=http://oob-server:8080        # how the backend reaches it
FORTKNOXX_OOB_BIND=0.0.0.0                      # who else can: your targets
FORTKNOXX_OOB_PUBLIC_BASE=http://<address your targets can reach>:8080
```

then `docker compose --profile oob up --build`.

Compose reads the other settings in the table above from `.env` too, except three
that are fixed inside the container: `FORTKNOXX_OOB_HOST`, `FORTKNOXX_OOB_PORT`
and `FORTKNOXX_OOB_DNS_PORT`. Change what is published with
`FORTKNOXX_OOB_BIND`, `FORTKNOXX_OOB_HTTP_PORT` and
`FORTKNOXX_OOB_DNS_HOST_PORT` instead. The registration token is
`FORTKNOXX_OOB_TOKEN`, which the server receives as `FORTKNOXX_OOB_TOKENS`.

The service shares no Docker network with MongoDB, and the default compose
file publishes no database port on the host. If you publish one yourself, keep
it on `127.0.0.1`: a container can reach ports published on the host's other
interfaces.

**No public address or DNS control?** HTTP callbacks still work: put any address
the target can reach in `FORTKNOXX_OOB_PUBLIC_BASE` and leave DNS off. You only
miss targets that look a name up and never connect.

### Turning on DNS

1. In the parent zone, delegate a subdomain to this server:
   `oob.example.com. NS ns-oob.example.com.` and `ns-oob.example.com. A <public IP>`.
2. Set `FORTKNOXX_OOB_DOMAIN=oob.example.com`, `FORTKNOXX_OOB_DNS_ENABLED=1`,
   `FORTKNOXX_OOB_DNS_ANSWER_IP=<public IP>` and `FORTKNOXX_OOB_DNS_HOST_PORT=53`.
3. Check: `dig @<public IP> test.oob.example.com` answers with that IP.

Hostname payloads fetched as `http://{cid}.oob.example.com/` arrive on port 80:
also set `FORTKNOXX_OOB_HTTP_PORT=80`, or put your proxy there.

## DNS listener: what it does and does not do

It is authoritative for `FORTKNOXX_OOB_DOMAIN` only. Every name in that zone
resolves to the answer address, whether or not the cid exists, so it cannot be
used to test which cids are live. Names outside the zone and classes other than
`IN` are `REFUSED`; operations other than a query are `NOTIMP`; EDNS version 0 is
acknowledged and its options ignored. Malformed packets get no reply.

It does not recurse, forward, transfer zones, sign (DNSSEC) or serve `NS`, `SOA`,
`TXT` or `MX` records (those get an empty answer). It binds IPv4 when
`FORTKNOXX_OOB_HOST` is the default.

### What a DNS hit proves

Only that something resolved the name. Many safe applications resolve a URL's
host to check it before refusing to fetch it, and some proxies and log tools
resolve names they see. An HTTP hit (`path` or `host`) shows a fetch; a `dns`
hit alone does not. A consumer that sees a `dns` hit should keep polling for an
HTTP one before calling a flaw proven.

## Develop

```
cd apps/oob-server
pip install -e '.[dev]'   # or use backend/venv
pytest && ruff check .
fortknoxx-oob             # FORTKNOXX_OOB_TOKENS=... required
```

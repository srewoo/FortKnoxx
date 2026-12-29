# Browser login for test users (experimental)

Design and limits: `docs/adr/ADR-025-browser-login-and-crawl.md`.

## Switch it on

1. `make browser-image`, then put the printed `BROKER_BROWSER_IMAGE=sha256:...` in `.env`.
2. Add `browser_login` to `FORTKNOXX_EXPERIMENTAL` in `.env`.
3. `docker compose up -d --build backend scan-worker scanner-broker`.
4. Check that the host allows the sandbox:
   `python apps/browser-runner/spike.py fkx-browser-runner:dev` must end with
   `"outcome": "ok", "sandboxed": true`.

   On Ubuntu 23.10 and later it fails until the host allows unprivileged user
   namespaces: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
   This loosens a host-wide protection, so use a host kept for scanning.

## Save and test a user

In the web app: open the repository, then the live testing tab, then **Test users**, and choose
sign-in through a browser. The option appears only while the feature is on. The
same through the API:

`POST /api/repositories/{repo_id}/identities` with a recipe:

```json
{"kind": "browser_login",
 "login_url": "https://app.example.com/login",
 "check_url": "https://app.example.com/api/me",
 "username": "tester@example.com", "password": "...",
 "totp_secret": "BASE32, optional",
 "steps": []}
```

`check_url` must answer a signed-in user with 2xx and refuse a visitor. Without
`steps`, a single screen with one password field is filled. Otherwise list them:

```json
[{"action": "fill_username", "selector": "#user"},
 {"action": "click", "selector": "#next"},
 {"action": "fill_password", "selector": "input[type=password]"},
 {"action": "click", "selector": "#sign-in"},
 {"action": "fill_totp", "selector": "#code"},
 {"action": "press_enter", "selector": "#code"}]
```

`POST .../identities/{id}/test` answers with `outcome`, and on failure the step,
the page address, its input fields and its error message. On production it needs
`{"authorization_id": "..."}`. Five tries per user in ten minutes.

## When it fails

| outcome | Meaning and what to do |
|---|---|
| `bad_step` | Correct the steps; `inputs` lists what was on the page |
| `credentials_rejected`, `totp_rejected` | Check the password, the secret and the server clock |
| `blocked_host` | The login uses another host: list it in `identity_hosts` (and in `FORTKNOXX_LOGIN_IDP_HOSTS`) or `resource_hosts`. Loopback is never allowed |
| `unsupported_captcha`, `unsupported_webauthn`, `unsupported_second_factor` | Not supported; use a test account without it |
| `not_verified` | The session does not pass `check_url` outside the browser |
| `sandbox_unavailable` | The host or Docker refuses the sandbox; there is no override |
| `browser_unavailable` | Feature off, no broker, or `BROKER_BROWSER_IMAGE` unset |
| `browser_busy` | One browser runs at a time; try again |

## Operate

- Third-party identity providers may forbid automated sign-in in their terms.
- Firewall the `fortknoxx_scan_targets` network so a container there cannot
  reach your own services.
- A `browser-*` directory left in the scan-work volume after a crash holds no
  password once the runner started; remove it.

## Browser crawl (experimental)

In the web app this is **Use a browser as well** where the live test is started, shown while the
flag is on. Through the API:

Add `browser_crawl` to `FORTKNOXX_EXPERIMENTAL`, keep `BROKER_BROWSER_IMAGE`
set, and start a live scan with `{"enable_browser_crawl": true}`. The result is
the `BrowserCrawl` entry of the scan's coverage ledger: per user whether pages
loaded and which budget ended the walk, routes found, writes held back and hosts
refused. `max_crawl_pages` (at most 200) is shared between the users;
`FORTKNOXX_BROWSER_CRAWL_MAX_SECONDS` (default 600, at most 1800) limits time.

The crawl reads. It still follows links the application offers, so an
application that changes state on an innocently named GET will see that GET.
Use a test environment.

## Script proof (experimental)

Add `client_xss` to `FORTKNOXX_EXPERIMENTAL` and send `enable_browser_crawl`
and `enable_client_xss`. The target must be verified as yours, as for any attack
step. It never runs on production. `ClientXss` in the coverage ledger says how
many parameters were tried and how many could not be decided.

# DAST / live-scan benchmark (task 3.7)

Runs the production scan path against four deliberately vulnerable apps and
scores it against `ground_truth.yaml`, which was written from each app's
source and challenge docs **before** any scan. Never edit it to match a run.

| App | Role | Tier A | Tier B |
| --- | --- | ---: | ---: |
| Juice Shop v19.1.1 | development | 10 | 16 |
| VAmPI | development | 2 | 5 |
| NodeGoat | **held out** | 10 | 6 |
| crAPI | development (held out until its first run, 2026-12-23: 1/10) | 3 | 10 |

Checks may be tuned on the development apps only. Do not read the misses of
a held-out app while changing checks. NodeGoat is the only one left.

## Run

The apps and the scanner share a private Docker network. No port is
published, so nothing else on the machine or its network can reach them.

```bash
benchmarks/dast/targets.sh up vampi          # or juice_shop | nodegoat | crapi
benchmarks/dast/run.sh out/ vampi            # writes out/vampi.json (score + findings)
python3 benchmarks/dast/show.py out/ --misses
benchmarks/dast/targets.sh down all
```

crAPI's and VAmPI's source go in `benchmarks/datasets/{crapi,vampi}`
(`fetch.sh live`); it is used for route extraction, as in a real scan.

## How it is scored

`score.py` is strict: a case counts only for a main-list finding on the same
method and path with a matching test id or CWE. Precision covers the whole
main list after collapsing duplicates, and anything the ground truth doesn't
vouch for counts against it. Hardening findings (headers, cookie flags) are
reported separately.

## Latest run (2026-12-28, working tree with the browser and cross-file features)

Development apps only; NodeGoat was not run. Every scan ended `partial`: the
access checks list what they left out and why.

| App and options | Tier A | Tier B | Main-list precision (with hardening) | Time |
| --- | ---: | ---: | --- | ---: |
| Juice Shop | 0/10 | 4/16 | 0.75 (1.00) | 300 s |
| Juice Shop, `--browser` | 0/10 | 4/16 | not compared | 494 s |
| Juice Shop, `--zap --active` | 4/10 | 4/16 | not compared | not compared |
| crAPI | 0/3 | 5/10 | 0.73 (1.00) | 125 s |
| VAmPI | 0/2 | 3/5 | not compared | not compared |

- **Juice Shop fell from 7/16 to 4/16.** The last commit without this work scores
  the same 4/16, so the browser and cross-file features did not cause it. It
  comes from stricter safety and proof rules added since the 2026-12-23 run:
  basket-access is still found but only as "needs review"; register-admin is not
  attempted, because the app does not delete the test objects the scan creates;
  feedback-delete needs proof that the scan created the object it deletes. The
  hits are product-tamper, admin-user-list, api-users-list and jwt-forgery.
- **The browser crawl did not raise the score.** It recorded 30 routes the
  pages call and held back 4 writes, but every test user stopped at the page
  budget (25 pages each). The script proof tried one parameter and confirmed
  nothing.
- VAmPI's scan was partial for its own reason: its deliberately slow e-mail check
  hangs the app.
- Times come from a busy machine and are not comparable with the runs below.
- Test objects were left on Juice Shop and crAPI, which do not delete them; the
  scan names them. Use a throwaway copy.

`--browser` needs the runner image and starts the scanner broker:

```bash
make browser-image
benchmarks/dast/run.sh out/ juice_shop --browser
```

## Run of 2026-12-23 (working tree after the agent and queue changes)

Fixed scan, in-process probes only (no ZAP), `run.sh <out> <app>`:

| App | Tier A | Tier B | Main-list precision (with hardening) | Unmatched | Time |
| --- | ---: | ---: | --- | ---: | ---: |
| Juice Shop | 0/10 | 7/16 | 0.85 (1.00) | 0 | 107 s |
| crAPI | 0/3 | 4/10 | 0.70 (1.00) | 0 | 183 s |

- Juice Shop hits: basket-access, product-tamper, feedback-delete, admin-user-list,
  api-users-list, register-admin, jwt-forgery.
- crAPI hits: vehicle-location, posts-data-exposure, order-unauthenticated, jwt-forgery.
- Tier A (injection, XSS, SSRF, exposed files) is 0 on both without ZAP: the
  in-process probes do not cover it.

**Agent-driven scan (ADR-018): not run.** No model key was available on the
machine these numbers come from. To run it on the same apps and score it the
same way:

```bash
export ANTHROPIC_API_KEY=...            # or OPENAI_API_KEY with --provider openai
benchmarks/dast/run.sh out-agent/ crapi --agent --allow-writes --max-cost 2
python3 benchmarks/dast/show.py out-agent/ --misses
```

It spends real money, capped by `--max-cost`. Until that has been run, there is
no evidence that the agent finds anything the fixed scan misses.

## Status (2026-12-23, earlier)

In-process probes only (no ZAP). "Before" is commit `fa1973d`; "after" adds the
fixes below. crAPI has not been run.

| App | Tier B before | Tier B after | Main-list precision after (with hardening) | Time |
| --- | --- | --- | --- | ---: |
| VAmPI | 0/5 | 3/5 | 0.50 (1.00) | < 1 s |
| Juice Shop | did not finish | 7/16 | 0.50 (0.63) | 76 s |
| NodeGoat (**was held out**) | 0/6 | 1/6 | 0.43 (0.86) | 3 s |

Tier A: VAmPI 0/2, Juice Shop 0/10, NodeGoat 2/10, before and after.

What was wrong:

* The request throttle took every 500 for a server in trouble and waited up to a
  minute per request. Juice Shop answers any unknown path with a 500, so the
  scan never ended. Only 429, 502, 503 and 504 now raise the pause.
* API descriptions were looked for in the repository's root and a few fixed
  names only, so VAmPI had no known routes at all.
* Discovery opened every GET route, including VAmPI's `/createdb`, which resets
  the database. Addresses that name an action are now left alone, also by the
  crawler (`engines/api_testing/safe_get.py`).
* Objects addressed by a name (`/books/{title}`) had no known identity.
* New check FK-BL014: a normal user can list other people's accounts.
* HTML-aware cross-user reads (FK-BL002): a route keyed by a user id, such as
  NodeGoat's `/allocations/{userId}`, is confirmed when another logged-in user
  gets the owner's page (the page repeats the owner's id, anonymous is refused)
  — so it works on server-rendered apps, not only JSON APIs. **I developed this
  against NodeGoat's allocations route, so that one case is no longer a blind
  measurement; NodeGoat's other five Tier B cases were not looked at and are
  still missed.**
* New check FK-BL013: a value that should be refused is stored — a negative
  quantity, price or amount, or a zero rating — on a collection the scan can
  create in. Reported for review, never confirmed automatically, since whether
  such a value is valid depends on the application. On Juice Shop it flags
  `POST /api/Products` (which accepts a negative price); the benchmark's own
  value cases need a captcha or a valid id, so they are still missed.
* New check FK-MA002: a user grants themselves a privileged field on create
  (Juice Shop `register-admin`: `POST /api/Users` with `role: admin`). It
  creates a privileged account, so it never runs on a `production` target.
* The richer GraphQL tests (`checks/graphql_tests.py`: cross-user authorisation,
  alias/batch amplification, depth, schema-suggestion leak) run only with
  `FORTKNOXX_EXPERIMENTAL=graphql_checks` (ADR-014). None of these four apps has
  GraphQL, so the numbers above are unchanged by it.
* New checks FK-BL015 and FK-BL016: changing or deleting another user's record
  through an HTML form. **They found nothing on any of these apps.** Juice Shop
  and VAmPI have no such forms, and NodeGoat stayed at 1/6 in a run made after
  the code was final. So far they are proven only on the fake app in
  `backend/tests/api_testing/fake_form_app.py`; a server-rendered development
  app is needed to tune them. By design they skip forms without a filled-in text
  field, records addressed by a name, and forms that pay, send or register. Two
  gaps found while reading RailsGoat are fixed: a form is no longer skipped only
  because it has a blank password box (the box stays blank), and a POST form with
  a Rails/Laravel `_method` override is tested and reported under its real method
  (PATCH, DELETE), so the finding matches the route in the code. OWASP RailsGoat
  is being added as a development target to tune them against: its source
  (`fetch.sh live`) and a native build (`dast/railsgoat.Dockerfile`) are in, but
  the ground truth, test users and `targets.sh` entry are not wired up yet, so it
  cannot be scored yet.
* Possible missing checks (FKX-POL-001, for review) no longer repeat a route for
  every sample file that shows it: 96 became 24 on Juice Shop.

* Later the same day, from reading the two development apps' misses:
  the cross-user edit proof put its marker in fields many objects lack, and now
  fills every text field and falls back to the owner's list when the item page
  errors (Juice Shop product edit); the token check tried one protected route
  and 19 secrets, and now tries up to four routes from the known-route list and
  about 150 placeholder secrets (Juice Shop unsigned token, VAmPI weak key);
  "Delete" links that a page script submits are tested like delete forms.
  Findings that were not proven no longer read as fact, and a refuted probe
  finding drops to info.
* Safety: objects the scan creates and the application refuses to delete are
  now named in the finding and in the scan summary (`test_data_left_at`). Probe
  objects carry a description, because Juice Shop's product list broke for
  every user on a product without one.

* ZAP in the benchmark (`run.sh <out> <app> --zap --active`, through the scanner
  broker on the private network). Measured on VAmPI only: **Tier A stayed 0/2**,
  and the attack run left VAmPI hanging at full CPU (it hit the app's
  deliberately slow e-mail check), so an active ZAP scan can take a fragile
  target down. Three faults in our ZAP integration were found and fixed on the
  way: a ZAP that was skipped, timed out or crashed was recorded as "completed,
  0 findings"; a description the app serves without an absolute server made ZAP
  attack `/openapi.json/users/...` instead of the real routes; and ZAP was not
  given the repository's API description when the app serves none. ZAP is also
  kept away from addresses that wipe the app by name (`/createdb`, `/reset`).
  Juice Shop with ZAP attacking: Tier A 0/10 -> 2/10 (error disclosure and
  cross-origin setting; no injection flaw), Tier B unchanged at 7/16, precision
  0.51 (0.77 with hardening), 338 s, app still answering. Not measured: NodeGoat.
* ZAP now gets one request per route whose handler reads named inputs
  (`req.query.q`, `request.args.get("q")`, `req.body.email`), built from the
  source (`engines/api_testing/request_seeds.py`); requests with a body only in
  an attacking scan. Juice Shop: 27 such requests, and ZAP then found both SQL
  injections (login and product search): **Tier A 2/10 -> 4/10**, precision
  0.52 (0.79 with hardening), 464 s, app still answering. VAmPI gets none (its
  handlers are bound by its API description), so its path-value injection is
  still missed. Values inside the path
  (`/users/{username}`), where VAmPI's SQL injection is, are still not attacked.

* After an independent review of the above: the form checks (FK-BL015/016)
  were made opt-in for a few hours and are on by default again by the owner's
  decision, although they change data and are proven on a fake app only; they
  never run on production. An edit is reported as
  proven only when the application refuses the other user the edit form;
  otherwise it goes to review. Requests for ZAP carry a body only for addresses
  without an id, without account fields and without a side effect in the name,
  and never on production (Juice Shop: 27 requests became 9; both SQL
  injections are still found, scores unchanged). The broker sits on its own
  network, away from the apps under test.

* First run of both held-out apps with the current build and ZAP attacking
  (scores only; their misses were not read):

  | App | Tier A | Tier B | Precision (with hardening) | Time |
  | --- | --- | --- | --- | ---: |
  | NodeGoat | 6/10 (was 2/10 without ZAP) | 1/6 (unchanged) | 0.25 (0.92) | 550 s |
  | crAPI (first run ever) | 0/3 | 1/10 | 0.20 (0.77) | 641 s |

  Both apps still answered afterwards and no test data was left. ZAP's gain
  carries over to NodeGoat; the access checks' gains do not show on either
  app. The crAPI run exposed two faults, both fixed: FK-BL002 crashed when a
  user could not open their own page, and one crashing test failed the whole
  scan with no findings (a broken test is now logged, counted in the summary as
  `tests_errored`, and skipped). The benchmark's crAPI setup also could not
  read the sign-up mail from this MailHog build.

* crAPI became a development app after its blind first run. Reading its misses
  showed the read grid only tried a user's objects in `/things/{id}`; crAPI
  lists at `/vehicle/vehicles` and `/orders/all` and addresses objects at
  `/vehicle/{id}/location` and `/orders/{id}`. Objects are now tried in routes
  under the same path, with every identifier they carry (`id`, `uuid`)
  (`checks/read_targets.py`): **crAPI Tier B 1/10 -> 3/10**. A proven flaw
  reported a second time at its line in the code now carries the same CWE, and
  the scorer scores it on the route it names, so it no longer counts against
  precision. Without ZAP: Juice Shop 7/16, precision 0.56 (0.69); VAmPI 3/5,
  0.50 (1.00); NodeGoat (held out) 1/6, 0.57 (1.00). crAPI with ZAP: Tier A
  0/3, 0.27 (0.77), 749 s. An access-only crAPI scan took about 12 minutes
  (explained and fixed below).

* Speed, noise and three new checks, from crAPI's misses and the main lists of
  the development apps (same day):

  | App | Tier A | Tier B | Precision, old answer key | Precision, with the 3 added entries | Time |
  | --- | --- | --- | --- | --- | ---: |
  | crAPI, no ZAP | 0/3 | **5/10** (was 3/10) | 0.55 (0.82) | 0.73 (1.00) | 208 s (was 717 s) |
  | crAPI, ZAP attacking | 0/3 | 5/10 | 0.44 (0.81), was 0.27 (0.77) | 0.56 (0.94) | 270 s (was 749 s) |
  | Juice Shop, no ZAP | 0/10 | 7/16 | 0.69 (0.85), was 0.56 (0.69) | 0.85 (1.00) | 82 s |
  | Juice Shop, ZAP attacking | 4/10 | 7/16 | 0.65 (0.83), was 0.54 (0.78) | 0.74 (0.91) | 360 s |
  | VAmPI, no ZAP | 0/2 | 3/5 | 0.50 (1.00) | same | < 1 s |
  | NodeGoat (held out), no ZAP | 2/10 | 1/6 | 0.50 (1.00), was 0.57 (1.00) | same | 18 s |

  Precision is given twice (the figure in brackets counts hardening findings as
  true) because three entries were added to the answer key today; see below.
  NodeGoat's precision fell only because two copies of its one proven flaw are
  now one finding (3 true of 6, before 4 of 7). Juice Shop's `/metrics` case
  was hit in one of three runs without ZAP.

  - **Why crAPI took 12 minutes.** Its chatbot service is not running and the
    gateway answers 502 for it. The throttle read that as the whole site being
    overloaded and waited up to a minute before every request, and it kept
    doubling the wait on good answers too. A part of a site that has only ever
    answered 502/503/504 while the rest works is now treated as down, not
    busy, and a good answer halves the wait. The 200 s left are crAPI's own
    (each order request waits 5 s for a payment host it cannot reach).
  - **One flaw, one finding.** The same route under two parameter names (code
    `{carId}`, API description `{vehicleId}`) was tested and reported twice,
    and each object and test user gave another copy: 12 findings for one
    vehicle-location flaw are now 1, which says how many cases showed it. A
    ZAP alert that is a setting (a missing header, an open CORS answer) is one
    finding listing its addresses instead of up to five. crAPI's list with ZAP
    went from 48 findings to 18.
  - **FK-SDE004** (new): a shared response gives one test user the other's
    e-mail address *and* the id of an object only they can list. Both are
    needed, in the same entry, for a proven finding; otherwise it goes to review. Proves crAPI's
    post feed (author e-mail and vehicle id).
  - **FK-BL013 on an existing object** (new): the owner sets a quantity, price
    or stock count of their own object to -1 and puts it back. Proven, not
    review-only, because the field is the application's own. Proves crAPI's
    order quantity. Never on production. It touches only an object that is
    provably the test user's (created by them, naming them as owner, or listed
    by them and nobody else), sends the whole object back on a PUT so nothing
    else is lost, compares the whole object afterwards and says so if it differs.
  - A proven write is now joined to the handler of its own method (a proven
    `PUT` was reported against the `DELETE` handler on the same path), the
    secret a user is given to set up two-factor sign-in is no longer a leak,
    and a credential in a response is CWE-522, not CWE-312 (cleartext storage).
  - NodeGoat lost its NoSQL finding in one run: the request built from the
    code used a value that matched nothing, which that app answers with a 500,
    and the probe gave up. It now retries with plainer values. This was seen
    in our own finding list, not in NodeGoat's misses.
  - The scorer treated a framework route that takes every method (`ANY`) as a
    method mismatch; fixed. Three entries were added to `also_true` after
    checking each by hand (noted in `ground_truth.yaml`): crAPI's
    `management/users/all` (its view is named and documented as admin-only and
    checks only for a signed-in user), Juice Shop's `POST /api/Complaints` with
    another user's id and `/rest/saveLoginIp` returning the password hash. They
    were found by the scanner first, which is why both precision columns are
    shown. Tier A/B cases are unchanged. crAPI's open CORS answer (confirmed
    with curl) was left out of the key and still counts against precision.
  - A target that can no longer be reached (ten requests in a row that could
    not connect) is not hammered: one request every five seconds looks whether
    it is back, and the scan is reported as partial with the reason, instead
    of "completed" with nothing found.
  - An independent review of this batch found 13 issues; all were fixed before
    it was committed (the ownership and whole-object rules above, the throttle
    not treating a part that answered 401 as down, two-factor paths still
    reporting password hashes and lists of secrets, among others).

  Still missed on crAPI: the three video cases (the test users have no video),
  the mechanic report (its id is in a query value and no test user has one),
  and brute-forcing the one-time code (not attempted).

* Injection detection without ZAP, needs the experimental `injection_proofs`
  feature and the `active` profile (2026-12-29, `run.sh <out> <app> --injection`).
  Three fixes, all in the production scan path, lift Tier A on both development
  apps with no new main-list false positive. "Before" is the best previous
  no-ZAP score, i.e. without the injection proofs; the per-fix increments are
  in the bullets:

  | App | Tier A before | Tier A now | Tier B | Precision (with hardening) |
  | --- | --- | --- | --- | --- |
  | Juice Shop, no ZAP | 0/10 | **2/10** (login + search SQLi) | 4/16 | 0.80 (1.00) |
  | VAmPI, no ZAP | 0/2 | **1/2** (username SQLi) | 3/5 | 0.571 (1.00, was 0.50) |

  - **Fair budget shares between classes** (`injection_runner.py`): the request
    allowance (3000) was spent in class order, so on a big app (Juice Shop,
    ≈45 inputs a class) SQL and command injection used it all and path
    traversal, open redirect and XSS never ran. Each class now gets a
    guaranteed floor and draws the rest from a shared pool. The later classes
    now run, but the allowance is still not enough to finish every class on
    Juice Shop: SQL injection (tested first and most thoroughly) and the
    inputs after it leave command injection, SSTI and XSS reported `partial —
    the allowance of injection requests was used up`. SSRF needs a callback
    address, which is off in the benchmark, so it is reported `not_run`. That
    is honest partial reporting, not a silent gap; raising the allowance is a
    separate change.
  - **UNION SQL injection** (`checks/injection_sqli.py`, FK-INJ004): a
    marker-row UNION proof confirms Juice Shop's search injection, which is
    UNION-based — the boolean/error oracles could not (its comment payload is
    answered with a 500). It requires the random marker to come back while a
    plain marker does not, so a reflected search term alone cannot trip it.
    Juice Shop Tier A 1/10 → 2/10. It runs only on an input where a lone quote
    already changes the answer, and finds the query's column count with an
    `ORDER BY` binary search before sending one marker UNION, instead of trying
    every breaker and count blind. Each wrong count is a database error, and on
    a route that usually works those errors make the throttle back off, so the
    blind sweep cost ~28 min of pauses on Juice Shop's search alone; the
    targeted probe cut the whole `--injection` scan from ~36 min to ~8 min with
    the same finding, and let the SQL class finish (command injection back to
    ~32 tests from ~12).
  - **Path-value injection** (`services/live_injection.py`): VAmPI's live
    harvest returns nothing, so the `/users/v1/{username}` candidate was never
    built. The stage now also feeds the known API-spec routes (path templates
    with `{...}`) as candidates, and the boolean proof confirms VAmPI's
    username SQLi. VAmPI Tier A 0/2 → 1/2. VAmPI precision rose because only
    the new true finding was added.

  Still missed without ZAP, out of scope for parameter injection: Juice Shop's
  DOM-XSS, browsable `/ftp` and `/encryptionkeys` listings, exposed `/metrics`,
  error-handling disclosure, whitelist-bypass open redirect, any-origin CORS,
  and support logs; VAmPI's user-enumeration (needs a login-oracle check).

**Precision meets the 60% target on Juice Shop with either answer key, and on
crAPI without ZAP only with the added entries. The Tier B targets (Juice Shop at
least 8/16, NodeGoat at least 3/6) are still not met, and the held-out app has
not improved.** The held-out app did not improve, so the
gains above may not carry over to other applications. Known gaps: most
server-rendered pages (NodeGoat), records addressed by a name rather than an id
(`PUT /users/{name}/password`), value tampering
(FK-BL013), response-only field injection (FK-MA002), signature-strip and
`crit` token checks, and the post-logout check.

## Safety

- The access suite seeds self-cleaning canaries and tracks every created
  object; it refuses to seed on a `production` target.
- Write, burst and race tests against `production` need an approval
  (`services/approvals.py`). Keep benchmark runs on staging.

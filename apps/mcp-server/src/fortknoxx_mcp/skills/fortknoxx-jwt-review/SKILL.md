---
name: fortknoxx-jwt-review
description: Review JSON Web Token verification and session handling. Use when FortKnoxx reports an unpinned-algorithm JWT verification in Python, jsonwebtoken or jose code, or a live authentication-bypass finding (FK-AB001 to FK-AB006) such as unauthenticated access, accepted alg none, stripped or flipped signature, unknown critical header accepted, or a token still valid after logout.
rule_ids:
  - fortknoxx-jwt-unpinned-alg-python
  - fortknoxx-jwt-unpinned-alg-jsonwebtoken
  - fortknoxx-jwt-unpinned-alg-jose
  - FK-AB001
  - FK-AB002
  - FK-AB003
  - FK-AB004
  - FK-AB005
  - FK-AB006
---

# FortKnoxx JWT review

## Quick workflow

1. Find every place a token is verified (search for `jwt.decode`, `jwt.verify`, `jwtVerify`, framework auth middleware).
2. For each call, read the algorithm argument. It must be a fixed allowlist chosen by the server.
3. Check that the key comes from server configuration and is the right type for that algorithm.
4. Check the required claims: `exp`, `iss`, `aud`, and a subject.
5. Check logout, password change and refresh handling for revocation.
6. Re-run the matching FK-AB test after the fix.

## Checklist

- [ ] The verifier passes an explicit algorithm allowlist (for example only `RS256` or only `HS256`), never the token's own `alg` header.
- [ ] `none` is not in any allowlist, and unsigned tokens are rejected before claims are read.
- [ ] A symmetric secret is never used with an algorithm family meant for public keys, and a public key is never accepted as an HMAC secret.
- [ ] Signature verification is on; no decode call uses an option that skips it (`verify_signature: False`, `jwt.decode` without verify, `ignoreExpiration`).
- [ ] `exp`, `iss` and `aud` are required and checked; clock skew leeway is small.
- [ ] Headers the verifier does not understand (`crit`, `jku`, `x5u`, `jwk`) are rejected or ignored, and keys are never fetched from URLs inside the token.
- [ ] Key ids (`kid`) are looked up in a fixed key set, not used to build file paths or queries.
- [ ] Access tokens are short lived; refresh tokens rotate; logout and password change revoke server-side (denylist or session version).
- [ ] Missing or malformed tokens on protected routes return 401 and never fall through to an anonymous handler.

## Defender view

Vulnerable (Python/PyJWT): the algorithm is not pinned.

```python
claims = jwt.decode(token, key, options={"verify_aud": False})
```

Safe: pinned algorithm, required claims, audience and issuer.

```python
claims = jwt.decode(
    token, PUBLIC_KEY, algorithms=["RS256"],
    audience="fortknoxx-api", issuer="https://id.example.com",
    options={"require": ["exp", "iss", "aud", "sub"]},
)
```

Vulnerable (Node/jsonwebtoken):

```js
const claims = jwt.verify(token, process.env.JWT_KEY);
```

Safe:

```js
const claims = jwt.verify(token, process.env.JWT_KEY, {
  algorithms: ["HS256"], issuer: "https://id.example.com", audience: "fortknoxx-api",
});
```

Vulnerable (jose): the key resolver or options accept any algorithm. Safe:

```js
const { payload } = await jwtVerify(token, publicKey, {
  algorithms: ["RS256"], issuer: ISSUER, audience: AUDIENCE, requiredClaims: ["exp", "sub"],
});
```

## Remediation

Wrap verification once and forbid direct decode calls elsewhere (a lint rule or the FortKnoxx jwt-unpinned-alg rules in CI).

```python
ALLOWED = ("RS256",)

def verify_access_token(token: str) -> dict:
    return jwt.decode(token, PUBLIC_KEY, algorithms=list(ALLOWED),
                      audience=AUD, issuer=ISS,
                      options={"require": ["exp", "iss", "aud", "sub"]})
```

For revocation, store a per-user `session_version` (or a token id denylist with a TTL equal to the token lifetime), include it in the token, and compare it on every request. Bump it on logout, password change and role change. Return one generic 401 for every verification failure.

## Notes for retest

- FK-AB001: call a protected route with no Authorization header. Expected: 401, empty body.
- FK-AB002 (alg none): resend the recorded token with the header algorithm set to `none` and no signature. Expected: 401.
- FK-AB003 (signature strip) and FK-AB004 (signature flip): resend the recorded token with the signature removed, then with one signature character changed. Expected: 401 for both.
- FK-AB005: resend a token whose header carries an unknown `crit` entry. Expected: 401.
- FK-AB006: log out, then replay the old token on a protected route. Expected: 401, and the same after a password change.
- For the static rules, the rule should no longer match once `algorithms=` (or equivalent) is present at the call site.

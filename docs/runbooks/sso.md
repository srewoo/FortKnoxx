# Runbook: single sign-on

**TL;DR.** Nobody can sign in: set `FORTKNOXX_ENV_TOKENS=enabled` and
`FORTKNOXX_UI_TOKEN_LOGIN=true`, restart the API, sign in with an API token. The reason a
sign-in was refused is in the address bar (`signin_error=`) and the audit trail.

Experimental. Run against Keycloak 26.3 only, without MFA; **not against Entra, Okta or
Google**. Try it on a test install first.

## Turn it on

1. At the provider, register a confidential web client with the redirect URI
   `https://<api host>/api/auth/oidc/callback`.
2. The UI and the API must be on the same site (same registrable domain, or both on
   localhost), or the browser will not send the session cookie.
3. Set, then restart the API:

   ```bash
   FORTKNOXX_EXPERIMENTAL=sso
   FORTKNOXX_OIDC_ISSUER=https://idp.example.com/realms/main
   FORTKNOXX_OIDC_CLIENT_ID=fortknoxx
   FORTKNOXX_OIDC_CLIENT_SECRET=...            # or _SECRET_FILE
   FORTKNOXX_OIDC_REDIRECT_URI=https://fortknoxx.example.com/api/auth/oidc/callback
   FORTKNOXX_PUBLIC_URL=https://fortknoxx.example.com    # where the UI is
   FORTKNOXX_INSECURE_COOKIES=false            # docker-compose defaults this to true
   FORTKNOXX_OIDC_BOOTSTRAP_ADMINS=sub:<your subject id>
   FORTKNOXX_OIDC_ROLE_MAP=[{"value":"appsec","role":"admin"},{"value":"devs","role":"developer"}]
   ```

   `ENCRYPTION_MASTER_KEY` must be set. The server refuses to start, and says why, when
   the settings do not add up. An unreachable provider does not stop it.
4. Sign in as the bootstrap admin. Under Settings, Users, give developers and auditors
   their repositories. People issue their own tokens under "My tokens".
5. Revoke old shared tokens, then remove the bootstrap list.
6. Optional: `FORTKNOXX_UI_TOKEN_LOGIN=false`, later `FORTKNOXX_ENV_TOKENS=disabled`
   (needs an active admin or a bootstrap entry; CI must use personal tokens first).

The role claim (`groups` by default, `FORTKNOXX_OIDC_ROLE_CLAIM`) is read from the ID
token. A map entry may name a `tenant`, which must exist and be active. Without a role
map, administrators assign roles by hand.

## Upgrading

With nothing set, only the browser session changes: sign in with your token once more.
Upgrade the API and the UI together. Bearer tokens are unaffected.

## A sign-in is refused

| `signin_error` | Do |
| --- | --- |
| `no_role` | No group of theirs is in the map, or the mapped tenant is unknown. Fix the map |
| `multiple_tenants` | Their groups map to two tenants. Remove one |
| `group_overage` | Entra sends too many groups: use app roles and `FORTKNOXX_OIDC_ROLE_CLAIM=roles` |
| `mfa_required` | The ID token shows no second factor. Check `amr`/`acr` with a test sign-in |
| `invalid_token` | Check the issuer, client id and the server clock; the API log has the reason |
| `provider_unreachable` | The API cannot reach the issuer. A private CA goes in `SSL_CERT_FILE` |
| `disabled` | Enable them under Settings, Users |

## Offboarding

Disable the person under Settings, Users, as well as at the provider. That ends their
sessions and revokes their tokens at once. Removal at the provider alone lets an open
session last up to 8 hours and a personal token up to 30 days. Enabling them again does
not restore tokens.

## Provider limits

- **Google** sends no group claim: assign roles by hand, and limit the app to your
  organisation or any Google account can create an account with no access. It does not
  support the MFA setting.
- **Entra** gives a different `sub` per application and its e-mail can change: use `sub:`
  bootstrap entries. It may send no `amr`; check before requiring MFA.

## Before calling this supported (not done)

Run sign-in, a refused group, sign-out and an MFA sign-in against one of Entra or Okta,
and record the versions here. Keycloak 26.3 passed on 2026-12-28, except MFA (not tried).

## Rollback

Unset `FORTKNOXX_OIDC_ISSUER` and restart. If going back to older code, first disable the
users who should lose access: older code does not check a token's owner.

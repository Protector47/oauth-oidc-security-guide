# 10. Migrating off implicit and ROPC

Related controls: OA-04, OA-05, OA-08, OA-27, OA-34.

Both migrations are routine now. The hard part is finding every client and every integration that still depends on the old flow.

## Find them

```bash
# From the client registrations kept in your repo
python -m oauthguard.config_lint --format json clients/*.yaml \
  | jq -r '.[] | select(.rule == "OAL004" or .rule == "OAL005") | "\(.client) \(.rule)"'
```

Also pull 30 days of token endpoint and authorization endpoint logs and group by client_id and grant_type or response_type. Registrations lie about what is used; logs do not.

## Implicit to authorization code + PKCE

1. **Pick the target pattern.** BFF for anything sensitive, browser only code + PKCE for the rest. See [05-browser-apps-and-bff.md](05-browser-apps-and-bff.md).
2. **Register a new client** (or update the existing one) with `grant_types: [authorization_code, refresh_token]`, `response_types: [code]`, `require_pkce: true`, `code_challenge_method: S256`, and refresh rotation.
3. **Update the app.** Most OIDC client libraries switch with a config change (`response_type: code`). Remove fragment parsing code and anything that reads tokens from `window.location.hash`.
4. **Replace silent renew in hidden iframes.** It depends on third party cookies, which browsers now block. Use refresh tokens with rotation, or move to a BFF.
5. **Ship behind a flag**, watch error rates, then remove `implicit` from the client registration.
6. **Turn implicit off at the server** once no client uses it.

## ROPC to the right flow

Find out who the actor is first.

| Today | Actor | Move to |
| --- | --- | --- |
| Mobile or SPA posting username and password to the token endpoint | User | Authorization code + PKCE in the system browser |
| CLI asking for the password | User | Device grant or browser + loopback redirect |
| Backend job using a service account's password | Service | Client credentials on a dedicated client |
| Integration test logging in as a test user | Test harness | Client credentials against a test API audience, or a test IdP |
| Legacy app that cannot be changed | User | Put it behind a proxy that does code flow, and plan a replacement |

Steps:

1. Inventory every client using the password grant and every account used with it.
2. For service accounts used with ROPC, create a client credentials client, migrate, then disable interactive sign in for the account.
3. For user facing apps, ship code + PKCE. Users get MFA and passkeys on the way.
4. Remove `password` from each client, then disable the grant at the server.

## Things that go wrong

- Hardcoded redirect URIs in old apps that do not match exactly. Fix the app; do not loosen matching.
- Mobile apps on old versions still calling ROPC. Set a minimum supported version and block old versions at the API gateway before turning the grant off.
- Load tests and monitoring scripts using ROPC. Find them in the logs before they page someone at 3 AM.

## Done means

- `config_lint` reports no OAL004 or OAL005 on any registration.
- Authorization server metadata does not list `token` in response_types_supported and does not list `password` in grant_types_supported.
- Token endpoint logs show zero password grants for 30 days.

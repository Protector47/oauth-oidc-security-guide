# 09. Logging and detection

Controls: OA-53 to OA-56.

For defenders: what to log, what never to log, and the detections worth building first.

## What to log (OA-53)

Authorization server events:

| Event | Fields |
| --- | --- |
| Authorization request accepted or rejected | client_id, redirect_uri, scopes requested, response_type, error code, IP, user agent |
| Code issued and redeemed | client_id, sub, code id (hash), redemption result |
| Token issued | client_id, sub, grant_type, scopes, jti, cnf present, lifetimes |
| Refresh | client_id, sub, family id, old jti, new jti, result |
| Refresh reuse | client_id, sub, family id, IPs of both uses |
| Revocation | who revoked, which family or jti, reason |
| Client created or changed | actor, client_id, diff of redirect URIs, grants, scopes, auth method |
| Consent granted or revoked | sub, client_id, scopes |

Resource server events: request id, client_id, sub, jti, route, decision, and a reason code on rejection.

## What never to log

Access tokens, refresh tokens, ID tokens, authorization codes, PKCE verifiers, client secrets, client assertions, DPoP proofs, and the raw `Authorization` header. Redact in middleware before the logger sees the request, and in error handlers and APM integrations, which often capture headers by default.

Search for leaks regularly:

```text
"Authorization: Bearer" OR "eyJhbGci" OR "refresh_token=" OR "code_verifier="
```

Any hit is a finding and the token is treated as exposed (see [templates/leaked-token-runbook.md](../templates/leaked-token-runbook.md)).

## Detections

### Refresh token and code reuse (OA-54)

The highest value OAuth detection. A reused refresh token means a copy exists somewhere. Alert on every occurrence with user, client, both IPs, and both user agents. Triage: if the IPs and devices are the same and within seconds, it is probably a client race bug; otherwise treat it as theft and start the runbook.

Authorization code reuse is rarer and also points at interception.

### Client authentication and redirect anomalies (OA-55)

- invalid_client spike for one client: secret leaked and being tried, or a deploy rolled out the wrong secret.
- redirect_uri mismatch spike: probing for loose matching, or a broken release.
- invalid_grant spike on refresh: mass revocation or client bug; check for reuse events alongside.
- New client, new redirect URI, new grant type, consent skip enabled, or a high risk scope granted: alert to the IdP owner every time. These changes are how consent phishing and persistence get set up.

### Resource server validation failures (OA-56)

Use fixed reason codes so you can count them:

```text
expired | bad_signature | alg_not_allowed | header_key_param | unknown_kid |
iss_mismatch | aud_mismatch | typ_mismatch | lifetime_exceeded | dpop_invalid | scope_missing
```

`expired` is noise. `alg_not_allowed` and `header_key_param` should be zero in normal traffic; alert on any. `bad_signature` and `unknown_kid` above baseline after a key rotation are expected for a few minutes; outside that, investigate. `aud_mismatch` from one client usually means a token meant for another API is being replayed against yours.

### Other signals worth a dashboard

- Device code approvals where the approving IP is far from the polling IP.
- Tokens used from many countries within a short period for one jti family.
- Client credentials tokens used outside the client's normal source network.

## Retention

Keep authorization server and resource server security events for at least 12 months, or longer if regulation requires. Refresh token families can live for 90 days, so investigation windows need to cover that.

## Review questions

- Can you answer "which tokens did client X get for user Y last week" from logs?
- Is there an alert for refresh token reuse, and who receives it?
- When did someone last search the log platform for bearer tokens?

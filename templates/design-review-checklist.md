# OAuth / OIDC design review checklist

Copy this into the design review ticket. Answer every line with yes, no, or n/a and a link to evidence. Any "no" on a critical item blocks release until fixed or accepted by the security owner.

System: \_\_\_ Owner: \_\_\_ Reviewer: \_\_\_ Date: \_\_\_

## Flows and clients

- [ ] Each client uses the flow that matches the actor (user: code + PKCE, service: client credentials, device: device grant). OA-01, OA-02, OA-03
- [ ] No implicit grant, no token response types. OA-04 (critical)
- [ ] No password grant. OA-05 (critical)
- [ ] Public clients (SPA, mobile, desktop) have no secret. OA-15
- [ ] Confidential clients use private_key_jwt or mTLS, or have a recorded exception. OA-14
- [ ] One client per app per environment, with explicit grants and scopes. OA-16
- [ ] `python -m oauthguard.config_lint` passes on the registration files. Attach output.

## Authorization request and callback

- [ ] Redirect URIs registered exactly, https or loopback IP, no wildcards. OA-06, OA-07 (critical)
- [ ] PKCE S256 enforced by the server for every client. OA-08, OA-09 (critical)
- [ ] state bound to session, checked before code exchange, single use. OA-10
- [ ] nonce sent and checked for OIDC. OA-11
- [ ] iss checked in the authorization response if more than one IdP. OA-12
- [ ] Post login return path is relative and stored server side.

## Tokens

- [ ] APIs verify signatures with a library and an explicit alg allowlist, no none, no HS and RS mix. OA-19, OA-20, OA-21 (critical)
- [ ] Keys come from the configured issuer JWKS only, rotation handled by kid. OA-22
- [ ] iss and aud checked, aud specific to this API. OA-23 (critical)
- [ ] Leeway 300 seconds or less, maximum lifetime enforced. OA-24
- [ ] APIs reject ID tokens; client validates ID tokens fully. OA-25, OA-26
- [ ] Access token lifetime: \_\_\_ minutes. Refresh absolute: \_\_\_ days, idle: \_\_\_. OA-29, OA-30
- [ ] Refresh rotation and reuse detection on public clients. OA-27, OA-28 (critical)
- [ ] Sender constrained tokens (DPoP or mTLS) for high value APIs or public clients. OA-31, OA-32
- [ ] Revocation on logout, password reset, account disable. OA-33

## Browser and mobile

- [ ] SPA uses a BFF, or the reason it does not is written down. OA-34
- [ ] Session cookie: `__Host-` prefix, HttpOnly, Secure, SameSite. CSRF header on BFF routes. OA-35
- [ ] No tokens in web storage or URLs. OA-36
- [ ] CORS exact origins only; CSP without unsafe-inline. OA-37
- [ ] Mobile login in system browser; claimed https redirects; tokens in Keychain or Keystore. OA-38, OA-39, OA-40

## APIs

- [ ] Every route declares scopes; undeclared routes fail closed. OA-41
- [ ] Object level authorization on every load by id. OA-42 (critical)
- [ ] Distinct audience per API; no user token passthrough downstream. OA-43
- [ ] Introspection authenticated, cache bounded, fails closed. OA-44
- [ ] Scope list reviewed for catch all and admin scopes. OA-45

## Operations

- [ ] Token events logged without token values. OA-53
- [ ] Alerts for refresh reuse, client auth failures, client config changes. OA-54, OA-55
- [ ] API rejection reason codes exported as metrics. OA-56
- [ ] Leaked token runbook reviewed with on call. templates/leaked-token-runbook.md

## Decision

- [ ] Approved
- [ ] Approved with exceptions (list below with owner and due date)
- [ ] Not approved

Exceptions:

| Control | Reason | Compensating control | Owner | Due |
| --- | --- | --- | --- | --- |
| | | | | |

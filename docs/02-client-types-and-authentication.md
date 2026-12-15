# 02. Client types and client authentication

Controls: OA-14 to OA-18.

## Public or confidential

A confidential client runs on infrastructure you control and can keep a credential: a server rendered web app, a BFF, a backend job. A public client runs on a user's device: a SPA, a mobile app, a desktop app, a CLI. Code shipped to a device can be read, so a public client has no secret worth the name (OA-15).

Register public clients with `token_endpoint_auth_method: none` and compensate with PKCE (OA-08), refresh token rotation (OA-27), and DPoP where you can (OA-31). Do not try to hide a secret in the mobile binary or the JS bundle. Someone will pull it out with standard tooling, and then the IdP treats every caller as the trusted client.

The linter flags secret based auth on public clients and `none` on web or service clients as OAL011.

## Confidential client authentication (OA-14)

Ranked, best first:

1. `private_key_jwt` (RFC 7523) with the key in a KMS or HSM and a published jwks_uri.
2. `tls_client_auth` or `self_signed_tls_client_auth` (RFC 8705). Pairs well with mTLS bound tokens (OA-32).
3. `client_secret_basic` for low risk internal clients, with a recorded exception and a rotation date.

`client_secret_jwt` uses an HMAC over a shared secret. It has the storage problems of a secret and the complexity of a JWT. Do not use it for new clients.

A private_key_jwt assertion:

```json
{
  "iss": "orders-api-prod",
  "sub": "orders-api-prod",
  "aud": "https://idp.example.com",
  "jti": "5f0d2c1e-8a4b-4b7e-9d0a-3f1e2b6c7d8a",
  "iat": 1765776000,
  "exp": 1765776060
}
```

Set aud to the authorization server issuer identifier. RFC 9700 and FAPI 2.0 moved toward the issuer value instead of the token endpoint URL to close audience confusion between servers.

### What the authorization server must check (OA-17)

- iss and sub equal client_id.
- aud is its own issuer identifier.
- exp is in the future and not far away (a few minutes at most).
- jti has not been seen before within the assertion lifetime. This needs a replay cache.
- Signature with a key from that client's registered JWKS, with the alg allowlist from [03-token-validation.md](03-token-validation.md).

If you run the authorization server, test each of these. If you buy one, ask the vendor for the replay behavior.

## One client per app per environment (OA-16)

Shared clients cause most of the messy findings in OAuth reviews: a staging app with production redirect URIs, a secret that nobody can rotate because four services use it, scopes that are the union of everyone's needs.

Each registration has:

- an owner team and a contact,
- one environment,
- explicit grant_types and response_types,
- exact redirect URIs,
- an allowed scope list, with out of list requests rejected as invalid_scope,
- lifetimes for access and refresh tokens.

Use [templates/client-registration-request.md](../templates/client-registration-request.md) for new clients and changes, and run the linter on the registration file in CI.

## Storing and rotating client credentials (OA-18)

- Secrets and private keys come from the secret manager at runtime. Not in the repo, not in the image, not in a Helm values file.
- With private_key_jwt and a jwks_uri, rotation is: publish the new key, switch signing to it, remove the old key after the assertion lifetime. No coordination with the IdP team.
- With client secrets, the IdP must support two active secrets during rotation. If it does not, plan a short maintenance window and write it down.
- After any exposure, rotate first and investigate second. [templates/leaked-token-runbook.md](../templates/leaked-token-runbook.md) covers client credentials too.

## Review questions

- Which clients are public and which are confidential? Does the registration match?
- Which confidential clients still use a shared secret, and why?
- Does the authorization server keep a jti replay cache for assertions?
- Can each client credential be rotated without an outage? When was it last done?

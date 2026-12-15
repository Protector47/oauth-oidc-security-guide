# 04. Refresh tokens and sender constrained tokens

Controls: OA-27 to OA-33.

Access tokens are short lived and usually cannot be recalled. Refresh tokens are long lived and can. Most of the work here is making refresh tokens safe to hold on a device and making stolen access tokens useless.

## Lifetimes (OA-29, OA-30)

Starting points that work for most teams:

| Token | Consumer app | Workforce app | Admin console or payments |
| --- | --- | --- | --- |
| Access token | 15 to 60 min | 15 to 60 min | 5 to 10 min |
| Refresh token idle timeout | 14 days | 24 hours | 1 hour |
| Refresh token absolute lifetime | 30 to 90 days | 7 to 30 days | 8 to 12 hours |

The linter flags access tokens over an hour (OAL008) and refresh tokens with no absolute lifetime or over 90 days (OAL010). APIs also enforce a maximum lifetime (OA-24), so a client config mistake does not become a day long bearer token.

## Rotation (OA-27)

Every refresh returns a new refresh token and the old one stops working. Required for public clients unless refresh tokens are sender constrained (RFC 9700 section 2.2.2). The linter reports a public client with refresh_token and no rotation or DPoP as OAL009.

Client side gotchas:

- Two tabs or two threads refreshing at once will present the same token twice and trip reuse detection. Serialize refresh in one place (a shared worker, a mutex in the mobile token store, the BFF).
- Write the new refresh token before using the new access token. If the app crashes in between, the user should not be logged out.

## Reuse detection (OA-28)

When a rotated refresh token is presented again, someone has a copy. The server cannot know whether it is the user or the attacker, so it revokes the whole family: every refresh token descended from the original grant, plus the session.

A grace window of a few seconds for retries is fine if it is limited to the same client and, with DPoP, the same key. Emit a security event every time (OA-54) and send it to the SIEM. It is a high signal alert.

## Revocation (OA-33)

- On logout, the client calls the revocation endpoint (RFC 7009) for the refresh token.
- On password reset, MFA reset, and account disable, the authorization server revokes all refresh tokens for the user.
- APIs doing high risk actions (payouts, role changes, data export) check token status through introspection or a short lived revocation list, because a JWT stays valid until exp.

## Sender constrained tokens

A bearer token works for whoever holds it. Sender constraining binds the token to a key, so a copy from logs, storage, or a proxy is not enough.

### DPoP (OA-31)

Fits public clients (SPAs, mobile) and confidential clients without certificates. The client creates a key pair, keeps the private key non exportable, and sends a proof JWT with each token request and API call.

```http
GET /v1/orders HTTP/1.1
Host: api.example.com
Authorization: DPoP eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCJ9...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Li4ufX0...
```

The resource server checks, in order:

1. The proof is a JWT with `typ: dpop+jwt`, an asymmetric alg from the allowlist, and a public `jwk` in the header (no private members).
2. The signature verifies with that jwk.
3. `htm` equals the request method, `htu` equals the request URL without query and fragment.
4. `iat` is within a short window (for example 60 seconds), and `jti` has not been seen within that window.
5. `ath` equals base64url(SHA-256(access token)).
6. The JWK thumbprint (RFC 7638) of the proof key equals `cnf.jkt` in the access token.
7. If the server issues DPoP nonces, `nonce` matches.

Use a library for this. Tokens with cnf.jkt must be rejected when presented with the Bearer scheme.

### mTLS bound tokens (OA-32)

Fits service to service calls where clients already have certificates. The token carries `cnf: {"x5t#S256": "..."}`. The resource server computes the SHA-256 thumbprint of the client certificate on the TLS connection and compares.

When TLS ends at a load balancer, the proxy forwards the certificate in a header. Strip that header from all external requests at the edge, or anyone can set it (RFC 9700 section 4.13).

## Review questions

- What are the access and refresh lifetimes per client, and who chose them?
- Do public clients get refresh tokens, and with rotation or DPoP?
- What happens on refresh token reuse? Show the event in the SIEM.
- Which APIs check revocation for high risk actions?
- Is any API accepting DPoP bound tokens as plain bearer tokens?

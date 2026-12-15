# 08. Authorization server operators

Controls: OA-46 to OA-52.

This is for teams that run an authorization server: Keycloak, an OIDC library inside your own service, or a hosted IdP you configure for customer facing apps. Workforce tenant settings (Entra ID, Okta conditional access, MFA policy) are covered in [identity-hardening-guide](https://github.com/Protector47/identity-hardening-guide). Here the focus is what your authorization server offers to client developers.

## Baseline server settings

| Setting | Value |
| --- | --- |
| Grants offered | authorization_code, refresh_token, client_credentials, device_code only where needed |
| response_types_supported | code (plus id_token only for legacy OIDC clients being migrated) |
| code_challenge_methods_supported | S256 |
| PKCE | Required for every client |
| Redirect URI matching | Exact string, loopback port exception only |
| authorization_response_iss_parameter_supported | true (RFC 9207) |
| token_endpoint_auth_methods_supported | private_key_jwt, tls_client_auth, none (public clients) |
| Authorization code lifetime | 60 seconds or less, single use |
| Refresh tokens | Rotation, reuse detection, absolute and idle lifetime |
| Access token format | JWT with typ at+jwt, or opaque with introspection |
| Signing algorithms | One asymmetric family, e.g. PS256 or ES256 |

## PAR and signed requests (OA-46, OA-47)

PAR (RFC 9126) moves the authorization request to an authenticated back channel POST. The browser only carries `client_id` and a `request_uri`. Benefits: parameters cannot be tampered with in the browser, request size limits stop mattering, and the server authenticates the client before the user sees anything.

```http
POST /par HTTP/1.1
Host: idp.example.com
Content-Type: application/x-www-form-urlencoded

response_type=code&client_id=payments-web-prod
&redirect_uri=https%3A%2F%2Fpay.example.com%2Fcallback
&scope=openid%20payments.initiate&state=...&code_challenge=...&code_challenge_method=S256
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=eyJ...
```

Response: `{"request_uri": "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c", "expires_in": 60}`.

Turn on `require_pushed_authorization_requests` for payment, admin, and data export clients.

For regulated or high value flows, adopt the FAPI 2.0 Security Profile as a whole instead of picking pieces: PAR, PKCE S256, confidential clients with private_key_jwt or mTLS, sender constrained tokens (DPoP or mTLS), iss in the authorization response, and short code lifetimes. JAR (RFC 9101) adds signed request objects when you need non repudiation of the request. Run the OpenID Foundation conformance suite in a test environment to prove it.

## Consent (OA-48)

- Show the verified client name, the publisher, the redirect domain, and each scope in plain language.
- Third party clients always show consent. High risk scopes (mail, files, admin) need admin approval.
- Only an explicit list of first party clients may skip consent.
- Users can see and revoke grants in their account settings.

## Signing keys (OA-49)

- Generate and use signing keys in a KMS or HSM. The private key never leaves it.
- Rotation: publish the new public key in the JWKS, wait for the longest cache TTL your resource servers use, start signing with it, keep the old public key until every token signed with it has expired, then remove it.
- Emergency rotation (key exposure): remove the old key at once and accept the outage. Rehearse it twice a year.
- The JWKS must only hold public keys. A test that checks for `d`, `p`, `q`, and `k` members in the published JWKS is cheap.

## Logout (OA-50)

- RP initiated logout: clients redirect to `end_session_endpoint` with `id_token_hint` and a registered `post_logout_redirect_uri`. Match it exactly, like redirect URIs.
- Back channel logout: the server POSTs a signed logout token to each client's `backchannel_logout_uri`. Clients validate it like an ID token (iss, aud, iat, jti, events claim, no nonce) and end the session matching sid or sub.
- Front channel logout depends on third party cookies in iframes and is unreliable in current browsers. Do not depend on it.

## Client registration (OA-51)

- Turn off open dynamic registration. If you need it, require an initial access token or a signed software statement, and apply the same rules as manual registration.
- Keep client registrations in a repo as YAML or JSON and apply them with IaC. Run `python -m oauthguard.config_lint` in CI on every change.
- Changes to redirect URIs, grant types, and scopes get a reviewer from the IdP owner team.

## Metadata (OA-52)

Publish RFC 8414 or OIDC discovery metadata. Clients fetch it from the configured issuer and check that the `issuer` value inside equals the configured one. Hardcoded endpoint URLs drift and skip the issuer check.

## Review questions

- Which grants and response types does the server offer at all?
- Is PKCE enforced server side for every client?
- Where are the signing keys, and when were they last rotated?
- Who can create a client or add a redirect URI, and is it logged?
- Which clients skip consent?

# Control index

Generated from `controls/*.yaml` by `scripts/build_index.py`. Do not edit by hand.

| ID | Domain | Severity | Control | Guide |
| --- | --- | --- | --- | --- |
| OA-01 | Flow and grant selection | critical | Use the authorization code grant for every client that acts for a user | [01-flow-selection.md](01-flow-selection.md) |
| OA-02 | Flow and grant selection | high | Restrict client credentials to machine to machine calls on dedicated clients | [01-flow-selection.md](01-flow-selection.md) |
| OA-03 | Flow and grant selection | medium | Use the device authorization grant only for input constrained devices | [01-flow-selection.md](01-flow-selection.md) |
| OA-04 | Flow and grant selection | critical | Disable the implicit grant and response types that return tokens in the front channel | [01-flow-selection.md](01-flow-selection.md) |
| OA-05 | Flow and grant selection | critical | Disable the resource owner password credentials grant | [01-flow-selection.md](01-flow-selection.md) |
| OA-06 | Authorization request and response | critical | Register exact redirect URIs and match them by exact string comparison | [01-flow-selection.md](01-flow-selection.md) |
| OA-07 | Authorization request and response | high | Use https redirect URIs, loopback IPs for native apps, and no fragments | [01-flow-selection.md](01-flow-selection.md) |
| OA-08 | Authorization request and response | critical | Require PKCE for every authorization code client, including confidential clients | [01-flow-selection.md](01-flow-selection.md) |
| OA-09 | Authorization request and response | high | Accept only S256 as the PKCE code challenge method | [01-flow-selection.md](01-flow-selection.md) |
| OA-10 | Authorization request and response | high | Bind state to the user session and use it once | [01-flow-selection.md](01-flow-selection.md) |
| OA-11 | Authorization request and response | high | Send and check nonce on every OIDC authentication request | [01-flow-selection.md](01-flow-selection.md) |
| OA-12 | Authorization request and response | medium | Defend against mix-up when a client talks to more than one authorization server | [01-flow-selection.md](01-flow-selection.md) |
| OA-13 | Authorization request and response | high | Make authorization codes single use, short lived, and bound to client and redirect URI | [01-flow-selection.md](01-flow-selection.md) |
| OA-14 | Client types and authentication | high | Authenticate confidential clients with private_key_jwt or mutual TLS | [02-client-types-and-authentication.md](02-client-types-and-authentication.md) |
| OA-15 | Client types and authentication | high | Register SPAs and native apps as public clients with no secret | [02-client-types-and-authentication.md](02-client-types-and-authentication.md) |
| OA-16 | Client types and authentication | medium | Give every app one client per environment with only the grants and scopes it needs | [02-client-types-and-authentication.md](02-client-types-and-authentication.md) |
| OA-17 | Client types and authentication | high | Validate client assertions strictly at the authorization server | [02-client-types-and-authentication.md](02-client-types-and-authentication.md) |
| OA-18 | Client types and authentication | medium | Store client credentials in a secret store and rotate them without downtime | [02-client-types-and-authentication.md](02-client-types-and-authentication.md) |
| OA-19 | Token validation | critical | Verify JWT signatures with a maintained library and an explicit algorithm allowlist | [03-token-validation.md](03-token-validation.md) |
| OA-20 | Token validation | critical | Reject unsigned tokens and alg none | [03-token-validation.md](03-token-validation.md) |
| OA-21 | Token validation | critical | Bind each verification key to one algorithm so HS and RS cannot be confused | [03-token-validation.md](03-token-validation.md) |
| OA-22 | Token validation | high | Load keys only from the configured issuer JWKS and handle rotation by kid | [03-token-validation.md](03-token-validation.md) |
| OA-23 | Token validation | critical | Check iss by exact match and aud against this API's identifier | [03-token-validation.md](03-token-validation.md) |
| OA-24 | Token validation | high | Enforce exp, nbf, and iat with a small clock skew and a maximum lifetime | [03-token-validation.md](03-token-validation.md) |
| OA-25 | Token validation | high | Accept only access tokens at APIs and only ID tokens at the client | [03-token-validation.md](03-token-validation.md) |
| OA-26 | Token validation | high | Validate ID tokens fully at the client | [03-token-validation.md](03-token-validation.md) |
| OA-27 | Refresh tokens and sender constrained tokens | critical | Rotate refresh tokens for public clients on every use | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-28 | Refresh tokens and sender constrained tokens | high | Revoke the whole refresh token family when an old refresh token is reused | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-29 | Refresh tokens and sender constrained tokens | medium | Set absolute and idle lifetimes on refresh tokens | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-30 | Refresh tokens and sender constrained tokens | medium | Keep access token lifetimes short | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-31 | Refresh tokens and sender constrained tokens | high | Sender constrain tokens for public clients with DPoP where the stack supports it | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-32 | Refresh tokens and sender constrained tokens | medium | Use mTLS bound tokens for confidential clients on high value APIs | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-33 | Refresh tokens and sender constrained tokens | high | Revoke tokens on logout, password reset, and account disable | [04-refresh-and-sender-constrained-tokens.md](04-refresh-and-sender-constrained-tokens.md) |
| OA-34 | Browser apps and BFF | high | Use a backend for frontend for SPAs that handle sensitive data | [05-browser-apps-and-bff.md](05-browser-apps-and-bff.md) |
| OA-35 | Browser apps and BFF | high | Protect the BFF session cookie and add CSRF protection to BFF endpoints | [05-browser-apps-and-bff.md](05-browser-apps-and-bff.md) |
| OA-36 | Browser apps and BFF | high | Keep tokens out of localStorage, sessionStorage, and URLs | [05-browser-apps-and-bff.md](05-browser-apps-and-bff.md) |
| OA-37 | Browser apps and BFF | high | Limit CORS on token and API endpoints to exact origins and run a strict CSP | [05-browser-apps-and-bff.md](05-browser-apps-and-bff.md) |
| OA-38 | Mobile and native apps | high | Run the authorization request in the system browser, not an embedded webview | [06-mobile-and-native-apps.md](06-mobile-and-native-apps.md) |
| OA-39 | Mobile and native apps | medium | Prefer claimed https redirect URIs and use reverse domain custom schemes otherwise | [06-mobile-and-native-apps.md](06-mobile-and-native-apps.md) |
| OA-40 | Mobile and native apps | high | Store tokens in Keychain or Keystore and ship no secrets in the binary | [06-mobile-and-native-apps.md](06-mobile-and-native-apps.md) |
| OA-41 | APIs and resource servers | high | Enforce scopes on every endpoint and deny by default | [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |
| OA-42 | APIs and resource servers | critical | Check object level authorization in the API, not just scopes | [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |
| OA-43 | APIs and resource servers | high | Give each API its own audience and do not pass user tokens downstream | [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |
| OA-44 | APIs and resource servers | medium | Introspect opaque tokens with client authentication and bounded caching | [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |
| OA-45 | APIs and resource servers | medium | Design scopes around least privilege and keep consent meaningful | [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |
| OA-46 | Authorization server operation | medium | Use pushed authorization requests for confidential clients and require them for high value flows | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-47 | Authorization server operation | medium | Use signed request objects or FAPI 2.0 where request integrity matters | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-48 | Authorization server operation | high | Show the real client identity and scopes on consent and never auto approve third party clients | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-49 | Authorization server operation | high | Keep signing keys in KMS or HSM and rotate them with overlap | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-50 | Authorization server operation | medium | Support RP initiated and back channel logout and end server side sessions | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-51 | Authorization server operation | high | Lock down dynamic client registration and review client changes | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-52 | Authorization server operation | medium | Publish authorization server metadata and have clients consume it from config | [08-authorization-server-operators.md](08-authorization-server-operators.md) |
| OA-53 | Logging and detection | high | Log token lifecycle events without logging token values | [09-logging-and-detection.md](09-logging-and-detection.md) |
| OA-54 | Logging and detection | high | Alert on refresh token reuse and authorization code reuse | [09-logging-and-detection.md](09-logging-and-detection.md) |
| OA-55 | Logging and detection | medium | Alert on client authentication failures, redirect mismatches, and client config changes | [09-logging-and-detection.md](09-logging-and-detection.md) |
| OA-56 | Logging and detection | medium | Count resource server validation failures by reason and alert on forgery signals | [09-logging-and-detection.md](09-logging-and-detection.md) |

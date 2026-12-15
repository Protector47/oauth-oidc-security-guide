# 05. Browser apps and the BFF pattern

Controls: OA-34 to OA-37.

There is no safe place in the browser for a token that script can read. XSS, a compromised npm dependency, or a malicious extension can read localStorage, sessionStorage, IndexedDB, and JS memory. The question is what an attacker gets when that happens.

## Three patterns, in order of preference

| Pattern | Where tokens live | What XSS gets | Use for |
| --- | --- | --- | --- |
| Backend for frontend (BFF) | Server side, keyed by session | Can make requests while the user has the page open; cannot take tokens away | Admin, finance, health, PII, anything you would hate to explain |
| Token mediating backend | Access token in browser memory, refresh token on the server | Short lived access token | Apps that must call APIs directly from the browser |
| Browser only public client | Both in the browser, ideally in a worker, with DPoP | Refresh token unless DPoP keys are non extractable | Low risk apps with no backend |

This follows the IETF draft on OAuth for browser based apps. Default to the BFF (OA-34).

## BFF design

```text
Browser (SPA)  --cookie-->  BFF (confidential client)  --access token-->  APIs
                                 |
                                 +--code flow + PKCE + private_key_jwt--> IdP
```

- The BFF runs the authorization code flow as a confidential client and holds tokens in a server side store keyed by session id.
- The SPA calls `/bff/api/...` on the same site. The BFF adds the access token and forwards.
- The BFF refreshes tokens. The browser never sees them.

### Cookie and CSRF settings (OA-35)

```http
Set-Cookie: __Host-session=9c1f...; Path=/; Secure; HttpOnly; SameSite=Strict
```

- `__Host-` forces Secure, Path=/, and no Domain attribute, so a sibling subdomain cannot set or overwrite it.
- SameSite=Strict if the app is never entered from a cross site link while signed in, otherwise Lax.
- State changing BFF routes require a custom header such as `X-CSRF: 1`. A cross site form cannot set it and CORS blocks script from other origins.
- Rotate the session id at sign in. End the server side session when the refresh token's absolute lifetime ends.

## If tokens must be in the browser (OA-36)

- Keep them in memory, ideally inside a Web Worker or service worker that performs API calls, never in localStorage or sessionStorage.
- Short lived access tokens. Refresh rotation on (OA-27).
- DPoP with a key created by WebCrypto with `extractable: false`, stored in IndexedDB. XSS can still use the key while the page is open, but cannot copy it.
- Never put tokens in URLs. Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.

## CORS and CSP (OA-37)

- APIs and the token endpoint allow exact origins. Never reflect the Origin header and never combine `*` with credentials. The linter flags wildcard origins as OAL014.
- Ship a CSP with nonces or hashes for scripts, no `unsafe-inline`, `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors` set. XSS defeats every browser token pattern, so CSP belongs in the OAuth design review.

## Review questions

- Can any script on the page read an access or refresh token? Check dev tools, not the design doc.
- What are the session cookie attributes?
- How are BFF routes protected from CSRF?
- Is there a CSP, and does it allow inline script?

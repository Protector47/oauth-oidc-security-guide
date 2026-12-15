# 01. Flow selection and the authorization request

Controls: OA-01 to OA-13.

Most OAuth incidents I have reviewed did not involve broken crypto. They involved the wrong flow for the client, a redirect URI that matched more than it should, or a callback that skipped the state check. Get these right first.

## Pick the flow from the actor, not the platform

Ask one question: who is acting?

| Actor | Flow | Notes |
| --- | --- | --- |
| A user, in any app (web, SPA, mobile, desktop, CLI with a browser) | Authorization code + PKCE (OA-01) | Refresh tokens with rotation for public clients |
| A user on a device with no browser or keyboard (TV, console, headless CLI) | Device authorization grant (OA-03) | Short user code lifetime, clear approval page |
| A service with no user | Client credentials (OA-02) | Dedicated client, narrow scopes |
| A service acting for a user it already has a token for | Token exchange (RFC 8693) | See [07-apis-and-resource-servers.md](07-apis-and-resource-servers.md) |

Two flows are off the table:

- **Implicit** (OA-04). Tokens in the URL fragment, no PKCE, no refresh rotation. RFC 9700 section 2.1.2 says do not use it. SPAs moved to code + PKCE years ago.
- **Resource owner password credentials** (OA-05). The app sees the password. MFA, passkeys, and conditional access stop working. RFC 9700 section 2.4 says it must not be used.

If you have either today, [10-migrating-off-implicit-and-ropc.md](10-migrating-off-implicit-and-ropc.md) has the migration plan.

Keep machine and user clients separate (OA-02). A client with both client_credentials and authorization_code can mint tokens under the same identity users consented to, and your audit log cannot tell a batch job from a person. The linter flags this as OAL013.

The device grant (OA-03) is fine for a TV. It is also the flow used in device code phishing: someone starts the flow, sends the code to a target, and the target approves a session for the attacker. Keep the grant to clients that need it, keep user codes short lived, and put a plain warning on the approval page.

## The authorization request

A minimal, correct request from a confidential web client:

```http
GET /authorize?response_type=code
  &client_id=orders-web-prod
  &redirect_uri=https%3A%2F%2Forders.example.com%2Fcallback
  &scope=openid%20orders.read
  &state=Jm3b9X...
  &nonce=Q7pL0d...
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256 HTTP/1.1
Host: idp.example.com
```

For confidential clients that support it, send this through PAR instead and put only request_uri in the browser (OA-46).

### Redirect URIs (OA-06, OA-07)

The authorization server compares redirect_uri with the registered list by exact string match. That is the whole rule. Things that have caused code theft in real deployments:

- `https://*.example.com/callback`, where one forgotten subdomain is takeover material.
- Prefix or path matching, so any path under the registered one passes, including a path that reaches an open redirect.
- The client has an open redirect anywhere under the registered path.
- The authorization server redirects to an unregistered URI when it returns an error.

Use https everywhere. Native apps may use http on `127.0.0.1` or `[::1]` with a dynamic port (RFC 8252 section 7.3). Use the IP literal, not `localhost`. No fragments, no userinfo.

The linter checks all of this. OAL001 (wildcards), OAL002 (http on non loopback), OAL003 (fragments, userinfo, localhost), OAL016 (code client with no redirect URIs).

### PKCE (OA-08, OA-09)

Require PKCE on every authorization code client, confidential ones included. For a confidential client PKCE also stops authorization code injection, where an attacker pushes a stolen code into their own session with the real client (RFC 9700 section 4.5).

Only S256. With plain, the challenge equals the verifier, so anyone who sees the request URL can redeem the code. Also reject requests that send a code_challenge with no method, since some servers default that to plain (PKCE downgrade, RFC 9700 section 4.8).

```python
import base64, hashlib, secrets

verifier = secrets.token_urlsafe(64)            # 86 chars, within the 43 to 128 limit
challenge = base64.urlsafe_b64encode(
    hashlib.sha256(verifier.encode("ascii")).digest()
).rstrip(b"=").decode("ascii")
```

Store the verifier server side with the session, or in an encrypted HttpOnly cookie scoped to the callback path.

### state and nonce (OA-10, OA-11)

state protects the callback from CSRF. Bind it to the session that started the flow, compare it before you exchange the code, and delete it after one use. RFC 9700 allows PKCE to carry CSRF protection when the server is known to enforce PKCE, but keeping state costs nothing and it is also where you store the expected issuer and the return path.

nonce goes into the ID token. Check it on every OIDC response. Without it a captured ID token can be replayed into another session.

The return path is a common open redirect. Store it in the session keyed by state, and only accept relative paths that start with a single `/`.

### Mix-up (OA-12)

If your client offers more than one IdP (social login buttons, per tenant IdPs), a malicious IdP can trick it into sending a code from the honest IdP to the attacker's token endpoint. Fix: the authorization server returns `iss` in the authorization response (RFC 9207). The client stores the expected issuer next to state and rejects mismatches. If the IdP does not support it, use a distinct redirect URI per IdP.

### Authorization codes (OA-13)

Codes expire in 60 seconds or less, are single use, and are bound to client_id, redirect_uri, and the PKCE challenge. A second redemption fails and revokes the tokens issued from the first one. Ask your IdP vendor for evidence of the revocation part; it is often missing.

## Callback handler order

```text
1. Look up the pending request by state (from session). Missing or used: reject.
2. If iss is present or required, compare it with the stored issuer. Mismatch: reject.
3. If error is present, log error code (not description from the URL) and show a generic page.
4. Exchange code with code_verifier and client authentication on the back channel.
5. Validate the ID token (OA-26), including nonce.
6. Rotate the session id, store tokens server side, redirect to the stored relative path.
```

## Review questions

- Which flow does each client use, and who is the actor?
- Are any clients enabled for implicit, password, or both user and machine grants?
- Show the registered redirect URIs. Any wildcards, http, or localhost?
- Is PKCE enforced by the server, or only sent by the client?
- Where is state stored and when is it deleted?

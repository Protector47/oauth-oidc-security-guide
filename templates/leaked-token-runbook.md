# Runbook: leaked token or client credential

Use when an access token, refresh token, authorization code, client secret, or client private key is found somewhere it should not be (logs, a repo, a ticket, a chat, a vendor export), or when refresh token reuse fires.

Keep a timeline in the incident ticket as you go. Times in UTC.

## 0. Do not

- Do not test the token against production to see if it works. Check status with introspection or the IdP admin console.
- Do not paste the token into chat, tickets, or online decoders. Record the jti, client_id, and sub instead.

## 1. Classify (first 10 minutes)

| What leaked | Lifetime left | First action |
| --- | --- | --- |
| Access token (JWT) | Until exp, usually under an hour | Revoke the grant or session it came from; consider a short API deny list by jti |
| Access token (opaque) | Until revoked | Revoke via RFC 7009 or admin console |
| Refresh token | Days to months | Revoke the refresh token family and the session |
| Authorization code | Seconds | Revoke tokens issued from it if it was redeemed by someone else |
| Client secret | Until rotated | Rotate now (step 3) |
| Client private key | Until removed from the client JWKS | Remove the key from the client JWKS, issue a new one (step 3) |
| Authorization server signing key | Until removed from the JWKS | Emergency key rotation, page the IdP owner, this is a sev 1 |

Find the token identifiers without exposing the value: decode the JWT header and payload locally with a script that prints only jti, client_id, sub, iat, exp, and scope.

## 2. Contain user tokens

1. Revoke the refresh token family for the affected user and client.
2. End the user's sessions at the authorization server and in the app (back channel logout if supported).
3. For JWT access tokens with time left on high risk APIs, add the jti to the deny list and confirm the APIs check it.
4. If the source was a log or vendor export, assume every token in that window is exposed. Revoke all of them, not just the one you found.

## 3. Rotate client credentials

1. Create the new secret or key. For private_key_jwt, publish the new public key in the client JWKS.
2. Deploy the client with the new credential.
3. Remove the old secret or key at the authorization server.
4. Confirm token requests with the old credential fail (invalid_client).

## 4. Find use

Search authorization server and API logs from the earliest possible exposure time:

- Token requests by the client_id from unknown IPs or ASNs.
- Refresh activity on the family from more than one device or location.
- API calls with the jti or by the sub from unusual sources.
- Client configuration changes during the window (new redirect URIs, new grants, new scopes).

## 5. Fix the source

- Tokens in logs: add redaction in middleware and error handlers, purge the logs where possible, and rotate log vendor access if the export left your control.
- Credentials in a repo: rotate first, then remove from history only if policy requires it. History rewriting does not un-leak anything.
- Refresh reuse: check for a client race bug (parallel refresh). If there is none, treat it as device compromise and contact the user.

## 6. Close

- Root cause and the control that would have prevented it (OA-xx).
- Tickets for code and config fixes with owners and dates.
- Detection gap: did an alert fire? If not, add one (OA-54, OA-55, OA-56).
- Update this runbook with anything that slowed you down.

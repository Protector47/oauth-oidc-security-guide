# 03. Token validation

Controls: OA-19 to OA-26.

Every API that accepts a JWT access token runs the same checks. When one of them is missing, the result is usually total: any token, from anyone, for any API. Write the checks once in shared middleware and test them with bad tokens, not just good ones.

## Order of checks

```text
Before signature verification
  1. Parse the header only. alg must be in the allowlist. Reject none.          OA-19, OA-20
  2. Reject jku, x5u, jwk, x5c, crit in the header.                              OA-22
  3. Require kid. Look it up in the cached JWKS for the configured issuer.       OA-22
  4. Check the key: kty matches the alg family, key alg equals token alg,
     use is sig. Refuse private key members in the JWKS.                         OA-21
  5. Check typ is at+jwt (access tokens).                                        OA-25
Signature
  6. Verify with the maintained library, passing the allowlist and the key.      OA-19
After signature verification
  7. iss equals the configured issuer exactly.                                   OA-23
  8. aud contains this API's identifier.                                         OA-23
  9. exp, nbf, iat with at most 60 to 300 seconds of leeway.                     OA-24
 10. exp minus iat is within the expected lifetime.                              OA-24
 11. Required claims present: iss, aud, exp, iat, sub.                           OA-23
 12. If cnf is present, check the DPoP proof or mTLS certificate.                OA-31, OA-32
 13. Scopes for the route, then object level authorization in the handler.       OA-41, OA-42
```

## Algorithms (OA-19, OA-20, OA-21)

Pass the allowlist explicitly every time. PyJWT:

```python
import jwt
from jwt import PyJWKClient

jwks = PyJWKClient("https://idp.example.com/.well-known/jwks.json", cache_keys=True)

def verify(token: str) -> dict:
    signing_key = jwks.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience="https://api.example.com/orders",
        issuer="https://idp.example.com",
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        leeway=60,
    )
```

Node with jose:

```javascript
import { createRemoteJWKSet, jwtVerify } from "jose";

const JWKS = createRemoteJWKSet(new URL("https://idp.example.com/.well-known/jwks.json"));

export async function verify(token) {
  const { payload } = await jwtVerify(token, JWKS, {
    algorithms: ["RS256"],
    issuer: "https://idp.example.com",
    audience: "https://api.example.com/orders",
    typ: "at+jwt",
    clockTolerance: 60,
    maxTokenAge: "1h",
  });
  return payload;
}
```

Never mix HS256 with RS256 or ES256 in one allowlist. If the library picks the algorithm from the header and the key from the JWKS, the RSA public key can end up used as an HMAC secret. That key is public, so anyone can produce a valid signature. Binding each key to an algorithm (OA-21) closes this even if the allowlist is wrong.

HMAC signed access tokens are only reasonable when one service both issues and validates them. Shared HMAC keys across several APIs mean any API can mint tokens for the others.

## Keys and rotation (OA-22)

- The JWKS URL comes from config or from the issuer's metadata, fetched from the configured issuer. Never from the token.
- Cache keys. On an unknown kid, refetch once, rate limited (for example once per minute), then reject. This handles rotation without turning your API into a request amplifier against the IdP.
- Expect more than one key in the set during rotation. kid must be unique.

## Issuer and audience (OA-23)

The audience check is the one most often missing. Without it, a token the IdP issued for some other API, or for a third party app in the same tenant, works against yours. Each API gets its own audience value. Multi tenant IdPs also need a tenant allowlist: the issuer string alone may vary per tenant, or the tenant may be a separate claim.

## Time (OA-24)

Default leeway 60 seconds, ceiling 300. If one host has a broken clock, fix NTP on that host. Also enforce a maximum lifetime, so a token with exp a week after iat fails even if the signature is fine.

## ID tokens and access tokens (OA-25, OA-26)

APIs accept access tokens only. Require `typ: at+jwt` (RFC 9068). If your IdP does not set typ, reject tokens whose aud is a client_id and document that compensating check.

Clients validate ID tokens: signature, iss, aud contains the client_id, azp if present, exp, iat, nonce, and at_hash or c_hash where the response type requires it. Key users on iss plus sub. Email is not a stable identifier and is often attacker controlled in multi tenant IdPs.

## Using oauthguard.token_policy

The package in [src/oauthguard](../src/oauthguard) does not verify signatures. It wraps the library call with the checks that are easy to forget, and refuses unsafe policy config at startup:

```python
from oauthguard.token_policy import TokenPolicy, ensure_policy, select_key, validate_claims

policy = ensure_policy(TokenPolicy(
    issuer="https://idp.example.com",
    audiences=("https://api.example.com/orders",),
    algorithms=("RS256",),
))

key = select_key(header, jwks, policy)          # header and key checks
claims = library_verify(token, key, policy)     # your JOSE library call
validate_claims(claims, policy)                 # iss, aud, time, lifetime
```

Check service policy files in CI:

```bash
python -m oauthguard.token_policy examples/policies/*.yaml
```

## Testing your validator

Write unit tests that build these tokens with a test key and expect rejection:

- alg none, missing alg, alg not in the list
- HS256 header with the kid of an RSA key
- jku or jwk in the header
- kid not in the JWKS
- wrong iss, wrong aud, aud as a list without your API
- expired beyond leeway, nbf in the future, iat in the future
- exp minus iat longer than policy
- typ JWT or missing, for APIs requiring at+jwt
- an ID token from the same IdP

Run them against your own services in test environments. [tests/test_token_policy.py](../tests/test_token_policy.py) shows the pattern for the policy layer.

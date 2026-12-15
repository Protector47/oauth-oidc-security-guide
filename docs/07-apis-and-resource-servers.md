# 07. APIs and resource servers

Controls: OA-41 to OA-45. Token validation itself is in [03-token-validation.md](03-token-validation.md).

A valid token means the IdP issued it for your API. It does not mean the caller may do what it is asking for. That part is yours.

## Scopes per route, deny by default (OA-41)

Declare scopes on each route and fail closed:

```python
ROUTE_SCOPES = {
    ("GET", "/v1/orders"): {"orders.read"},
    ("POST", "/v1/orders"): {"orders.write"},
    ("POST", "/v1/refunds"): {"refunds.write"},
}

def authorize(method: str, route: str, claims: dict) -> None:
    required = ROUTE_SCOPES.get((method, route))
    if required is None:
        raise Forbidden("route has no scope declaration")   # fail closed
    require_scopes(claims, required)                        # oauthguard.token_policy
```

Add a test that walks the router and fails on any route without a declaration. Return 403 with `WWW-Authenticate: Bearer error="insufficient_scope"` when scopes are missing.

## Object level authorization (OA-42)

Scopes are coarse. `orders.read` says the client may read orders, not which ones. Every handler that loads by id checks ownership or tenancy against claims from the validated token:

```python
order = repo.get(order_id)
if order is None or order.tenant_id != claims["tenant_id"]:
    raise NotFound()
```

Do not take the user id or tenant id from the path or body when the token has it. Most API breaches behind OAuth are broken object level authorization, not OAuth bugs.

## Audiences and downstream calls (OA-43)

- One audience per API. A shared audience for "all internal APIs" means one token works everywhere.
- Do not forward the incoming user token to another service. If service B needs user context, service A uses token exchange (RFC 8693) to get a token with B's audience and the narrowest scopes. If B does not need user context, A uses client credentials.
- Resource indicators (RFC 8707) let clients ask for a token for one API at a time where the IdP supports them.

## Opaque tokens and introspection (OA-44)

- Resource servers authenticate to the introspection endpoint. An open endpoint is a token validity oracle.
- Cache active results until the smaller of exp and a short TTL (60 seconds is common). Do not cache past exp.
- Timeouts and errors mean reject. Do not fall back to "allow" when the IdP is slow.
- Check aud, scope, and client_id from the response, not just active.

## Scope design (OA-45)

- Name scopes `resource.action`: `orders.read`, `orders.write`, `refunds.write`.
- Split read and write. Put destructive and admin actions behind their own scopes that only specific clients may request.
- No catch all scopes like `api` or `full_access`. If one exists, find out which clients have it.
- Ask for the minimum at sign in and request more when the user reaches the feature.
- Scopes describe what the client may do. Per user roles and permissions belong in the API's authorization layer, not in a scope per role.

## Error handling

- 401 for missing or invalid tokens, 403 for valid tokens without permission.
- Do not echo validation details to the caller. Log the reason code server side (OA-56).
- Do not include tokens in error messages, traces, or APM spans.

## Review questions

- Is there a route without a scope declaration?
- Where is the ownership check for each object loaded by id?
- Does any service forward a user token to another service?
- Which clients can request admin or destructive scopes?

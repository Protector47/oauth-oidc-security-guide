# OAuth client registration request

Use this for a new client or a change to an existing one. Attach the registration file (YAML or JSON) and the output of `python -m oauthguard.config_lint <file>`.

## Requester

- Team:
- Contact:
- Application and repo:
- Environment (one per request): dev / staging / prod

## Client

- client_id (proposed):
- Client type: web (confidential) / service (confidential) / spa (public) / native (public)
- Who is the actor: user / service / device
- Grant types requested:
- Why each grant is needed:

## Redirects

- redirect_uris (exact, full URIs):
- post_logout_redirect_uris:
- For native apps: claimed https link, reverse domain scheme, or loopback?

## Client authentication

- token_endpoint_auth_method:
- For private_key_jwt: jwks_uri or JWKS attached:
- For client secrets: reason private_key_jwt or mTLS is not possible, and rotation owner:

## Scopes and audiences

| Scope | API audience | Why the client needs it |
| --- | --- | --- |
| | | |

## Tokens

- Access token lifetime (seconds):
- Refresh tokens needed? yes / no
- Refresh rotation: yes / no
- Refresh absolute lifetime and idle timeout:
- Sender constraining: DPoP / mTLS / none (reason)

## Browser clients

- allowed_cors_origins (exact):
- BFF in use? If not, why:

## Change details (for existing clients)

- What changes:
- Diff of the registration file:
- Rollback plan:

## Reviewer

- Linter result: pass / findings accepted (list)
- Reviewed by:
- Date:
- Notes:

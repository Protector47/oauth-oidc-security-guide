"""Small, dependency-light helpers for OAuth 2.0 and OIDC implementation reviews.

token_policy: checks an access token validation policy and applies the claim
and header rules around a signature check done by a vetted JOSE library.

config_lint: lints OAuth client registration files (JSON or YAML) for risky
settings such as wildcard redirect URIs, implicit grant, or PKCE plain.
"""

__version__ = "0.1.0"

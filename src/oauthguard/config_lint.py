"""Lint OAuth 2.0 / OIDC client registrations for risky settings.

Input is JSON or YAML. A file can hold one client object, a list of clients,
or a mapping with a "clients" list. Field names follow RFC 7591 client
metadata where one exists, plus a few common authorization server settings:

  client_id, client_name
  application_type        web | spa | native | service
  redirect_uris, post_logout_redirect_uris
  grant_types, response_types
  token_endpoint_auth_method
  require_pkce            bool
  code_challenge_method   S256 | plain
  access_token_lifetime   seconds
  refresh_token_lifetime  seconds (absolute)
  refresh_token_rotation  bool
  dpop_bound_access_tokens bool (RFC 9449)
  allowed_cors_origins

Each rule maps to a control id in controls/. Exit code is 1 when any finding
is at or above --fail-on (default: medium).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import urlparse

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
PUBLIC_TYPES = {"spa", "native"}
CONFIDENTIAL_AUTH = {"private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}
SECRET_AUTH = {"client_secret_basic", "client_secret_post", "client_secret_jwt"}
MAX_ACCESS_TOKEN_LIFETIME = 3600
MAX_REFRESH_TOKEN_LIFETIME = 90 * 86400
REVERSE_DOMAIN_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+$")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    control: str
    client: str
    message: str


Rule = Callable[[Mapping[str, Any]], Iterator[tuple[str, str]]]
RULES: list[tuple[str, str, str, Rule]] = []


def rule(rule_id: str, severity: str, control: str):
    def wrap(func: Rule) -> Rule:
        RULES.append((rule_id, severity, control, func))
        return func

    return wrap


def _list(client: Mapping[str, Any], key: str) -> list:
    value = client.get(key)
    if value is None:
        return []
    if isinstance(value, str):
        return value.split() if key in {"grant_types", "response_types"} else [value]
    return list(value) if isinstance(value, (list, tuple)) else []


def _grants(client: Mapping[str, Any]) -> set[str]:
    return set(_list(client, "grant_types"))


def _uses_code(client: Mapping[str, Any]) -> bool:
    grants = _grants(client)
    return "authorization_code" in grants or "code" in _list(client, "response_types")


def _app_type(client: Mapping[str, Any]) -> str:
    return str(client.get("application_type", "web")).lower()


def _is_public(client: Mapping[str, Any]) -> bool:
    return _app_type(client) in PUBLIC_TYPES or client.get("token_endpoint_auth_method") == "none"


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _all_redirects(client: Mapping[str, Any]) -> list[str]:
    return [str(u) for u in _list(client, "redirect_uris") + _list(client, "post_logout_redirect_uris")]


@rule("OAL001", "high", "OA-06")
def wildcard_redirect(client):
    for uri in _all_redirects(client):
        if "*" in uri:
            yield "high", f"wildcard in redirect URI {uri!r}; register exact URIs"


@rule("OAL002", "high", "OA-07")
def http_redirect(client):
    for uri in _all_redirects(client):
        parsed = urlparse(uri)
        if parsed.scheme == "http" and not _is_loopback(parsed.hostname):
            yield "high", f"http redirect URI {uri!r}; only loopback IPs may use http"


@rule("OAL003", "medium", "OA-07")
def redirect_shape(client):
    for uri in _all_redirects(client):
        parsed = urlparse(uri)
        if parsed.fragment or uri.endswith("#"):
            yield "medium", f"redirect URI {uri!r} has a fragment"
        if parsed.username or parsed.password:
            yield "medium", f"redirect URI {uri!r} has userinfo"
        if parsed.scheme == "http" and parsed.hostname == "localhost":
            yield "medium", f"redirect URI {uri!r} uses localhost; use 127.0.0.1 or [::1] (RFC 8252 section 8.3)"
        if parsed.scheme in {"http", "https"} and not parsed.netloc:
            yield "medium", f"redirect URI {uri!r} is not absolute"


@rule("OAL004", "high", "OA-04")
def implicit_grant(client):
    if "implicit" in _grants(client):
        yield "high", "implicit grant enabled; use authorization code with PKCE"
    for rt in _list(client, "response_types"):
        if "token" in str(rt).split():
            yield "high", f"response_type {rt!r} returns tokens in the front channel"


@rule("OAL005", "high", "OA-05")
def password_grant(client):
    if "password" in _grants(client):
        yield "high", "resource owner password grant enabled; remove it"


@rule("OAL006", "high", "OA-08")
def pkce_required(client):
    if _uses_code(client) and client.get("require_pkce") is not True:
        yield "high", "authorization code client without require_pkce: true"


@rule("OAL007", "high", "OA-09")
def pkce_plain(client):
    method = client.get("code_challenge_method")
    if method is not None and str(method) != "S256":
        yield "high", f"code_challenge_method {method!r}; only S256 is allowed"


@rule("OAL008", "medium", "OA-30")
def access_token_lifetime(client):
    value = client.get("access_token_lifetime")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > MAX_ACCESS_TOKEN_LIFETIME:
        yield "medium", f"access_token_lifetime {value}s is above {MAX_ACCESS_TOKEN_LIFETIME}s"


@rule("OAL009", "high", "OA-27")
def refresh_rotation(client):
    if "refresh_token" in _grants(client) and _is_public(client) and client.get("refresh_token_rotation") is not True:
        if client.get("dpop_bound_access_tokens") is True:
            return
        yield "high", "public client gets refresh tokens without rotation or DPoP binding"


@rule("OAL010", "medium", "OA-29")
def refresh_lifetime(client):
    if "refresh_token" not in _grants(client):
        return
    value = client.get("refresh_token_lifetime")
    if value is None or value == 0:
        yield "medium", "refresh token has no absolute lifetime"
    elif isinstance(value, (int, float)) and value > MAX_REFRESH_TOKEN_LIFETIME:
        yield "medium", f"refresh_token_lifetime {value}s is above 90 days"


@rule("OAL011", "high", "OA-15")
def client_auth_mismatch(client):
    method = client.get("token_endpoint_auth_method")
    app_type = _app_type(client)
    if app_type in PUBLIC_TYPES and method in SECRET_AUTH:
        yield "high", f"{app_type} client uses {method}; a secret in a public client is not a secret"
    if app_type in {"web", "service"} and method == "none":
        yield "high", f"{app_type} client has token_endpoint_auth_method none"


@rule("OAL012", "low", "OA-14")
def prefer_asymmetric_auth(client):
    method = client.get("token_endpoint_auth_method")
    if _app_type(client) in {"web", "service"} and method in SECRET_AUTH:
        yield "low", f"{method} in use; prefer private_key_jwt or mTLS"


@rule("OAL013", "medium", "OA-02")
def mixed_grants(client):
    grants = _grants(client)
    if "client_credentials" in grants and grants & {"authorization_code", "implicit", "password"}:
        yield "medium", "client_credentials and user grants on one client; split machine and user clients"


@rule("OAL014", "high", "OA-37")
def cors_wildcard(client):
    for origin in _list(client, "allowed_cors_origins"):
        if "*" in str(origin):
            yield "high", f"wildcard CORS origin {origin!r}"
        elif str(origin).startswith("http://") and not _is_loopback(urlparse(str(origin)).hostname):
            yield "medium", f"http CORS origin {origin!r}"


@rule("OAL015", "medium", "OA-39")
def native_custom_scheme(client):
    if _app_type(client) != "native":
        return
    for uri in _list(client, "redirect_uris"):
        scheme = urlparse(str(uri)).scheme
        if scheme and scheme not in {"http", "https"} and not REVERSE_DOMAIN_SCHEME.match(scheme):
            yield "medium", f"custom scheme {scheme!r} is not reverse domain; prefer claimed https links"


@rule("OAL016", "high", "OA-06")
def code_without_redirects(client):
    if _uses_code(client) and not _list(client, "redirect_uris"):
        yield "high", "authorization code client with no registered redirect_uris"


@rule("OAL017", "medium", "OA-03")
def device_grant_scope(client):
    grants = _grants(client)
    if "urn:ietf:params:oauth:grant-type:device_code" in grants and _app_type(client) in {"web", "spa"}:
        yield "medium", "device grant on a browser client; keep it to input-constrained devices"


def iter_clients(doc: Any) -> Iterator[Mapping[str, Any]]:
    if isinstance(doc, Mapping) and "clients" in doc:
        doc = doc["clients"]
    if isinstance(doc, Mapping):
        yield doc
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, Mapping):
                yield item


def lint_client(client: Mapping[str, Any]) -> list[Finding]:
    name = str(client.get("client_id") or client.get("client_name") or "<unnamed>")
    findings = []
    for rule_id, _default, control, func in RULES:
        for severity, message in func(client):
            findings.append(Finding(rule_id, severity, control, name, message))
    return findings


def lint_document(doc: Any) -> list[Finding]:
    findings: list[Finding] = []
    for client in iter_clients(doc):
        findings.extend(lint_client(client))
    return findings


def load(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix in {".yaml", ".yml"}:
        import yaml

        return yaml.safe_load(text)
    return json.loads(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint OAuth client registrations for risky settings.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get), default="medium")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)

    all_findings: list[tuple[str, Finding]] = []
    errors = 0
    for path in args.files:
        try:
            doc = load(path)
        except (OSError, ValueError) as exc:
            print(f"{path}: cannot parse: {exc}", file=sys.stderr)
            errors += 1
            continue
        all_findings.extend((str(path), f) for f in lint_document(doc))

    if args.format == "json":
        print(json.dumps([{"file": p, **asdict(f)} for p, f in all_findings], indent=2))
    else:
        for p, f in all_findings:
            print(f"{p}: {f.severity.upper():6} {f.rule} {f.control} [{f.client}] {f.message}")
        print(f"{len(all_findings)} finding(s)")

    threshold = SEVERITY_ORDER[args.fail_on]
    failing = [f for _, f in all_findings if SEVERITY_ORDER[f.severity] >= threshold]
    return 1 if failing or errors else 0


if __name__ == "__main__":
    sys.exit(main())

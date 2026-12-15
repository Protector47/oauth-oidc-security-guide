"""Access token validation policy for resource servers.

This module does not verify signatures. Use a maintained JOSE library for that
(PyJWT or joserfc, for example). What it does:

  1. check_policy() refuses a policy that is unsafe before the service starts:
     no issuer, http issuer, no audience, "none" in the algorithm list, HS and
     RS/ES/PS mixed in one list, large clock skew, very long token lifetimes.
  2. validate_header() runs before signature verification: alg must be in the
     allowlist, kid must be present, and header supplied key material (jku,
     x5u, jwk, x5c) is rejected so keys only come from the configured JWKS.
  3. select_key() picks the JWKS key by kid and checks that the key type,
     key alg, and use match the token alg. This is the check that stops
     algorithm confusion (an RSA public key used as an HMAC secret).
  4. validate_claims() runs after signature verification: iss, aud, exp, nbf,
     iat, lifetime, typ, required claims.

Every failure raises TokenValidationError with a short reason that is safe to
log. Never log the token itself.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

ASYMMETRIC_ALGS = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "EC", "ES384": "EC", "ES512": "EC",
    "EdDSA": "OKP", "Ed25519": "OKP",
}
SYMMETRIC_ALGS = {"HS256": "oct", "HS384": "oct", "HS512": "oct"}
KNOWN_ALGS = {**ASYMMETRIC_ALGS, **SYMMETRIC_ALGS}
HEADER_KEY_PARAMS = ("jku", "x5u", "jwk", "x5c")
ACCESS_TOKEN_TYPS = {"at+jwt", "application/at+jwt"}

MAX_LEEWAY_SECONDS = 300
MAX_LIFETIME_SECONDS = 86400


class PolicyError(ValueError):
    """The policy itself is unsafe or incomplete."""


class TokenValidationError(ValueError):
    """A token failed a header, key, or claim check."""


@dataclass(frozen=True)
class TokenPolicy:
    issuer: str
    audiences: tuple[str, ...]
    algorithms: tuple[str, ...] = ("RS256",)
    leeway_seconds: int = 60
    max_lifetime_seconds: int = 3600
    required_claims: tuple[str, ...] = ("iss", "aud", "exp", "iat", "sub")
    expected_typ: tuple[str, ...] = tuple(sorted(ACCESS_TOKEN_TYPS))
    require_typ: bool = True
    require_kid: bool = True
    allow_symmetric: bool = False

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "TokenPolicy":
        known = set(cls.__dataclass_fields__)
        unknown = set(data) - known
        if unknown:
            raise PolicyError(f"unknown policy fields: {sorted(unknown)}")
        values = dict(data)
        for key in ("audiences", "algorithms", "required_claims", "expected_typ"):
            if key in values:
                value = values[key]
                if isinstance(value, str):
                    value = [value]
                values[key] = tuple(value)
        try:
            return cls(**values)
        except TypeError as exc:
            raise PolicyError(str(exc)) from exc


def check_policy(policy: TokenPolicy) -> list[str]:
    """Return a list of problems with the policy. Empty means usable."""
    problems: list[str] = []

    parsed = urlparse(policy.issuer or "")
    if not policy.issuer:
        problems.append("issuer is required")
    elif parsed.scheme != "https" or not parsed.netloc:
        problems.append(f"issuer must be an absolute https URL: {policy.issuer!r}")
    elif parsed.query or parsed.fragment:
        problems.append("issuer must not contain a query or fragment")

    if not policy.audiences or not all(isinstance(a, str) and a.strip() for a in policy.audiences):
        problems.append("at least one non-empty audience is required")
    elif any(a.strip() == "*" for a in policy.audiences):
        problems.append("wildcard audience is not allowed")

    algs = list(policy.algorithms)
    if not algs:
        problems.append("algorithms allowlist is empty")
    for alg in algs:
        if str(alg).lower() == "none":
            problems.append("alg 'none' must never be allowed")
        elif alg not in KNOWN_ALGS:
            problems.append(f"unknown algorithm {alg!r}")
    has_sym = any(a in SYMMETRIC_ALGS for a in algs)
    has_asym = any(a in ASYMMETRIC_ALGS for a in algs)
    if has_sym and has_asym:
        problems.append("do not mix HMAC (HS*) and asymmetric algorithms in one policy")
    if has_sym and not policy.allow_symmetric:
        problems.append("HS* algorithms need allow_symmetric: true and a shared key per resource server")

    if not isinstance(policy.leeway_seconds, int) or policy.leeway_seconds < 0:
        problems.append("leeway_seconds must be a non-negative integer")
    elif policy.leeway_seconds > MAX_LEEWAY_SECONDS:
        problems.append(f"leeway_seconds above {MAX_LEEWAY_SECONDS} hides clock problems and extends stolen token use")

    if not isinstance(policy.max_lifetime_seconds, int) or policy.max_lifetime_seconds <= 0:
        problems.append("max_lifetime_seconds must be a positive integer")
    elif policy.max_lifetime_seconds > MAX_LIFETIME_SECONDS:
        problems.append(f"max_lifetime_seconds above {MAX_LIFETIME_SECONDS} accepts day-long bearer tokens")

    for claim in ("iss", "aud", "exp"):
        if claim not in policy.required_claims:
            problems.append(f"required_claims must include {claim!r}")

    if policy.require_typ and not policy.expected_typ:
        problems.append("require_typ is set but expected_typ is empty")

    return problems


def ensure_policy(policy: TokenPolicy) -> TokenPolicy:
    problems = check_policy(policy)
    if problems:
        raise PolicyError("; ".join(problems))
    return policy


def validate_header(header: Mapping[str, Any], policy: TokenPolicy) -> None:
    """Checks that must pass before the signature is verified."""
    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none":
        raise TokenValidationError("alg missing or none")
    if alg not in policy.algorithms:
        raise TokenValidationError(f"alg {alg} not in allowlist")
    for param in HEADER_KEY_PARAMS:
        if param in header:
            raise TokenValidationError(f"header parameter {param} is not accepted; keys come from the configured JWKS")
    if "crit" in header:
        raise TokenValidationError("crit header not supported")
    if policy.require_kid and not isinstance(header.get("kid"), str):
        raise TokenValidationError("kid missing")
    if policy.require_typ:
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() not in {t.lower() for t in policy.expected_typ}:
            raise TokenValidationError(f"typ {typ!r} is not an access token type")


def select_key(header: Mapping[str, Any], jwks: Mapping[str, Any], policy: TokenPolicy) -> dict:
    """Return the JWK to verify with, or raise. jwks is the parsed JWKS document."""
    validate_header(header, policy)
    alg = header["alg"]
    kid = header.get("kid")
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise TokenValidationError("JWKS has no keys list")
    matches = [k for k in keys if isinstance(k, Mapping) and k.get("kid") == kid]
    if not matches:
        raise TokenValidationError("kid not found in JWKS; refresh JWKS once, then fail")
    if len(matches) > 1:
        raise TokenValidationError("kid is not unique in JWKS")
    key = dict(matches[0])
    expected_kty = KNOWN_ALGS[alg]
    if key.get("kty") != expected_kty:
        raise TokenValidationError(f"key type {key.get('kty')} does not match alg {alg}")
    if "alg" in key and key["alg"] != alg:
        raise TokenValidationError(f"key is bound to {key['alg']}, token says {alg}")
    if "use" in key and key["use"] != "sig":
        raise TokenValidationError("key use is not sig")
    if "key_ops" in key and "verify" not in key["key_ops"]:
        raise TokenValidationError("key_ops does not allow verify")
    if expected_kty != "oct" and any(p in key for p in ("d", "p", "q", "k")):
        raise TokenValidationError("JWKS contains private key material; refuse and alert")
    return key


def _number(claims: Mapping[str, Any], name: str) -> float | None:
    value = claims.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TokenValidationError(f"{name} must be a NumericDate")
    return float(value)


def validate_claims(claims: Mapping[str, Any], policy: TokenPolicy, now: float | None = None) -> None:
    """Checks that run after the signature is verified."""
    now = time.time() if now is None else now
    leeway = policy.leeway_seconds

    for claim in policy.required_claims:
        if claim not in claims:
            raise TokenValidationError(f"missing claim {claim}")

    if claims.get("iss") != policy.issuer:
        raise TokenValidationError("issuer mismatch")

    aud = claims.get("aud")
    auds = [aud] if isinstance(aud, str) else aud
    if not isinstance(auds, list) or not auds:
        raise TokenValidationError("aud missing or malformed")
    if not set(auds) & set(policy.audiences):
        raise TokenValidationError("audience mismatch")

    exp = _number(claims, "exp")
    nbf = _number(claims, "nbf")
    iat = _number(claims, "iat")
    if exp is not None and now > exp + leeway:
        raise TokenValidationError("token expired")
    if nbf is not None and now + leeway < nbf:
        raise TokenValidationError("token not yet valid")
    if iat is not None and iat > now + leeway:
        raise TokenValidationError("iat is in the future")
    if exp is not None:
        start = iat if iat is not None else nbf
        if start is not None and exp - start > policy.max_lifetime_seconds:
            raise TokenValidationError("token lifetime exceeds policy")


def scopes(claims: Mapping[str, Any]) -> set[str]:
    """Scopes from the scope (space separated, RFC 9068) or scp (list) claim."""
    value = claims.get("scope", claims.get("scp"))
    if isinstance(value, str):
        return set(value.split())
    if isinstance(value, list):
        return {s for s in value if isinstance(s, str)}
    return set()


def require_scopes(claims: Mapping[str, Any], required: Iterable[str]) -> None:
    missing = set(required) - scopes(claims)
    if missing:
        raise TokenValidationError(f"missing scope(s): {' '.join(sorted(missing))}")


def load_policy(path: Path) -> TokenPolicy:
    text = path.read_text(encoding="utf-8")
    if path.suffix in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, Mapping):
        raise PolicyError(f"{path}: policy must be a mapping")
    return TokenPolicy.from_mapping(data)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check access token validation policy files.")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args(argv)
    failed = False
    for path in args.files:
        try:
            problems = check_policy(load_policy(path))
        except (PolicyError, OSError, ValueError) as exc:
            problems = [str(exc)]
        if problems:
            failed = True
            for problem in problems:
                print(f"{path}: {problem}")
        else:
            print(f"{path}: ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

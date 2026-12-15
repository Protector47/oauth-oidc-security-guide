"""Tests for oauthguard.token_policy."""

from __future__ import annotations

import json

import pytest

from oauthguard import token_policy as tp
from oauthguard.token_policy import PolicyError, TokenPolicy, TokenValidationError

NOW = 1_765_776_000
ISS = "https://idp.example.com"
AUD = "https://api.example.com/orders"


@pytest.fixture
def policy() -> TokenPolicy:
    return tp.ensure_policy(TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("RS256", "ES256")))


@pytest.fixture
def jwks(fixtures):
    return json.loads((fixtures / "jwks.json").read_text(encoding="utf-8"))


def header(**overrides):
    base = {"alg": "RS256", "kid": "rsa-2026-11", "typ": "at+jwt"}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def claims(**overrides):
    base = {"iss": ISS, "aud": AUD, "sub": "user-123", "iat": NOW - 60, "exp": NOW + 840, "scope": "orders.read orders.write"}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


# Policy checks


def test_default_policy_is_clean(policy):
    assert tp.check_policy(policy) == []


@pytest.mark.parametrize(
    "kwargs, fragment",
    [
        ({"issuer": ""}, "issuer is required"),
        ({"issuer": "http://idp.example.com"}, "https"),
        ({"issuer": "https://idp.example.com/?tenant=1"}, "query or fragment"),
        ({"audiences": ()}, "audience"),
        ({"audiences": ("*",)}, "wildcard audience"),
        ({"algorithms": ()}, "allowlist is empty"),
        ({"algorithms": ("none",)}, "'none'"),
        ({"algorithms": ("RS256", "HS256"), "allow_symmetric": True}, "do not mix"),
        ({"algorithms": ("HS256",)}, "allow_symmetric"),
        ({"algorithms": ("RS1",)}, "unknown algorithm"),
        ({"leeway_seconds": 3600}, "leeway_seconds above"),
        ({"leeway_seconds": -1}, "non-negative"),
        ({"max_lifetime_seconds": 7 * 86400}, "day-long"),
        ({"max_lifetime_seconds": 0}, "positive"),
        ({"required_claims": ("iss", "exp")}, "'aud'"),
        ({"expected_typ": ()}, "expected_typ is empty"),
    ],
)
def test_unsafe_policies_are_flagged(kwargs, fragment):
    base = {"issuer": ISS, "audiences": (AUD,)}
    base.update(kwargs)
    problems = tp.check_policy(TokenPolicy(**base))
    assert any(fragment in p for p in problems), problems


def test_hs_only_policy_allowed_when_explicit():
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("HS256",), allow_symmetric=True)
    assert tp.check_policy(p) == []


def test_ensure_policy_raises():
    with pytest.raises(PolicyError):
        tp.ensure_policy(TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("none",)))


def test_from_mapping_rejects_unknown_fields():
    with pytest.raises(PolicyError):
        TokenPolicy.from_mapping({"issuer": ISS, "audiences": [AUD], "verify_signature": False})


def test_from_mapping_accepts_string_audience():
    p = TokenPolicy.from_mapping({"issuer": ISS, "audiences": AUD})
    assert p.audiences == (AUD,)


# Header checks


@pytest.mark.parametrize("alg", ["none", "None", "NONE", None, ""])
def test_header_rejects_none_and_missing_alg(policy, alg):
    with pytest.raises(TokenValidationError):
        tp.validate_header(header(alg=alg), policy)


def test_header_rejects_alg_outside_allowlist(policy):
    with pytest.raises(TokenValidationError, match="allowlist"):
        tp.validate_header(header(alg="HS256"), policy)


@pytest.mark.parametrize("param", ["jku", "x5u", "jwk", "x5c"])
def test_header_rejects_embedded_key_params(policy, param):
    with pytest.raises(TokenValidationError, match=param):
        tp.validate_header(header(**{param: "https://keys.example.net/jwks.json"}), policy)


def test_header_rejects_crit(policy):
    with pytest.raises(TokenValidationError, match="crit"):
        tp.validate_header(header(crit=["exp"]), policy)


def test_header_requires_kid(policy):
    with pytest.raises(TokenValidationError, match="kid"):
        tp.validate_header(header(kid=None), policy)


@pytest.mark.parametrize("typ", [None, "JWT", "dpop+jwt"])
def test_header_requires_access_token_typ(policy, typ):
    with pytest.raises(TokenValidationError, match="typ"):
        tp.validate_header(header(typ=typ), policy)


def test_header_typ_check_can_be_disabled():
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), require_typ=False)
    tp.validate_header(header(typ="JWT"), p)


# Key selection


def test_select_key_by_kid(policy, jwks):
    assert tp.select_key(header(), jwks, policy)["kid"] == "rsa-2026-11"


def test_select_ec_key(policy, jwks):
    assert tp.select_key(header(alg="ES256", kid="ec-2026-12"), jwks, policy)["kty"] == "EC"


def test_unknown_kid(policy, jwks):
    with pytest.raises(TokenValidationError, match="kid not found"):
        tp.select_key(header(kid="rotated-away"), jwks, policy)


def test_duplicate_kid(policy, jwks):
    with pytest.raises(TokenValidationError, match="not unique"):
        tp.select_key(header(kid="dup"), jwks, policy)


def test_alg_confusion_hs_with_rsa_key(jwks):
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("HS256", "RS256"), allow_symmetric=True)
    with pytest.raises(TokenValidationError, match="does not match"):
        tp.select_key(header(alg="HS256"), jwks, p)


def test_key_type_must_match_alg_family(policy, jwks):
    with pytest.raises(TokenValidationError, match="does not match"):
        tp.select_key(header(alg="ES256", kid="rsa-2026-11"), jwks, policy)


def test_key_alg_binding(jwks):
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("RS256", "PS256"))
    with pytest.raises(TokenValidationError, match="bound to RS256"):
        tp.select_key(header(alg="PS256"), jwks, p)


def test_key_without_alg_accepts_family(jwks):
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), algorithms=("PS256",))
    assert tp.select_key(header(alg="PS256", kid="rsa-2026-12"), jwks, p)["kid"] == "rsa-2026-12"


def test_encryption_key_not_used_for_signatures(policy, jwks):
    with pytest.raises(TokenValidationError, match="use"):
        tp.select_key(header(kid="rsa-enc"), jwks, policy)


def test_private_key_material_refused(policy):
    bad = {"keys": [{"kty": "RSA", "kid": "k1", "n": "x", "e": "AQAB", "d": "secret"}]}
    with pytest.raises(TokenValidationError, match="private"):
        tp.select_key(header(kid="k1"), bad, policy)


def test_key_ops_must_allow_verify(policy):
    ks = {"keys": [{"kty": "RSA", "kid": "k1", "n": "x", "e": "AQAB", "key_ops": ["encrypt"]}]}
    with pytest.raises(TokenValidationError, match="key_ops"):
        tp.select_key(header(kid="k1"), ks, policy)


def test_malformed_jwks(policy):
    with pytest.raises(TokenValidationError, match="no keys"):
        tp.select_key(header(), {"keys": "nope"}, policy)


# Claim checks


def test_valid_claims(policy):
    tp.validate_claims(claims(), policy, now=NOW)


def test_aud_list_with_match(policy):
    tp.validate_claims(claims(aud=["https://other.example.com", AUD]), policy, now=NOW)


@pytest.mark.parametrize(
    "overrides, fragment",
    [
        ({"iss": "https://idp.example.com/"}, "issuer"),
        ({"iss": "https://evil.example.net"}, "issuer"),
        ({"aud": "https://api.example.com/billing"}, "audience"),
        ({"aud": []}, "aud"),
        ({"aud": 5}, "aud"),
        ({"exp": NOW - 120}, "expired"),
        ({"nbf": NOW + 600}, "not yet valid"),
        ({"iat": NOW + 600, "exp": NOW + 1200}, "future"),
        ({"iat": NOW - 7200, "exp": NOW + 600}, "lifetime"),
        ({"exp": "tomorrow"}, "NumericDate"),
        ({"exp": True}, "NumericDate"),
        ({"sub": None}, "missing claim sub"),
        ({"exp": None}, "missing claim exp"),
    ],
)
def test_bad_claims(policy, overrides, fragment):
    with pytest.raises(TokenValidationError, match=fragment):
        tp.validate_claims(claims(**overrides), policy, now=NOW)


def test_leeway_allows_small_skew(policy):
    tp.validate_claims(claims(exp=NOW - 30), policy, now=NOW)


def test_lifetime_uses_nbf_when_no_iat():
    p = TokenPolicy(issuer=ISS, audiences=(AUD,), required_claims=("iss", "aud", "exp", "sub"))
    with pytest.raises(TokenValidationError, match="lifetime"):
        tp.validate_claims(claims(iat=None, nbf=NOW - 10, exp=NOW + 7200), p, now=NOW)


# Scopes


def test_scope_string_and_scp_list():
    assert tp.scopes({"scope": "a b"}) == {"a", "b"}
    assert tp.scopes({"scp": ["a", "b", 3]}) == {"a", "b"}
    assert tp.scopes({}) == set()


def test_require_scopes(policy):
    tp.require_scopes(claims(), ["orders.read"])
    with pytest.raises(TokenValidationError, match="refunds.write"):
        tp.require_scopes(claims(), ["orders.read", "refunds.write"])


# CLI


def test_cli_good_and_bad(fixtures, capsys):
    assert tp.main([str(fixtures / "good-policy.yaml")]) == 0
    assert tp.main([str(fixtures / "bad-policy.json")]) == 1
    out = capsys.readouterr().out
    assert "'none'" in out and "do not mix" in out


def test_cli_example_policy_passes():
    from conftest import ROOT

    assert tp.main([str(ROOT / "examples" / "policies" / "orders-api.yaml")]) == 0

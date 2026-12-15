"""Tests for oauthguard.config_lint."""

from __future__ import annotations

import json

import pytest

from conftest import ROOT
from oauthguard import config_lint as cl

GOOD_WEB = {
    "client_id": "web",
    "application_type": "web",
    "redirect_uris": ["https://app.example.com/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "private_key_jwt",
    "require_pkce": True,
    "code_challenge_method": "S256",
    "access_token_lifetime": 900,
    "refresh_token_lifetime": 86400,
    "refresh_token_rotation": True,
}


def rules_for(client: dict) -> set[str]:
    return {f.rule for f in cl.lint_client(client)}


def with_(**overrides) -> dict:
    client = dict(GOOD_WEB)
    client.update(overrides)
    return {k: v for k, v in client.items() if v is not None}


def test_good_web_client_is_clean():
    assert cl.lint_client(GOOD_WEB) == []


@pytest.mark.parametrize(
    "overrides, rule",
    [
        ({"redirect_uris": ["https://*.example.com/callback"]}, "OAL001"),
        ({"post_logout_redirect_uris": ["https://app.example.com/*"]}, "OAL001"),
        ({"redirect_uris": ["http://app.example.com/callback"]}, "OAL002"),
        ({"redirect_uris": ["https://app.example.com/cb#x"]}, "OAL003"),
        ({"redirect_uris": ["https://user:pw@app.example.com/cb"]}, "OAL003"),
        ({"redirect_uris": ["http://localhost:8080/cb"]}, "OAL003"),
        ({"redirect_uris": ["https:///cb"]}, "OAL003"),
        ({"grant_types": ["implicit"]}, "OAL004"),
        ({"response_types": ["id_token token"]}, "OAL004"),
        ({"response_types": ["code token"]}, "OAL004"),
        ({"grant_types": ["authorization_code", "password"]}, "OAL005"),
        ({"require_pkce": None}, "OAL006"),
        ({"require_pkce": False}, "OAL006"),
        ({"code_challenge_method": "plain"}, "OAL007"),
        ({"access_token_lifetime": 86400}, "OAL008"),
        ({"refresh_token_lifetime": None}, "OAL010"),
        ({"refresh_token_lifetime": 0}, "OAL010"),
        ({"refresh_token_lifetime": 365 * 86400}, "OAL010"),
        ({"token_endpoint_auth_method": "none"}, "OAL011"),
        ({"token_endpoint_auth_method": "client_secret_basic"}, "OAL012"),
        ({"grant_types": ["authorization_code", "client_credentials"]}, "OAL013"),
        ({"allowed_cors_origins": ["*"]}, "OAL014"),
        ({"allowed_cors_origins": ["http://app.example.com"]}, "OAL014"),
        ({"redirect_uris": []}, "OAL016"),
        ({"grant_types": ["urn:ietf:params:oauth:grant-type:device_code"]}, "OAL017"),
    ],
)
def test_each_rule_fires(overrides, rule):
    assert rule in rules_for(with_(**overrides))


def test_loopback_ip_http_is_allowed_for_native():
    client = with_(
        application_type="native",
        token_endpoint_auth_method="none",
        redirect_uris=["http://127.0.0.1/callback", "http://[::1]:5000/cb"],
    )
    assert not {"OAL002", "OAL003"} & rules_for(client)


def test_public_client_refresh_without_rotation():
    client = with_(application_type="spa", token_endpoint_auth_method="none", refresh_token_rotation=False)
    assert "OAL009" in rules_for(client)


def test_public_client_refresh_with_dpop_is_ok():
    client = with_(
        application_type="spa",
        token_endpoint_auth_method="none",
        refresh_token_rotation=None,
        dpop_bound_access_tokens=True,
    )
    assert "OAL009" not in rules_for(client)


def test_spa_with_secret():
    client = with_(application_type="spa", token_endpoint_auth_method="client_secret_post")
    assert "OAL011" in rules_for(client)


@pytest.mark.parametrize("scheme, fires", [("myapp", True), ("com.example.app", False)])
def test_native_custom_scheme(scheme, fires):
    client = with_(application_type="native", token_endpoint_auth_method="none", redirect_uris=[f"{scheme}:/cb"])
    assert ("OAL015" in rules_for(client)) is fires


def test_space_separated_grant_types_string():
    assert "OAL004" in rules_for(with_(grant_types="authorization_code implicit"))


def test_service_client_needs_no_redirects():
    client = {
        "client_id": "job",
        "application_type": "service",
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "private_key_jwt",
    }
    assert cl.lint_client(client) == []


def test_every_rule_maps_to_a_catalog_control():
    import yaml

    ids = set()
    for path in (ROOT / "controls").glob("*.yaml"):
        ids |= {c["id"] for c in yaml.safe_load(path.read_text(encoding="utf-8"))["controls"]}
    for rule_id, _sev, control, _func in cl.RULES:
        assert control in ids, f"{rule_id} points to unknown control {control}"


def test_rule_ids_unique():
    ids = [r[0] for r in cl.RULES]
    assert len(ids) == len(set(ids))


def test_document_shapes(fixtures):
    single = cl.load(fixtures / "single-client.json")
    listed = cl.load(fixtures / "list-of-clients.yaml")
    assert [f.rule for f in cl.lint_document(single)] == ["OAL012"]
    findings = cl.lint_document(listed)
    assert {f.client for f in findings} == {"spa-no-rotation"}
    assert "OAL009" in {f.rule for f in findings}


def test_example_clients_pass_cli(capsys):
    assert cl.main([str(ROOT / "examples" / "clients" / "clients.yaml")]) == 0
    assert "0 finding(s)" in capsys.readouterr().out


def test_legacy_example_fails_with_many_rules(capsys):
    path = ROOT / "examples" / "clients" / "legacy-clients.json"
    assert cl.main([str(path), "--format", "json"]) == 1
    findings = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in findings}
    for expected in ("OAL001", "OAL002", "OAL003", "OAL004", "OAL005", "OAL006", "OAL007",
                     "OAL008", "OAL010", "OAL011", "OAL013", "OAL014", "OAL015"):
        assert expected in rules


def test_fail_on_threshold(fixtures):
    path = str(fixtures / "single-client.json")
    assert cl.main([path]) == 0
    assert cl.main([path, "--fail-on", "low"]) == 1


def test_unparseable_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert cl.main([str(bad)]) == 1
    assert "cannot parse" in capsys.readouterr().err

# Contributing

Useful contributions:

- Verify steps that worked against a real authorization server or API, with the command or query.
- Corrections where a control is wrong, outdated against a newer RFC, or caused an outage you have seen.
- New linter rules with a test and a control they map to.
- Validation examples for other languages and libraries in docs/03-token-validation.md.

## Adding or changing a control

1. Add it to the YAML file for its domain in `controls/`. IDs run OA-01 upward in file order with no gaps, so a new control in the middle means renumbering the ones after it, and updating the control ids in `src/oauthguard/config_lint.py` and the docs. Prefer adding at the end of the last file unless the domain is clearly wrong.
2. Fill every field: `id`, `title`, `severity` (critical, high, medium), `why`, `implement`, `verify` (at least one step someone can run), `references` (https URLs or paths in this repo).
3. Mention the control id in the guide named in the file's `guide` field. The validator checks this.
4. Run `python scripts/build_index.py` and commit the regenerated `docs/control-index.md` and README table.
5. Run the checks below.

## Adding a linter rule

1. Add a function with the `@rule("OALnnn", severity, "OA-nn")` decorator in `src/oauthguard/config_lint.py`.
2. Add a parametrized case to `tests/test_config_lint.py` that makes it fire, and confirm `examples/clients/clients.yaml` still passes.
3. Add the rule to the table in README.md.

## Style

- Short, direct sentences. Write for the engineer who has to fix it.
- No em dashes or en dashes. `scripts/check_dashes.py` enforces this.
- Use `example.com` domains, `example` client ids, and obviously fake values. Never commit real tokens, client secrets, or private keys, even expired ones.

## Out of scope

Attack tooling, exploit payloads, or steps aimed at systems you do not own will not be merged.

## Checks

```bash
pip install -r requirements.txt
python scripts/validate_catalog.py
python scripts/build_index.py --check
python scripts/check_dashes.py
yamllint --strict -c .yamllint.yml .
python -m pytest -q
```

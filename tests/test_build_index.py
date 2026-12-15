"""Tests for scripts/build_index.py."""

from __future__ import annotations

import build_index
from catalog import load_controls


def test_generated_files_are_current():
    assert build_index.main(["--check"]) == 0


def test_index_lists_every_control():
    controls = load_controls()
    index = build_index.render_index(controls)
    for c in controls:
        assert f"| {c['id']} |" in index


def test_summary_totals_match():
    controls = load_controls()
    summary = build_index.render_summary(controls)
    assert f"| **Total** | **{len(controls)}** |" in summary
    assert summary.startswith(build_index.START) and summary.endswith(build_index.END)


def test_updated_readme_replaces_only_block():
    text = f"before\n{build_index.START}\nold\n{build_index.END}\nafter\n"
    out = build_index.updated_readme(text, f"{build_index.START}\nnew\n{build_index.END}")
    assert out == f"before\n{build_index.START}\nnew\n{build_index.END}\nafter\n"

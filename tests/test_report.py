"""The HTML report renders deterministically, escapes input, and reflects
all three cell states. No engine needed.
"""

from __future__ import annotations

from pathlib import Path

from netdetect.manifest import load_manifest
from netdetect.report import CellResult, render

ROOT = Path(__file__).resolve().parents[1]


def _results(manifest):
    out = {}
    for i, (det, fx) in enumerate(manifest.cases()):
        state = [True, False, None][i % 3]
        out[(det.id, fx.name)] = CellResult(state, "detail <x>")
    return out


def test_render_is_deterministic_and_complete():
    manifest = load_manifest(ROOT)
    results = _results(manifest)
    html_a = render(manifest, results)
    html_b = render(manifest, results)
    assert html_a == html_b
    assert html_a.startswith("<!doctype html>")
    assert "netdetect validation report" in html_a
    for det in manifest.detections:
        assert det.title in html_a
        assert det.id in html_a
    # Single self-contained file: no network fetches.
    assert "http://" not in html_a
    assert "https://" not in html_a
    assert "<script" not in html_a


def test_render_escapes_dynamic_text():
    manifest = load_manifest(ROOT)
    bad = {
        (d.id, f.name): CellResult(False, "<img src=x onerror=alert(1)>")
        for d, f in manifest.cases()
    }
    out = render(manifest, bad)
    assert "<img src=x" not in out
    assert "&lt;img src=x" in out


def test_states_render_distinct_pills():
    manifest = load_manifest(ROOT)
    out = render(manifest, _results(manifest))
    assert "pill pass" in out
    assert "pill fail" in out
    assert "pill skip" in out

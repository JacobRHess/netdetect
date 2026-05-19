"""The point of the repository: replay every fixture through Suricata and
assert the verdict the manifest claims.

Skipped when Suricata is not installed so local work and Windows machines stay
green. CI installs Suricata, so in CI this is not skipped - it is the gate.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.engine import SuricataEngine
from netdetect.harness import evaluate
from netdetect.manifest import load_manifest

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    not SuricataEngine.available(),
    reason="suricata not on PATH (set NETDETECT_SURICATA_BIN to override)",
)

_CASES = load_manifest(ROOT).cases()


@pytest.mark.parametrize(
    ("detection", "fixture"),
    _CASES,
    ids=[f"{d.id}-{f.expect.value}" for d, f in _CASES],
)
def test_fixture_matches_expectation(detection, fixture):
    verdict = evaluate(detection, fixture, SuricataEngine())
    assert verdict.passed, verdict.detail

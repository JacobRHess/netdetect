"""The point of the repository: replay every fixture through the engine its
detection names, and assert the verdict the manifest claims.

Each case skips when its engine is absent, so local and Windows machines stay
green. CI installs Suricata in one job and Zeek in another, so across CI every
case is really executed - nothing is skipped where it matters.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.engine import Engine, SuricataEngine, ZeekEngine
from netdetect.harness import evaluate
from netdetect.manifest import EngineKind, load_manifest

ROOT = Path(__file__).resolve().parents[1]
_CASES = load_manifest(ROOT).cases()


def _engine_for(kind: EngineKind) -> Engine | None:
    if kind is EngineKind.SURICATA and SuricataEngine.available():
        return SuricataEngine()
    if kind is EngineKind.ZEEK and ZeekEngine.available():
        return ZeekEngine()
    return None


@pytest.mark.parametrize(
    ("detection", "fixture"),
    _CASES,
    ids=[f"{d.id}-{f.expect.value}" for d, f in _CASES],
)
def test_fixture_matches_expectation(detection, fixture):
    engine = _engine_for(detection.engine)
    if engine is None:
        pytest.skip(f"{detection.engine} engine not installed")
    verdict = evaluate(detection, fixture, engine)
    assert verdict.passed, verdict.detail

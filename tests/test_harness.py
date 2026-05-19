"""Verdict logic in isolation. A fake engine stands in for the real ones so
the alert/clean contract is tested directly, without a replay.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.engine import Engine, ReplayResult
from netdetect.harness import evaluate
from netdetect.manifest import Detection, EngineKind, Expect, Fixture

SIGNAL = "9000001"


class FakeEngine:
    """Implements the Engine protocol; returns whatever it was told to."""

    name = "fake"

    def __init__(self, fired: set[str]) -> None:
        self._signals = frozenset(fired)

    def replay(self, pcap: Path, source: Path) -> ReplayResult:
        return ReplayResult(signals=self._signals)

    def version(self) -> str:
        return "fake 0"


def _detection() -> Detection:
    return Detection(
        id="unit",
        title="unit detection",
        engine=EngineKind.SURICATA,
        source=Path("rules/unit.rules"),
        signal=SIGNAL,
        attack=("T1071.001",),
        fixtures=(),
    )


def _fixture(expect: Expect) -> Fixture:
    return Fixture(pcap=Path("fixtures/unit.pcap"), expect=expect)


def test_fake_engine_satisfies_protocol():
    assert isinstance(FakeEngine(set()), Engine)


@pytest.mark.parametrize(
    ("expect", "fired", "should_pass"),
    [
        (Expect.ALERT, {SIGNAL}, True),
        (Expect.ALERT, set(), False),
        (Expect.ALERT, {"42"}, False),
        (Expect.CLEAN, set(), True),
        (Expect.CLEAN, {SIGNAL}, False),
    ],
)
def test_evaluate_enforces_the_contract(expect, fired, should_pass):
    verdict = evaluate(_detection(), _fixture(expect), FakeEngine(fired))
    assert verdict.passed is should_pass
    assert verdict.detail

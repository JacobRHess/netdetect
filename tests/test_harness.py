"""Verdict logic in isolation. A fake engine stands in for Suricata so the
alert/clean contract is tested directly, without a replay.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.engine import Engine, ReplayResult
from netdetect.harness import evaluate
from netdetect.manifest import Detection, Expect, Fixture

SID = 9000001


class FakeEngine:
    """Implements the Engine protocol; returns whatever it was told to."""

    def __init__(self, fired_sids: set[int]) -> None:
        self._sids = frozenset(fired_sids)

    def replay(self, pcap: Path, rules: Path) -> ReplayResult:
        return ReplayResult(alert_sids=self._sids, alert_count=len(self._sids))


def _detection() -> Detection:
    return Detection(
        id="unit",
        title="unit detection",
        rule_file=Path("rules/unit.rules"),
        sid=SID,
        attack=("T1071.001",),
        fixtures=(),
    )


def _fixture(expect: Expect) -> Fixture:
    return Fixture(pcap=Path("fixtures/unit.pcap"), expect=expect)


def test_fake_engine_satisfies_protocol():
    assert isinstance(FakeEngine(set()), Engine)


@pytest.mark.parametrize(
    ("expect", "fired_sids", "should_pass"),
    [
        (Expect.ALERT, {SID}, True),
        (Expect.ALERT, set(), False),
        (Expect.ALERT, {42}, False),
        (Expect.CLEAN, set(), True),
        (Expect.CLEAN, {SID}, False),
    ],
)
def test_evaluate_enforces_the_contract(expect, fired_sids, should_pass):
    verdict = evaluate(_detection(), _fixture(expect), FakeEngine(fired_sids))
    assert verdict.passed is should_pass
    assert verdict.detail

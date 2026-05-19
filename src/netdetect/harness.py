"""Turn one (detection, fixture) pair into a verdict.

The contract is deliberately strict and engine-agnostic:

* An `alert` fixture must make exactly the detection's own signal fire.
  Another signal firing instead does not count as a pass.
* A `clean` fixture must not make that signal fire at all. This is the half
  people skip, and it is the half that catches a detection that "works" only
  because it matches everything.
"""

from __future__ import annotations

from dataclasses import dataclass

from netdetect.engine import Engine, ReplayResult
from netdetect.manifest import Detection, Expect, Fixture


@dataclass(frozen=True, slots=True)
class Verdict:
    detection_id: str
    fixture: str
    passed: bool
    detail: str


def evaluate(detection: Detection, fixture: Fixture, engine: Engine) -> Verdict:
    result: ReplayResult = engine.replay(fixture.pcap, detection.source)
    fired = result.fired(detection.signal)

    if fixture.expect is Expect.ALERT:
        passed = fired
        detail = (
            f"signal {detection.signal} fired as required"
            if passed
            else f"signal {detection.signal} did not fire (saw: "
            f"{sorted(result.signals) or 'nothing'})"
        )
    else:
        passed = not fired
        detail = (
            f"signal {detection.signal} stayed quiet on benign traffic"
            if passed
            else f"signal {detection.signal} fired on traffic that must not alert"
        )

    return Verdict(
        detection_id=detection.id,
        fixture=fixture.name,
        passed=passed,
        detail=detail,
    )

"""Turn one (detection, fixture) pair into a verdict.

The contract is deliberately strict:

* An `alert` fixture must make exactly the detection's own sid fire. Another
  rule firing instead does not count as a pass.
* A `clean` fixture must not make the detection's sid fire at all. This is the
  half people skip, and it is the half that catches a rule that "works" only
  because it matches everything.
"""

from __future__ import annotations

from dataclasses import dataclass

from netdetect.engine import ReplayResult, SuricataEngine
from netdetect.manifest import Detection, Expect, Fixture


@dataclass(frozen=True, slots=True)
class Verdict:
    detection_id: str
    fixture: str
    passed: bool
    detail: str


def evaluate(detection: Detection, fixture: Fixture, engine: SuricataEngine) -> Verdict:
    result: ReplayResult = engine.replay(fixture.pcap, detection.rule_file)
    fired = result.fired(detection.sid)

    if fixture.expect is Expect.ALERT:
        passed = fired
        detail = (
            f"sid {detection.sid} fired as required"
            if passed
            else f"sid {detection.sid} did not fire (alerts seen: "
            f"{sorted(result.alert_sids) or 'none'})"
        )
    else:
        passed = not fired
        detail = (
            f"sid {detection.sid} stayed quiet on benign traffic"
            if passed
            else f"sid {detection.sid} fired on traffic that must not alert"
        )

    return Verdict(
        detection_id=detection.id,
        fixture=fixture.name,
        passed=passed,
        detail=detail,
    )

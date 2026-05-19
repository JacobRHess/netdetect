"""Engine internals that do not need Suricata: eve.json parsing and the
rule-load guard. These run everywhere and pin down the logic the live replay
depends on.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netdetect.engine import EngineError, SuricataEngine

ALERT = {"event_type": "alert", "alert": {"signature_id": 9000001}}
ALERT_DUP = {"event_type": "alert", "alert": {"signature_id": 9000001}}
ALERT_OTHER = {"event_type": "alert", "alert": {"signature_id": 42}}
FLOW = {"event_type": "flow", "flow": {"pkts_toserver": 3}}


def _write_eve(path: Path, records: list) -> Path:
    body = "\n".join(json.dumps(r) for r in records)
    # A blank line and a truncated record: the parser must survive both.
    path.write_text(body + "\n\n{not valid json\n", encoding="utf-8")
    return path


def test_parse_eve_collects_alert_sids_and_skips_noise(tmp_path):
    eve = _write_eve(tmp_path / "eve.json", [FLOW, ALERT, ALERT_OTHER, ALERT_DUP])
    result = SuricataEngine._parse_eve(eve)
    assert result.alert_sids == frozenset({9000001, 42})
    assert result.alert_count == 3
    assert result.fired(9000001)
    assert not result.fired(99)


def test_parse_eve_missing_file_is_an_error(tmp_path):
    with pytest.raises(EngineError, match="was not written"):
        SuricataEngine._parse_eve(tmp_path / "absent.json")


def test_rules_loaded_guard_raises_on_failed_rule(tmp_path):
    with pytest.raises(EngineError, match="did not load cleanly"):
        SuricataEngine._assert_rules_loaded(
            tmp_path / "no.log", "1 rules successfully loaded, 1 rules failed"
        )


def test_rules_loaded_guard_raises_on_zero_rules(tmp_path):
    with pytest.raises(EngineError, match="did not load cleanly"):
        SuricataEngine._assert_rules_loaded(
            tmp_path / "no.log", "0 rules successfully loaded, 0 rules failed"
        )


def test_rules_loaded_guard_passes_clean_load(tmp_path):
    SuricataEngine._assert_rules_loaded(
        tmp_path / "no.log", "1 rules successfully loaded, 0 rules failed"
    )


def test_rules_loaded_guard_is_noop_on_unknown_wording(tmp_path):
    # A future Suricata that phrases this differently must not false-fail a
    # genuinely good run.
    SuricataEngine._assert_rules_loaded(tmp_path / "no.log", "engine started")

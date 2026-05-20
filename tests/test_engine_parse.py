"""Engine internals that need no external tool: eve.json parsing, the
rule-load guard, and Zeek notice.log parsing. These run everywhere and pin
down the logic the live replays depend on.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netdetect.engine import EngineError, SuricataEngine, ZeekEngine

ALERT = {"event_type": "alert", "alert": {"signature_id": 9000001}}
ALERT_OTHER = {"event_type": "alert", "alert": {"signature_id": 42}}
FLOW = {"event_type": "flow", "flow": {"pkts_toserver": 3}}


def _write_eve(path: Path, records: list) -> Path:
    body = "\n".join(json.dumps(r) for r in records)
    # A blank line and a truncated record: the parser must survive both.
    path.write_text(body + "\n\n{not valid json\n", encoding="utf-8")
    return path


def test_parse_eve_collects_alert_sids_and_skips_noise(tmp_path):
    # Two ALERTs with the same sid prove dedup; ALERT_OTHER proves separate
    # sids land separately; FLOW proves non-alert events are skipped.
    eve = _write_eve(tmp_path / "eve.json", [FLOW, ALERT, ALERT_OTHER, ALERT])
    result = SuricataEngine._parse_eve(eve)
    assert result.signals == frozenset({"9000001", "42"})
    assert result.fired("9000001")
    assert not result.fired("99")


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


_NOTICE_LOG = (
    "#separator \\x09\n"
    "#path\tnotice\n"
    "#fields\tts\tuid\tid.orig_h\tnote\tmsg\n"
    "#types\ttime\tstring\taddr\tenum\tstring\n"
    "1700000000.000000\tCabc\t10.20.30.40\tNetDetect::Beaconing\tperiodic\n"
    "1700000123.000000\tCdef\t10.20.30.41\tNetDetect::Beaconing\tperiodic\n"
)


def test_parse_notices_reads_note_column(tmp_path):
    log = tmp_path / "notice.log"
    log.write_text(_NOTICE_LOG, encoding="utf-8")
    result = ZeekEngine._parse_notices(log)
    assert result.signals == frozenset({"NetDetect::Beaconing"})
    assert result.fired("NetDetect::Beaconing")


def test_parse_notices_absent_log_means_clean(tmp_path):
    result = ZeekEngine._parse_notices(tmp_path / "notice.log")
    assert result.signals == frozenset()


def test_oversized_output_is_rejected(tmp_path, monkeypatch):
    # Pretend the cap is tiny so the test stays fast.
    monkeypatch.setattr("netdetect.engine._MAX_OUTPUT_BYTES", 64)
    eve = tmp_path / "eve.json"
    eve.write_bytes(b"x" * 256)
    with pytest.raises(EngineError, match="exceeds cap"):
        SuricataEngine._parse_eve(eve)

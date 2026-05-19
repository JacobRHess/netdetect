"""One bad-manifest-input per error path. Each test pins down a specific
ManifestError so a regression in the validator can't silently let bad data
through.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.manifest import ManifestError, load_manifest


def _write_files(tmp: Path, yaml_body: str) -> None:
    (tmp / "r.rules").write_text("alert ip any any -> any any (sid:1;)\n", encoding="utf-8")
    (tmp / "s.zeek").write_text("NetDetect::Demo\n", encoding="utf-8")
    (tmp / "f.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp / "detections.yaml").write_text(yaml_body, encoding="utf-8")


_BASE_SURICATA = (
    "  - id: ok\n"
    "    title: ok\n"
    "    rule_file: r.rules\n"
    "    sid: 1\n"
    "    attack: [T1071.001]\n"
    "    fixtures:\n"
    "      - pcap: f.pcap\n"
    "        expect: alert\n"
)


def test_top_level_must_be_a_mapping_with_detections(tmp_path):
    _write_files(tmp_path, "just a string\n")
    with pytest.raises(ManifestError, match="must be a mapping"):
        load_manifest(tmp_path)


def test_detections_list_cannot_be_empty(tmp_path):
    _write_files(tmp_path, "version: 1\ndetections: []\n")
    with pytest.raises(ManifestError, match="no detections"):
        load_manifest(tmp_path)


def test_unknown_engine_value(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    engine: snort\n"
        "    sid: 1\n    rule_file: r.rules\n    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="engine must be"):
        load_manifest(tmp_path)


def test_sid_must_be_positive_int(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    rule_file: r.rules\n"
        "    sid: 0\n    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="positive integer"):
        load_manifest(tmp_path)


def test_sid_must_appear_in_rule_file(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    rule_file: r.rules\n"
        "    sid: 9999\n    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="not found"):
        load_manifest(tmp_path)


def test_zeek_notice_must_appear_in_script(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    engine: zeek\n"
        "    script: s.zeek\n    notice: NetDetect::Missing\n"
        "    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="not referenced"):
        load_manifest(tmp_path)


def test_duplicate_signal_per_engine_rejected(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        + _BASE_SURICATA
        + "  - id: dup\n    title: dup\n    rule_file: r.rules\n"
        + "    sid: 1\n    attack: [T1071.001]\n"
        + "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="duplicate"):
        load_manifest(tmp_path)


def test_missing_required_key(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    rule_file: r.rules\n"
        "    sid: 1\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: alert\n",
    )
    with pytest.raises(ManifestError, match="missing required key 'attack'"):
        load_manifest(tmp_path)


def test_expect_must_be_a_string(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    rule_file: r.rules\n"
        "    sid: 1\n    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: 42\n",
    )
    with pytest.raises(ManifestError, match="must be a string"):
        load_manifest(tmp_path)


def test_expect_must_be_alert_or_clean(tmp_path):
    _write_files(
        tmp_path,
        "version: 1\ndetections:\n"
        "  - id: x\n    title: x\n    rule_file: r.rules\n"
        "    sid: 1\n    attack: [T1071.001]\n"
        "    fixtures:\n      - pcap: f.pcap\n        expect: maybe\n",
    )
    with pytest.raises(ManifestError, match="alert"):
        load_manifest(tmp_path)


def test_invalid_yaml_is_reported_as_manifest_error(tmp_path):
    _write_files(tmp_path, "version: 1\ndetections: [\n")
    with pytest.raises(ManifestError, match="not valid YAML"):
        load_manifest(tmp_path)


def test_missing_manifest_file_reports_clearly(tmp_path):
    with pytest.raises(ManifestError, match="manifest not found"):
        load_manifest(tmp_path)

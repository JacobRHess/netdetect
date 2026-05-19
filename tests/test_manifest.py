"""Manifest contract. No engine, no scapy, runs anywhere.

These guard the data model the rest of the suite trusts: every detection has
a source, a unique signal, an ATT&CK mapping and at least one alert and one
clean fixture, the signal is actually present in the source, and a
hand-edited manifest cannot point the harness outside the repo.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.manifest import EngineKind, Expect, ManifestError, load_manifest

ROOT = Path(__file__).resolve().parents[1]


def test_manifest_loads_and_paths_exist():
    manifest = load_manifest(ROOT)
    assert manifest.detections, "manifest resolved to zero detections"
    for det in manifest.detections:
        assert det.source.is_file()
        assert det.attack, f"{det.id} has no ATT&CK mapping"
        for fx in det.fixtures:
            assert fx.pcap.is_file()


def test_every_detection_has_both_polarities():
    for det in load_manifest(ROOT).detections:
        polarities = {fx.expect for fx in det.fixtures}
        assert Expect.ALERT in polarities, f"{det.id} has no alert fixture"
        assert Expect.CLEAN in polarities, f"{det.id} has no clean fixture"


def test_signals_are_unique_per_engine():
    keys = [(d.engine, d.signal) for d in load_manifest(ROOT).detections]
    assert len(keys) == len(set(keys))


def test_signal_is_present_in_its_source():
    # The loader enforces this; this test documents the guarantee and would
    # catch a regression in that enforcement.
    for det in load_manifest(ROOT).detections:
        text = det.source.read_text(encoding="utf-8")
        needle = f"sid:{det.signal};" if det.engine is EngineKind.SURICATA else det.signal
        assert needle in text, f"{det.id}: {needle!r} missing from {det.source.name}"


def test_both_engines_are_represented():
    engines = {d.engine for d in load_manifest(ROOT).detections}
    assert engines == {EngineKind.SURICATA, EngineKind.ZEEK}


def test_path_traversal_in_manifest_is_rejected(tmp_path):
    (tmp_path / "detections.yaml").write_text(
        "version: 1\n"
        "detections:\n"
        "  - id: escape\n"
        "    title: tries to leave the repo\n"
        "    rule_file: ../../../../etc/hosts\n"
        "    sid: 1\n"
        "    attack: [T0000]\n"
        "    fixtures:\n"
        "      - pcap: ../../../../etc/hosts\n"
        "        expect: alert\n",
        encoding="utf-8",
    )
    with pytest.raises(ManifestError, match="outside the repository"):
        load_manifest(tmp_path)


def test_malformed_attack_id_is_rejected(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "r.rules").write_text("alert ip any any -> any any (sid:1;)\n")
    (tmp_path / "f.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp_path / "detections.yaml").write_text(
        "version: 1\n"
        "detections:\n"
        "  - id: typo\n"
        "    title: technique id has a typo\n"
        "    rule_file: r.rules\n"
        "    sid: 1\n"
        "    attack: [T107]\n"
        "    fixtures:\n"
        "      - pcap: f.pcap\n"
        "        expect: alert\n",
        encoding="utf-8",
    )
    with pytest.raises(ManifestError, match="not a valid ATT&CK identifier"):
        load_manifest(tmp_path)

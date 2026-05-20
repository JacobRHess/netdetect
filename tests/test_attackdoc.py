"""docs/ATTACK.md is generated, so it must equal the generator and the
generator must refuse to emit a blank name.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect.attackdoc import render

ROOT = Path(__file__).resolve().parents[1]


def test_committed_attack_doc_matches_generator():
    committed = (ROOT / "docs" / "ATTACK.md").read_text(encoding="utf-8")
    assert committed == render(ROOT), (
        "docs/ATTACK.md is stale (run: uv run python -m netdetect.attackdoc > docs/ATTACK.md)"
    )


def test_main_prints_render_to_stdout(capsys):
    from netdetect.attackdoc import main, render

    assert main() == 0
    assert capsys.readouterr().out == render(ROOT)


def test_render_refuses_unmapped_technique(tmp_path):
    (tmp_path / "r.rules").write_text("alert ip any any -> any any (sid:1;)\n")
    (tmp_path / "f.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp_path / "detections.yaml").write_text(
        "version: 1\n"
        "detections:\n"
        "  - id: unmapped\n"
        "    title: uses a technique with no name on file\n"
        "    rule_file: r.rules\n"
        "    sid: 1\n"
        "    attack: [T9999]\n"
        "    fixtures:\n"
        "      - pcap: f.pcap\n"
        "        expect: alert\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="no ATT&CK name on file"):
        render(tmp_path)

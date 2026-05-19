"""The committed PCAPs must be exactly what fixtures/generate.py produces.

If this fails, the fixtures and the generator have drifted apart and no one
can trust that the checked-in traffic is what the rules were tested against.
Regenerate with `python -m fixtures.generate` and commit the result.
"""

from __future__ import annotations

from pathlib import Path

import pytest

scapy = pytest.importorskip("scapy", reason="scapy not installed")

from fixtures.generate import FIXTURES, build_all  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
COMMITTED = ROOT / "fixtures" / "pcaps"


def test_committed_pcaps_are_byte_identical_to_generator(tmp_path):
    build_all(into=tmp_path)
    drift = []
    for name in FIXTURES:
        committed = (COMMITTED / name).read_bytes()
        regenerated = (tmp_path / name).read_bytes()
        if committed != regenerated:
            drift.append(name)
    assert not drift, (
        "committed fixtures differ from the generator: "
        + ", ".join(drift)
        + " (run: python -m fixtures.generate)"
    )

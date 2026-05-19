"""End-to-end CLI smoke. No engine is installed during these tests, so the
exit codes and the output we assert against are the ones a reviewer would
see on a Windows or fresh dev box.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netdetect import cli
from netdetect.engine import EngineError, ReplayResult
from netdetect.manifest import EngineKind

ROOT = Path(__file__).resolve().parents[1]


class _FakeEngine:
    """Plays both engines for the CLI's purposes.

    `fire_for` maps an alert-fixture pcap filename to the signal the
    engine should report for it. A clean fixture, or a pcap not in the
    map, gets an empty result, which mirrors how a real engine behaves
    on benign traffic.
    """

    name = "fake"

    def __init__(self, fire_for: dict[str, str] | None = None, raises: bool = False) -> None:
        self._fire_for = dict(fire_for or {})
        self._raises = raises

    def replay(self, pcap: Path, source: Path) -> ReplayResult:
        if self._raises:
            raise EngineError("simulated failure")
        signal = self._fire_for.get(pcap.name)
        return ReplayResult(signals=frozenset({signal} if signal else set()))

    def version(self) -> str:
        return "fake 0"


@pytest.fixture(autouse=True)
def _pin_repo_root(monkeypatch):
    monkeypatch.setattr(cli, "_repo_root", lambda: ROOT)


def test_list_prints_every_detection(capsys):
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    for ident in ("dns-tunneling", "periodic-beaconing", "ssh-nonstandard-port"):
        assert ident in out


def test_run_exits_2_when_no_engine_installed(monkeypatch, capsys):
    # Force the no-engine path so this works regardless of whether the test
    # host has Suricata/Zeek installed.
    monkeypatch.setattr(cli, "_available_engines", dict)
    code = cli.main(["run"])
    assert code == 2
    assert "no engine on PATH" in capsys.readouterr().err


def test_report_writes_a_self_contained_page(tmp_path):
    out = tmp_path / "nested" / "report.html"
    assert cli.main(["report", "--out", str(out)]) == 0
    body = out.read_text(encoding="utf-8")
    assert body.startswith("<!doctype html>")
    # Every detection from the real manifest should appear in the page.
    assert "netdetect validation report" in body
    assert "periodic-beaconing" in body
    # The page must not embed an external resource.
    assert "http://" not in body
    assert "https://" not in body


def test_unknown_command_exits_nonzero():
    with pytest.raises(SystemExit) as exc:
        cli.main(["does-not-exist"])
    assert exc.value.code != 0


def test_manifest_error_path_returns_two(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(cli, "_repo_root", lambda: tmp_path)  # empty: no manifest
    assert cli.main(["list"]) == 2
    assert "manifest" in capsys.readouterr().err


def _all_signals_engine(root):
    """An engine that fires the right signal for every alert fixture and
    nothing for the benign ones, so the manifest passes end to end."""
    fire_for: dict[str, str] = {}
    for det in cli.load_manifest(root).detections:
        for fx in det.fixtures:
            if fx.expect.value == "alert":
                fire_for[fx.pcap.name] = det.signal
    return _FakeEngine(fire_for=fire_for)


def test_run_passes_when_every_signal_fires(monkeypatch, capsys):
    engine = _all_signals_engine(ROOT)
    monkeypatch.setattr(cli, "_available_engines", lambda: dict.fromkeys(EngineKind, engine))
    assert cli.main(["run"]) == 0
    out = capsys.readouterr().out
    assert "evaluated cases passed" in out
    assert "FAIL" not in out


def test_run_filters_by_id(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "_available_engines",
        lambda: dict.fromkeys(EngineKind, _all_signals_engine(ROOT)),
    )
    assert cli.main(["run", "--id", "icmp-tunnel"]) == 0
    out = capsys.readouterr().out
    assert "icmp-tunnel" in out
    assert "dns-tunneling" not in out


def test_run_unknown_id_returns_two(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "_available_engines",
        lambda: dict.fromkeys(EngineKind, _all_signals_engine(ROOT)),
    )
    assert cli.main(["run", "--id", "no-such-detection"]) == 2
    assert "no detections matched" in capsys.readouterr().err


def test_run_reports_engine_error_per_case(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "_available_engines",
        lambda: dict.fromkeys(EngineKind, _FakeEngine(raises=True)),
    )
    assert cli.main(["run"]) == 1
    assert "ERROR" in capsys.readouterr().err


def test_report_writes_engine_error_into_cells(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        cli,
        "_available_engines",
        lambda: dict.fromkeys(EngineKind, _FakeEngine(raises=True)),
    )
    out = tmp_path / "r.html"
    assert cli.main(["report", "--out", str(out)]) == 0
    body = out.read_text(encoding="utf-8")
    # The HTML must reflect the engine failure as a FAIL pill, not skip it.
    assert "pill fail" in body

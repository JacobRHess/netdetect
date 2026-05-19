"""Replay a PCAP through a detection engine and report which signals fired.

Two engines, one boundary. Suricata matches signatures and reports them by
sid. Zeek runs a script and reports `NOTICE`s by note name. The harness only
ever sees `Engine.replay(pcap, source) -> ReplayResult`, and a result is just
a set of opaque signal strings, so neither the harness nor the tests know or
care which engine ran.

Things that matter for review:

* Subprocesses are argument lists. No shell, anywhere. A hostile filename
  cannot become a command.
* Each engine runs in a private temp directory, never the repo, so a replay
  cannot clobber tracked files and parallel cases cannot race on output.
* Runs are wall-clock bounded. A capture that wedges a parser fails the case
  instead of hanging CI.
* A ruleset/script that fails to load is raised as a load error, not left to
  look like a detection that simply did not fire.
* Output is parsed defensively. We never assume a tool emits perfectly clean
  lines for every record.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

_RUN_TIMEOUT_SECONDS = 120

# Hard cap on how much output we will read from a single engine run. A capture
# that produces gigabytes of alerts is itself a failure mode; we would rather
# raise loudly than try to load it all into memory.
_MAX_OUTPUT_BYTES = 50 * 1024 * 1024

_SURICATA_DEFAULT_BIN = "suricata"
_ZEEK_DEFAULT_BIN = "zeek"

# Suricata logs "... N rules successfully loaded, M rules failed". Wording has
# been stable for years; if a version changes it the guard degrades to a
# no-op rather than false-failing a good run.
_RULES_LOADED_RE = re.compile(r"(\d+)\s+rules successfully loaded,\s+(\d+)\s+rules failed")


class EngineError(RuntimeError):
    """The engine could not run, or exited in a way we cannot interpret."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """The set of signals an engine raised for one capture.

    A signal is an opaque string: a Suricata sid rendered as text, or a Zeek
    note name. The harness compares it to the signal the manifest expects.
    """

    signals: frozenset[str]

    def fired(self, signal: str) -> bool:
        return signal in self.signals


@runtime_checkable
class Engine(Protocol):
    """Anything that can replay a capture against a source and report signals."""

    name: str

    def replay(self, pcap: Path, source: Path) -> ReplayResult: ...

    def version(self) -> str: ...


def _spawn(
    binary: str, argv: list[str], timeout: int, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    # argv is always a list (no shell), the binary is resolved by the caller
    # or honoured from an NETDETECT_*_BIN env var, and the only "input" is a
    # path to a pcap/rule file the manifest already confined to the repo.
    # S603 / S607 are the right defaults to enforce elsewhere; here they are
    # the entire reason this module exists.
    try:
        return subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            check=False,
        )
    except FileNotFoundError as exc:
        raise EngineError(f"{binary!r} not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise EngineError(f"{binary!r} exceeded {timeout}s") from exc


def _read_bounded(path: Path) -> str:
    """Read a file, but raise if it would consume more memory than we'll allow."""
    size = path.stat().st_size
    if size > _MAX_OUTPUT_BYTES:
        raise EngineError(f"{path.name} is {size} bytes, exceeds cap of {_MAX_OUTPUT_BYTES}")
    return path.read_text(encoding="utf-8", errors="replace")


class SuricataEngine:
    """Thin, deterministic wrapper around `suricata -r`."""

    name = "suricata"

    def __init__(self, binary: str | None = None, config: str | None = None) -> None:
        self.binary = binary or os.environ.get("NETDETECT_SURICATA_BIN", _SURICATA_DEFAULT_BIN)
        # An explicit config is optional. With none, Suricata uses its packaged
        # default, which already enables eve.json. Pinning rules with -S keeps
        # the run isolated regardless of what that default ships with.
        self.config = config or os.environ.get("NETDETECT_SURICATA_CONFIG")

    @classmethod
    def available(cls, binary: str | None = None) -> bool:
        name = binary or os.environ.get("NETDETECT_SURICATA_BIN", _SURICATA_DEFAULT_BIN)
        return shutil.which(name) is not None

    def version(self) -> str:
        proc = _spawn(self.binary, [self.binary, "-V"], timeout=15)
        return proc.stdout.strip() or proc.stderr.strip()

    def replay(self, pcap: Path, source: Path) -> ReplayResult:
        pcap = pcap.resolve(strict=True)
        source = source.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="netdetect-suri-") as workdir:
            out = Path(workdir)
            argv = [
                self.binary,
                "-r",
                str(pcap),
                "-S",
                str(source),
                "-l",
                str(out),
                "--runmode",
                "single",
                # Crafted fixtures carry deliberately blank checksums; without
                # this Suricata can drop packets before a rule ever sees them.
                "-k",
                "none",
            ]
            if self.config:
                argv += ["-c", self.config]

            proc = _spawn(self.binary, argv, timeout=_RUN_TIMEOUT_SECONDS, cwd=out)
            if proc.returncode != 0:
                raise EngineError(
                    f"suricata exited {proc.returncode} for {pcap.name}\n"
                    f"{proc.stderr.strip()[-2000:]}"
                )
            self._assert_rules_loaded(out / "suricata.log", proc.stderr)
            return self._parse_eve(out / "eve.json")

    @staticmethod
    def _assert_rules_loaded(log: Path, stderr: str) -> None:
        """Fail loudly when the ruleset did not actually load.

        Without this, a rule with a typo loads zero signatures, Suricata still
        exits 0, every alert fixture "just doesn't fire", and the failure looks
        like a detection miss instead of a broken rule.
        """
        haystack = stderr
        if log.is_file():
            haystack += "\n" + _read_bounded(log)
        match = _RULES_LOADED_RE.search(haystack)
        if match is None:
            return  # Unknown Suricata wording: do not risk a false failure.
        loaded, failed = int(match.group(1)), int(match.group(2))
        if failed > 0 or loaded == 0:
            raise EngineError(
                f"ruleset did not load cleanly ({loaded} loaded, {failed} "
                f"failed). The rule is broken, not the detection."
            )

    @staticmethod
    def _parse_eve(eve: Path) -> ReplayResult:
        if not eve.is_file():
            raise EngineError(f"expected {eve} was not written")
        signals: set[str] = set()
        for raw in _read_bounded(eve).splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict) or record.get("event_type") != "alert":
                continue
            alert = record.get("alert")
            sid = alert.get("signature_id") if isinstance(alert, dict) else None
            if isinstance(sid, int):
                signals.add(str(sid))
        return ReplayResult(signals=frozenset(signals))


class ZeekEngine:
    """Run a Zeek script over a PCAP and read back raised notices."""

    name = "zeek"

    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or os.environ.get("NETDETECT_ZEEK_BIN", _ZEEK_DEFAULT_BIN)

    @classmethod
    def available(cls, binary: str | None = None) -> bool:
        name = binary or os.environ.get("NETDETECT_ZEEK_BIN", _ZEEK_DEFAULT_BIN)
        return shutil.which(name) is not None

    def version(self) -> str:
        proc = _spawn(self.binary, [self.binary, "--version"], timeout=15)
        return proc.stdout.strip() or proc.stderr.strip()

    def replay(self, pcap: Path, source: Path) -> ReplayResult:
        pcap = pcap.resolve(strict=True)
        source = source.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="netdetect-zeek-") as workdir:
            out = Path(workdir)
            argv = [self.binary, "-r", str(pcap), str(source)]
            proc = _spawn(self.binary, argv, timeout=_RUN_TIMEOUT_SECONDS, cwd=out)
            if proc.returncode != 0:
                raise EngineError(
                    f"zeek exited {proc.returncode} for {pcap.name}\n{proc.stderr.strip()[-2000:]}"
                )
            # No notice.log means no notice fired. For a clean exit that is a
            # legitimately empty result, not a failure.
            return self._parse_notices(out / "notice.log")

    @staticmethod
    def _parse_notices(notice_log: Path) -> ReplayResult:
        if not notice_log.is_file():
            return ReplayResult(signals=frozenset())
        signals: set[str] = set()
        note_col: int | None = None
        for raw in _read_bounded(notice_log).splitlines():
            line = raw.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                note_col = fields.index("note") if "note" in fields else None
                continue
            if line.startswith("#") or not line:
                continue
            if note_col is None:
                continue
            columns = line.split("\t")
            if note_col < len(columns):
                signals.add(columns[note_col])
        return ReplayResult(signals=frozenset(signals))

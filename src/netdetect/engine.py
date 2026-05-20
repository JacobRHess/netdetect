"""Replay a PCAP through a detection engine and report which signals fired.

Two engines, one boundary. Suricata matches signatures and reports them by
sid. Zeek runs a script and reports notices by name. The harness only ever
sees `Engine.replay(pcap, source) -> ReplayResult`, and a result is just a
set of opaque signal strings, so neither the harness nor the tests know or
care which engine ran.

Things that matter for review: every subprocess is an argument list (no
shell), every replay runs in a private temp directory, every run is wall-
clock bounded, a ruleset or script that fails to load is raised as a load
error instead of looking like a detection miss, and engine output is parsed
defensively with a hard memory ceiling.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Protocol, runtime_checkable

_RUN_TIMEOUT_SECONDS = 120

# Hard cap on how much output we will read from a single engine run. A
# capture that produces gigabytes of alerts is itself a failure mode; we
# would rather raise loudly than try to load it all into memory.
_MAX_OUTPUT_BYTES = 50 * 1024 * 1024

# Suricata logs "... N rules successfully loaded, M rules failed". Wording
# has been stable for years; if a future version phrases this differently
# the guard degrades to a no-op rather than false-failing a good run.
_RULES_LOADED_RE = re.compile(r"(\d+)\s+rules successfully loaded,\s+(\d+)\s+rules failed")


class EngineError(RuntimeError):
    """The engine could not run, or exited in a way we cannot interpret."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """The set of signals an engine raised for one capture.

    A signal is an opaque string: a Suricata sid rendered as text, or a Zeek
    notice name. The harness compares it to the signal the manifest expects.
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
    """Run a subprocess with no shell and a hard timeout.

    Argv is always a list, the binary comes from a caller-trusted source
    (NETDETECT_*_BIN env or a documented default), and the only paths that
    end up in argv have been confined to the repository by the manifest
    loader. S603 and S607 exist to enforce this discipline elsewhere; here,
    enforcing the discipline is the entire job of this function.
    """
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
    """Read a file, raising if it would consume more memory than we'll allow."""
    size = path.stat().st_size
    if size > _MAX_OUTPUT_BYTES:
        raise EngineError(f"{path.name} is {size} bytes, exceeds cap of {_MAX_OUTPUT_BYTES}")
    return path.read_text(encoding="utf-8", errors="replace")


class _SubprocessEngine(ABC):
    """Common scaffolding for engines that drive a binary on disk.

    Subclasses declare the binary, the env-var override and the version
    flag, then plug in two operations: how to build the argv for a replay
    and how to interpret the working directory afterwards.
    """

    # `name` is an instance attribute in the Engine protocol; the others are
    # class-level configuration only the engine itself touches.
    name: str
    _default_bin: ClassVar[str]
    _env_var: ClassVar[str]
    _version_flag: ClassVar[str]
    _tmp_prefix: ClassVar[str]

    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or os.environ.get(self._env_var, self._default_bin)

    @classmethod
    def available(cls, binary: str | None = None) -> bool:
        candidate = binary or os.environ.get(cls._env_var, cls._default_bin)
        return shutil.which(candidate) is not None

    def version(self) -> str:
        proc = _spawn(self.binary, [self.binary, self._version_flag], timeout=15)
        return proc.stdout.strip() or proc.stderr.strip()

    def replay(self, pcap: Path, source: Path) -> ReplayResult:
        pcap = pcap.resolve(strict=True)
        source = source.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix=self._tmp_prefix) as workdir:
            out = Path(workdir)
            argv = self._build_argv(pcap, source, out)
            proc = _spawn(self.binary, argv, timeout=_RUN_TIMEOUT_SECONDS, cwd=out)
            if proc.returncode != 0:
                raise EngineError(
                    f"{self.name} exited {proc.returncode} for {pcap.name}\n"
                    f"{proc.stderr.strip()[-2000:]}"
                )
            return self._post_run(out, proc.stderr)

    @abstractmethod
    def _build_argv(self, pcap: Path, source: Path, workdir: Path) -> list[str]: ...

    @abstractmethod
    def _post_run(self, workdir: Path, stderr: str) -> ReplayResult: ...


class SuricataEngine(_SubprocessEngine):
    """Wrapper around `suricata -r` that reports alerts by sid."""

    name = "suricata"
    _default_bin = "suricata"
    _env_var = "NETDETECT_SURICATA_BIN"
    _version_flag = "-V"
    _tmp_prefix = "netdetect-suri-"

    def __init__(self, binary: str | None = None, config: str | None = None) -> None:
        super().__init__(binary)
        # An explicit config is optional. With none, Suricata uses its
        # packaged default, which already enables eve.json. Pinning the
        # ruleset with -S keeps each run isolated regardless of what the
        # default ships with.
        self.config = config or os.environ.get("NETDETECT_SURICATA_CONFIG")

    def _build_argv(self, pcap: Path, source: Path, workdir: Path) -> list[str]:
        # -k none: crafted fixtures carry deliberately blank checksums, so
        # without this Suricata can drop packets before a rule ever sees them.
        argv = [
            self.binary,
            "-r",
            str(pcap),
            "-S",
            str(source),
            "-l",
            str(workdir),
            "--runmode",
            "single",
            "-k",
            "none",
        ]
        if self.config:
            argv += ["-c", self.config]
        return argv

    def _post_run(self, workdir: Path, stderr: str) -> ReplayResult:
        self._assert_rules_loaded(workdir / "suricata.log", stderr)
        return self._parse_eve(workdir / "eve.json")

    @staticmethod
    def _assert_rules_loaded(log: Path, stderr: str) -> None:
        """Fail loudly when the ruleset did not actually load.

        Without this, a rule with a typo loads zero signatures, Suricata
        exits 0, every alert fixture "just doesn't fire", and the failure
        looks like a detection miss instead of a broken rule.
        """
        haystack = stderr
        if log.is_file():
            haystack += "\n" + _read_bounded(log)
        match = _RULES_LOADED_RE.search(haystack)
        if match is None:
            return  # unknown Suricata wording; do not risk a false failure.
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
        for line in _read_bounded(eve).splitlines():
            if not line.strip():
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


class ZeekEngine(_SubprocessEngine):
    """Wrapper around `zeek -r` that reports raised notices by name."""

    name = "zeek"
    _default_bin = "zeek"
    _env_var = "NETDETECT_ZEEK_BIN"
    _version_flag = "--version"
    _tmp_prefix = "netdetect-zeek-"

    def _build_argv(self, pcap: Path, source: Path, workdir: Path) -> list[str]:
        del workdir  # zeek writes to cwd, set by the base class
        return [self.binary, "-r", str(pcap), str(source)]

    def _post_run(self, workdir: Path, stderr: str) -> ReplayResult:
        del stderr  # zeek puts everything we need in notice.log
        return self._parse_notices(workdir / "notice.log")

    @staticmethod
    def _parse_notices(notice_log: Path) -> ReplayResult:
        # No notice.log means no notice fired. For a clean exit that is a
        # legitimately empty result, not a failure.
        if not notice_log.is_file():
            return ReplayResult(signals=frozenset())
        signals: set[str] = set()
        note_col: int | None = None
        for line in _read_bounded(notice_log).splitlines():
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                note_col = fields.index("note") if "note" in fields else None
                continue
            if not line or line.startswith("#") or note_col is None:
                continue
            columns = line.split("\t")
            if note_col < len(columns):
                signals.add(columns[note_col])
        return ReplayResult(signals=frozenset(signals))

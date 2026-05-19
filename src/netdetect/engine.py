"""Run a PCAP through Suricata with one isolated ruleset and read back alerts.

Design notes that matter for review:

* Subprocesses are always argument lists. There is no shell anywhere, so a
  hostile filename cannot turn into a command.
* Suricata runs against a private temp directory, never the repo, so a replay
  cannot clobber tracked files and concurrent cases cannot race on eve.json.
* The run is wall-clock bounded. A pcap that wedges the parser fails the case
  instead of hanging CI forever.
* A rule that fails to load is reported as a rule error, not as a silent
  "the detection did not fire". That distinction is the whole point of a
  validation harness.
* eve.json is parsed line by line and bad lines are skipped. We never trust the
  tool to emit perfectly clean JSON for every record.

`Engine` is the boundary the harness and tests depend on. A second engine
(Zeek) implements the same protocol and nothing else changes.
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

_DEFAULT_BIN = "suricata"
_RUN_TIMEOUT_SECONDS = 120

# Suricata logs e.g. "1 rule files processed. 1 rules successfully loaded, 0
# rules failed". Wording has been stable for years, but if a version changes
# it the check degrades to a no-op rather than false-failing a good run.
_RULES_LOADED_RE = re.compile(r"(\d+)\s+rules successfully loaded,\s+(\d+)\s+rules failed")


class EngineError(RuntimeError):
    """The engine could not run, or exited in a way we cannot interpret."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """What a single PCAP replay produced."""

    alert_sids: frozenset[int]
    alert_count: int

    def fired(self, sid: int) -> bool:
        return sid in self.alert_sids


@runtime_checkable
class Engine(Protocol):
    """Anything that can replay a capture against a ruleset and report alerts."""

    def replay(self, pcap: Path, rules: Path) -> ReplayResult: ...


class SuricataEngine:
    """Thin, deterministic wrapper around `suricata -r`."""

    def __init__(self, binary: str | None = None, config: str | None = None) -> None:
        self.binary = binary or os.environ.get("NETDETECT_SURICATA_BIN", _DEFAULT_BIN)
        # An explicit config is optional. With none, Suricata uses its packaged
        # default, which already enables eve.json. Pinning rules with -S keeps
        # the run isolated regardless of what that default ships with.
        self.config = config or os.environ.get("NETDETECT_SURICATA_CONFIG")

    @classmethod
    def available(cls, binary: str | None = None) -> bool:
        name = binary or os.environ.get("NETDETECT_SURICATA_BIN", _DEFAULT_BIN)
        return shutil.which(name) is not None

    def version(self) -> str:
        proc = self._spawn([self.binary, "-V"], timeout=15)
        return proc.stdout.strip() or proc.stderr.strip()

    def replay(self, pcap: Path, rules: Path) -> ReplayResult:
        pcap = pcap.resolve(strict=True)
        rules = rules.resolve(strict=True)

        with tempfile.TemporaryDirectory(prefix="netdetect-") as workdir:
            out = Path(workdir)
            argv = [
                self.binary,
                "-r",
                str(pcap),
                "-S",
                str(rules),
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

            proc = self._spawn(argv, timeout=_RUN_TIMEOUT_SECONDS, cwd=out)
            # Suricata returns non-zero for genuine startup failures (bad
            # config, unreadable pcap). A clean replay with zero alerts is 0.
            if proc.returncode != 0:
                raise EngineError(
                    f"suricata exited {proc.returncode} for {pcap.name}\n"
                    f"{proc.stderr.strip()[-2000:]}"
                )
            self._assert_rules_loaded(out / "suricata.log", proc.stderr)
            return self._parse_eve(out / "eve.json")

    def _spawn(
        self, argv: list[str], timeout: int, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
                check=False,
            )
        except FileNotFoundError as exc:
            raise EngineError(f"suricata binary {self.binary!r} not found on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise EngineError(f"suricata exceeded {timeout}s on {' '.join(argv)}") from exc

    @staticmethod
    def _assert_rules_loaded(log: Path, stderr: str) -> None:
        """Fail loudly when the ruleset did not actually load.

        Without this, a rule with a typo loads zero signatures, Suricata still
        exits 0, every alert fixture "just doesn't fire", and the failure looks
        like a detection miss instead of a broken rule.
        """
        haystack = stderr
        if log.is_file():
            haystack += "\n" + log.read_text(encoding="utf-8", errors="replace")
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
            # No eve.json means Suricata never produced output. For a run that
            # exited cleanly that is a real failure, not "zero alerts".
            raise EngineError(f"expected {eve} was not written")

        sids: set[int] = set()
        count = 0
        for raw in eve.read_text(encoding="utf-8", errors="replace").splitlines():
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
                sids.add(sid)
                count += 1
        return ReplayResult(alert_sids=frozenset(sids), alert_count=count)

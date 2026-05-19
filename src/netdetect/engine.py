"""Run a PCAP through Suricata with one isolated ruleset and read back alerts.

Design notes that matter for review:

* Subprocesses are always argument lists. There is no shell anywhere, so a
  hostile filename cannot turn into a command.
* Suricata runs against a private temp directory, never the repo, so a replay
  cannot clobber tracked files and concurrent cases cannot race on eve.json.
* The run is wall-clock bounded. A pcap that wedges the parser fails the case
  instead of hanging CI forever.
* eve.json is parsed line by line and bad lines are skipped. We never trust the
  tool to emit perfectly clean JSON for every record.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_BIN = "suricata"
_RUN_TIMEOUT_SECONDS = 120


class EngineError(RuntimeError):
    """Suricata could not be run, or exited in a way we cannot interpret."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """What a single PCAP-through-Suricata run produced."""

    alert_sids: frozenset[int]
    alert_count: int

    def fired(self, sid: int) -> bool:
        return sid in self.alert_sids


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
            # Suricata returns non-zero for genuine startup failures (bad rule,
            # unreadable pcap). A clean replay with zero alerts is exit 0.
            if proc.returncode != 0:
                raise EngineError(
                    f"suricata exited {proc.returncode} for {pcap.name}\n"
                    f"{proc.stderr.strip()[-2000:]}"
                )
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
    def _parse_eve(eve: Path) -> ReplayResult:
        if not eve.is_file():
            # No eve.json means Suricata never produced output. For a run that
            # exited cleanly that is a real failure, not "zero alerts".
            raise EngineError(f"expected {eve} was not written")

        sids: set[int] = set()
        count = 0
        for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_type") != "alert":
                continue
            sid = record.get("alert", {}).get("signature_id")
            if isinstance(sid, int):
                sids.add(sid)
                count += 1
        return ReplayResult(alert_sids=frozenset(sids), alert_count=count)

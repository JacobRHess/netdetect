"""`netdetect` command. Lets a reviewer run the whole pack by hand.

netdetect list                 show every detection and its ATT&CK mapping
netdetect run [--id ID ...]    replay fixtures, print a table, set exit code
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from netdetect.engine import EngineError, SuricataEngine
from netdetect.harness import evaluate
from netdetect.manifest import ManifestError, load_manifest


def _repo_root() -> Path:
    # The package lives at <root>/src/netdetect; the manifest sits at <root>.
    return Path(__file__).resolve().parents[2]


def _cmd_list(root: Path) -> int:
    manifest = load_manifest(root)
    for det in manifest.detections:
        print(f"{det.id}  (sid {det.sid})")
        print(f"  {det.title}")
        print(f"  ATT&CK: {', '.join(det.attack)}")
        print(f"  rule:   {det.rule_file.relative_to(root)}")
        for fx in det.fixtures:
            print(f"    [{fx.expect.value:<5}] {fx.pcap.relative_to(root)}")
    return 0


def _cmd_run(root: Path, only: list[str]) -> int:
    manifest = load_manifest(root)
    if not SuricataEngine.available():
        print(
            "suricata is not on PATH. Install it or set NETDETECT_SURICATA_BIN.",
            file=sys.stderr,
        )
        return 2

    engine = SuricataEngine()
    print(f"engine: {engine.version()}\n")

    cases = manifest.cases()
    if only:
        wanted = set(only)
        cases = [(d, f) for d, f in cases if d.id in wanted]
        if not cases:
            print(f"no detections matched {sorted(wanted)}", file=sys.stderr)
            return 2

    failures = 0
    for detection, fixture in cases:
        try:
            verdict = evaluate(detection, fixture, engine)
        except EngineError as exc:
            failures += 1
            print(f"ERROR {detection.id} / {fixture.name}: {exc}", file=sys.stderr)
            continue
        mark = "ok  " if verdict.passed else "FAIL"
        if not verdict.passed:
            failures += 1
        print(f"{mark}  {detection.id:<22} {fixture.name:<32} {verdict.detail}")

    total = len(cases)
    print(f"\n{total - failures}/{total} cases passed")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netdetect")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show detections and ATT&CK mappings")
    run = sub.add_parser("run", help="replay fixtures through Suricata")
    run.add_argument(
        "--id",
        action="append",
        default=[],
        metavar="ID",
        help="limit to one or more detection ids (repeatable)",
    )

    args = parser.parse_args(argv)
    root = _repo_root()
    try:
        if args.command == "list":
            return _cmd_list(root)
        return _cmd_run(root, args.id)
    except ManifestError as exc:
        print(f"manifest error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

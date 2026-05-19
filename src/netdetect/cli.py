"""`netdetect` command. Lets a reviewer drive the whole pack by hand.

netdetect list                  detections and their ATT&CK mappings
netdetect run [--id ID ...]     replay fixtures, print a table, set exit
netdetect report [--out PATH]   write the self-contained HTML report
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from netdetect.engine import Engine, EngineError, SuricataEngine, ZeekEngine
from netdetect.harness import evaluate
from netdetect.manifest import EngineKind, ManifestError, load_manifest
from netdetect.report import CellResult, Results, render


def _repo_root() -> Path:
    # The package lives at <root>/src/netdetect; the manifest sits at <root>.
    return Path(__file__).resolve().parents[2]


def _available_engines() -> dict[EngineKind, Engine]:
    engines: dict[EngineKind, Engine] = {}
    if SuricataEngine.available():
        engines[EngineKind.SURICATA] = SuricataEngine()
    if ZeekEngine.available():
        engines[EngineKind.ZEEK] = ZeekEngine()
    return engines


def _cmd_list(root: Path) -> int:
    manifest = load_manifest(root)
    for det in manifest.detections:
        print(f"{det.id}  [{det.engine}] signal={det.signal}")
        print(f"  {det.title}")
        print(f"  ATT&CK: {', '.join(det.attack)}")
        print(f"  source: {det.source.relative_to(root)}")
        for fx in det.fixtures:
            print(f"    [{fx.expect.value:<5}] {fx.pcap.relative_to(root)}")
    return 0


def _cmd_run(root: Path, only: list[str]) -> int:
    manifest = load_manifest(root)
    engines = _available_engines()
    if not engines:
        print(
            "no engine on PATH. Install suricata and/or zeek "
            "(or set NETDETECT_SURICATA_BIN / NETDETECT_ZEEK_BIN).",
            file=sys.stderr,
        )
        return 2

    for kind, eng in engines.items():
        print(f"{kind}: {eng.version()}")
    print()

    cases = manifest.cases()
    if only:
        wanted = set(only)
        cases = [(d, f) for d, f in cases if d.id in wanted]
        if not cases:
            print(f"no detections matched {sorted(wanted)}", file=sys.stderr)
            return 2

    failures = skipped = 0
    for detection, fixture in cases:
        engine = engines.get(detection.engine)
        if engine is None:
            skipped += 1
            print(
                f"skip  {detection.id:<24} {fixture.name:<30} "
                f"{detection.engine} engine not installed"
            )
            continue
        try:
            verdict = evaluate(detection, fixture, engine)
        except EngineError as exc:
            failures += 1
            print(f"ERROR {detection.id} / {fixture.name}: {exc}", file=sys.stderr)
            continue
        if not verdict.passed:
            failures += 1
        mark = "ok  " if verdict.passed else "FAIL"
        print(f"{mark}  {detection.id:<24} {fixture.name:<30} {verdict.detail}")

    evaluated = len(cases) - skipped
    print(f"\n{evaluated - failures}/{evaluated} evaluated cases passed", end="")
    print(f" ({skipped} skipped, no engine)" if skipped else "")
    return 1 if failures else 0


def _cmd_report(root: Path, out: Path) -> int:
    manifest = load_manifest(root)
    engines = _available_engines()
    results: Results = {}
    for detection, fixture in manifest.cases():
        key = (detection.id, fixture.name)
        engine = engines.get(detection.engine)
        if engine is None:
            results[key] = CellResult(
                None, f"{detection.engine} engine not installed on this machine"
            )
            continue
        try:
            verdict = evaluate(detection, fixture, engine)
            results[key] = CellResult(verdict.passed, verdict.detail)
        except EngineError as exc:
            # Surface failures to the operator too, not only into the report.
            print(f"ERROR {detection.id} / {fixture.name}: {exc}", file=sys.stderr)
            results[key] = CellResult(False, str(exc))

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(manifest, results), encoding="utf-8")
    print(f"wrote {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netdetect")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show detections and ATT&CK mappings")
    run = sub.add_parser("run", help="replay fixtures through their engines")
    run.add_argument(
        "--id",
        action="append",
        default=[],
        metavar="ID",
        help="limit to one or more detection ids (repeatable)",
    )
    rep = sub.add_parser("report", help="write the self-contained HTML report")
    rep.add_argument(
        "--out",
        type=Path,
        default=Path("report.html"),
        help="output path (default: report.html)",
    )

    args = parser.parse_args(argv)
    root = _repo_root()
    try:
        if args.command == "list":
            return _cmd_list(root)
        if args.command == "report":
            return _cmd_report(root, args.out)
        return _cmd_run(root, args.id)
    except ManifestError as exc:
        print(f"manifest error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

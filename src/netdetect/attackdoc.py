"""Render docs/ATTACK.md from the manifest so the table cannot lie.

The mapping in the docs is generated, not hand-maintained. `python -m
netdetect.attackdoc` prints the file; CI diffs the result against the
committed copy on every push, so the ATT&CK table cannot drift away from
the manifest.
"""

from __future__ import annotations

from pathlib import Path

from netdetect.manifest import load_manifest

# ATT&CK has no public name lookup we want to vendor a copy of, so the names
# used in the table are kept here next to the techniques the pack actually
# claims. Adding a detection that uses a new technique adds a line here.
TECHNIQUE_NAMES = {
    "T1041": "Exfiltration Over C2 Channel",
    "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1095": "Non-Application Layer Protocol",
    "T1568.002": "Dynamic Resolution: Domain Generation Algorithms",
    "T1571": "Non-Standard Port",
    "T1572": "Protocol Tunneling",
    "S0154": "Cobalt Strike",
}


def render(root: Path) -> str:
    manifest = load_manifest(root)
    lines = [
        "# ATT&CK coverage",
        "",
        "Generated from `detections.yaml`. Regenerate after manifest changes:",
        "",
        "```bash",
        "uv run python -m netdetect.attackdoc > docs/ATTACK.md",
        "```",
        "",
        "| Technique | Name | Detection | Engine | Signal |",
        "|-----------|------|-----------|--------|--------|",
    ]
    missing = sorted(
        {t for det in manifest.detections for t in det.attack if t not in TECHNIQUE_NAMES}
    )
    if missing:
        raise ValueError(
            f"no ATT&CK name on file for {missing}; add them to TECHNIQUE_NAMES "
            f"so the table cannot ship a blank cell"
        )
    for det in manifest.detections:
        for technique in det.attack:
            lines.append(
                f"| {technique} | {TECHNIQUE_NAMES[technique]} | {det.id} "
                f"| {det.engine} | {det.signal} |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    print(render(root), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Render docs/ATTACK.md from the manifest so the table cannot lie.

The mapping in the docs is generated, never hand-maintained. `python -m
netdetect.attackdoc` prints the file; CI could diff it the same way it diffs
the fixtures if that table ever drifts.
"""

from __future__ import annotations

from pathlib import Path

from netdetect.manifest import load_manifest

# ATT&CK has no public name lookup we want to vendor a copy of, so the names
# used in the table are kept here next to the techniques the pack actually
# claims. Adding a detection that uses a new technique adds a line here.
TECHNIQUE_NAMES = {
    "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1095": "Non-Application Layer Protocol",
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
        "| Technique | Name | Detection | sid |",
        "|-----------|------|-----------|-----|",
    ]
    for det in manifest.detections:
        for technique in det.attack:
            name = TECHNIQUE_NAMES.get(technique, "(name not on file)")
            lines.append(f"| {technique} | {name} | {det.id} | {det.sid} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    print(render(root), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Typed view over detections.yaml.

Every path in the manifest is resolved and then checked to live inside the
repository root before it is ever handed to a subprocess. A manifest is
checked-in data, but treating it as untrusted input costs almost nothing and
removes a whole class of "the YAML pointed at /etc/..." surprises.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import yaml

# ATT&CK identifiers: techniques (T1071 / T1071.001), tactics (TA0011),
# software (S0154), groups (G0016), mitigations (M1031). A typo here would
# otherwise sail through into the docs as a real-looking mapping.
_ATTACK_ID_RE = re.compile(r"^(T\d{4}(\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|M\d{4})$")


class Expect(StrEnum):
    ALERT = "alert"
    CLEAN = "clean"


class ManifestError(ValueError):
    """Raised when detections.yaml is malformed or points outside the repo."""


@dataclass(frozen=True, slots=True)
class Fixture:
    pcap: Path
    expect: Expect

    @property
    def name(self) -> str:
        return self.pcap.name


@dataclass(frozen=True, slots=True)
class Detection:
    id: str
    title: str
    rule_file: Path
    sid: int
    attack: tuple[str, ...]
    fixtures: tuple[Fixture, ...]


@dataclass(frozen=True, slots=True)
class Manifest:
    root: Path
    detections: tuple[Detection, ...]

    def cases(self) -> list[tuple[Detection, Fixture]]:
        return [(d, f) for d in self.detections for f in d.fixtures]


def _contained_path(root: Path, raw: object, field: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ManifestError(f"{field}: expected a non-empty path string, got {raw!r}")
    candidate = (root / raw).resolve()
    if not candidate.is_relative_to(root):
        raise ManifestError(f"{field}: {raw!r} resolves outside the repository")
    if not candidate.is_file():
        raise ManifestError(f"{field}: {candidate} does not exist")
    return candidate


def _require(mapping: dict[str, object], key: str, ctx: str) -> object:
    if key not in mapping:
        raise ManifestError(f"{ctx}: missing required key {key!r}")
    return mapping[key]


def _require_str(mapping: dict[str, object], key: str, ctx: str) -> str:
    value = _require(mapping, key, ctx)
    if not isinstance(value, str):
        raise ManifestError(f"{ctx}: {key!r} must be a string, got {type(value).__name__}")
    return value


def load_manifest(root: Path, manifest_path: Path | None = None) -> Manifest:
    root = root.resolve()
    manifest_path = manifest_path or (root / "detections.yaml")
    try:
        doc = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ManifestError(f"manifest not found: {manifest_path}") from exc
    except yaml.YAMLError as exc:
        raise ManifestError(f"manifest is not valid YAML: {exc}") from exc

    if not isinstance(doc, dict) or "detections" not in doc:
        raise ManifestError("manifest must be a mapping with a 'detections' list")

    seen_sids: set[int] = set()
    detections: list[Detection] = []
    for index, entry in enumerate(doc["detections"]):
        ctx = f"detections[{index}]"
        if not isinstance(entry, dict):
            raise ManifestError(f"{ctx}: each detection must be a mapping")

        sid = _require(entry, "sid", ctx)
        if not isinstance(sid, int) or sid <= 0:
            raise ManifestError(f"{ctx}: sid must be a positive integer")
        if sid in seen_sids:
            raise ManifestError(f"{ctx}: duplicate sid {sid}")
        seen_sids.add(sid)

        attack = _require(entry, "attack", ctx)
        if not isinstance(attack, list) or not attack:
            raise ManifestError(f"{ctx}: attack must be a non-empty list")
        for technique in attack:
            if not isinstance(technique, str) or not _ATTACK_ID_RE.match(technique):
                raise ManifestError(f"{ctx}: {technique!r} is not a valid ATT&CK identifier")

        fixtures_raw = _require(entry, "fixtures", ctx)
        if not isinstance(fixtures_raw, list) or not fixtures_raw:
            raise ManifestError(f"{ctx}: fixtures must be a non-empty list")

        fixtures: list[Fixture] = []
        for fx_index, fx in enumerate(fixtures_raw):
            fx_ctx = f"{ctx}.fixtures[{fx_index}]"
            if not isinstance(fx, dict):
                raise ManifestError(f"{fx_ctx}: each fixture must be a mapping")
            try:
                expect = Expect(_require_str(fx, "expect", fx_ctx))
            except ValueError as exc:
                raise ManifestError(f"{fx_ctx}: expect must be 'alert' or 'clean'") from exc
            pcap = _contained_path(root, _require(fx, "pcap", fx_ctx), f"{fx_ctx}.pcap")
            fixtures.append(Fixture(pcap=pcap, expect=expect))

        detections.append(
            Detection(
                id=str(_require(entry, "id", ctx)),
                title=str(_require(entry, "title", ctx)),
                rule_file=_contained_path(
                    root, _require(entry, "rule_file", ctx), f"{ctx}.rule_file"
                ),
                sid=sid,
                attack=tuple(attack),
                fixtures=tuple(fixtures),
            )
        )

    if not detections:
        raise ManifestError("manifest contains no detections")
    return Manifest(root=root, detections=tuple(detections))

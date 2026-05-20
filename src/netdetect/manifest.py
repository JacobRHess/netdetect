"""Typed view over detections.yaml.

A detection names an engine, the source that engine runs (a Suricata rule
or a Zeek script), and the single signal that proves it: a sid for Suricata,
a notice name for Zeek. The loader treats the manifest as untrusted input
even though it is checked-in data, because the cost is small and the class
of mistakes that posture eliminates is large.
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

# Hard cap on detections.yaml size. A 1 MB manifest is already absurdly
# large; anything past this is a bug or an attack on the YAML parser rather
# than real configuration.
_MANIFEST_MAX_BYTES = 1 * 1024 * 1024


class EngineKind(StrEnum):
    SURICATA = "suricata"
    ZEEK = "zeek"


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
    engine: EngineKind
    source: Path
    signal: str
    attack: tuple[str, ...]
    fixtures: tuple[Fixture, ...]


@dataclass(frozen=True, slots=True)
class Manifest:
    root: Path
    detections: tuple[Detection, ...]

    def cases(self) -> list[tuple[Detection, Fixture]]:
        return [(d, f) for d in self.detections for f in d.fixtures]


# ---- low-level value helpers --------------------------------------------


def _require(mapping: dict[str, object], key: str, ctx: str) -> object:
    if key not in mapping:
        raise ManifestError(f"{ctx}: missing required key {key!r}")
    return mapping[key]


def _require_str(mapping: dict[str, object], key: str, ctx: str) -> str:
    value = _require(mapping, key, ctx)
    if not isinstance(value, str):
        raise ManifestError(f"{ctx}: {key!r} must be a string, got {type(value).__name__}")
    return value


def _contained_path(root: Path, raw: object, field: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ManifestError(f"{field}: expected a non-empty path string, got {raw!r}")
    candidate = (root / raw).resolve()
    if not candidate.is_relative_to(root):
        raise ManifestError(f"{field}: {raw!r} resolves outside the repository")
    if not candidate.is_file():
        raise ManifestError(f"{field}: {candidate} does not exist")
    return candidate


# ---- per-engine source resolution ---------------------------------------


def _parse_suricata(root: Path, entry: dict[str, object], ctx: str) -> tuple[Path, str]:
    sid = _require(entry, "sid", ctx)
    if not isinstance(sid, int) or sid <= 0:
        raise ManifestError(f"{ctx}: sid must be a positive integer")
    source = _contained_path(root, _require(entry, "rule_file", ctx), f"{ctx}.rule_file")
    # ET-style rules sometimes write `sid: 1000;` with a space; tolerate that
    # without losing the trailing-semicolon anchor that stops sid 1 from
    # accidentally matching sid 10.
    if not re.search(rf"\bsid:\s*{sid}\s*;", source.read_text(encoding="utf-8")):
        raise ManifestError(f"{ctx}: sid {sid} not found in {source.name}")
    return source, str(sid)


def _parse_zeek(root: Path, entry: dict[str, object], ctx: str) -> tuple[Path, str]:
    notice = _require_str(entry, "notice", ctx)
    source = _contained_path(root, _require(entry, "script", ctx), f"{ctx}.script")
    if notice not in source.read_text(encoding="utf-8"):
        raise ManifestError(f"{ctx}: notice {notice!r} not referenced in {source.name}")
    return source, notice


# ---- field validators ---------------------------------------------------


def _parse_attack(entry: dict[str, object], ctx: str) -> tuple[str, ...]:
    attack = _require(entry, "attack", ctx)
    if not isinstance(attack, list) or not attack:
        raise ManifestError(f"{ctx}: attack must be a non-empty list")
    for technique in attack:
        if not isinstance(technique, str) or not _ATTACK_ID_RE.match(technique):
            raise ManifestError(f"{ctx}: {technique!r} is not a valid ATT&CK identifier")
    return tuple(attack)


def _parse_fixtures(root: Path, entry: dict[str, object], ctx: str) -> tuple[Fixture, ...]:
    raw = _require(entry, "fixtures", ctx)
    if not isinstance(raw, list) or not raw:
        raise ManifestError(f"{ctx}: fixtures must be a non-empty list")
    fixtures: list[Fixture] = []
    for index, fx in enumerate(raw):
        fx_ctx = f"{ctx}.fixtures[{index}]"
        if not isinstance(fx, dict):
            raise ManifestError(f"{fx_ctx}: each fixture must be a mapping")
        raw_expect = _require_str(fx, "expect", fx_ctx)
        try:
            expect = Expect(raw_expect)
        except ValueError as exc:
            raise ManifestError(f"{fx_ctx}: expect must be 'alert' or 'clean'") from exc
        pcap = _contained_path(root, _require(fx, "pcap", fx_ctx), f"{fx_ctx}.pcap")
        fixtures.append(Fixture(pcap=pcap, expect=expect))
    return tuple(fixtures)


def _parse_detection(root: Path, entry: object, index: int) -> Detection:
    ctx = f"detections[{index}]"
    if not isinstance(entry, dict):
        raise ManifestError(f"{ctx}: each detection must be a mapping")

    try:
        engine = EngineKind(entry.get("engine", "suricata"))
    except ValueError as exc:
        raise ManifestError(f"{ctx}: engine must be 'suricata' or 'zeek'") from exc

    if engine is EngineKind.SURICATA:
        source, signal = _parse_suricata(root, entry, ctx)
    else:
        source, signal = _parse_zeek(root, entry, ctx)

    return Detection(
        id=_require_str(entry, "id", ctx),
        title=_require_str(entry, "title", ctx),
        engine=engine,
        source=source,
        signal=signal,
        attack=_parse_attack(entry, ctx),
        fixtures=_parse_fixtures(root, entry, ctx),
    )


# ---- public entry point -------------------------------------------------


def load_manifest(root: Path, manifest_path: Path | None = None) -> Manifest:
    root = root.resolve()
    manifest_path = manifest_path or (root / "detections.yaml")

    try:
        size = manifest_path.stat().st_size
    except FileNotFoundError as exc:
        raise ManifestError(f"manifest not found: {manifest_path}") from exc
    if size > _MANIFEST_MAX_BYTES:
        raise ManifestError(f"manifest is {size} bytes, exceeds cap of {_MANIFEST_MAX_BYTES}")

    try:
        doc = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ManifestError(f"manifest is not valid YAML: {exc}") from exc
    if not isinstance(doc, dict) or "detections" not in doc:
        raise ManifestError("manifest must be a mapping with a 'detections' list")

    detections: list[Detection] = []
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(doc["detections"]):
        detection = _parse_detection(root, entry, index)
        key = (detection.engine.value, detection.signal)
        if key in seen:
            raise ManifestError(
                f"detections[{index}]: duplicate {detection.engine} signal {detection.signal}"
            )
        seen.add(key)
        detections.append(detection)

    if not detections:
        raise ManifestError("manifest contains no detections")
    return Manifest(root=root, detections=tuple(detections))

"""netdetect: network detection rules paired with the traffic that proves them.

The public surface is intentionally small. Load a manifest, hand the cases to
an engine, assert the verdicts.
"""

from netdetect.manifest import Detection, Fixture, Manifest, load_manifest

__all__ = ["Detection", "Fixture", "Manifest", "load_manifest"]

# Architecture

The whole repository is organised around one boundary: a detection engine
takes a packet capture and one detection source, and reports a set of
signals. The harness compares the signals it expected to see against the
ones it actually saw. Nothing else in the codebase knows or cares which
engine ran.

```
                detections.yaml
                       │
                       │  load_manifest()
                       ▼
                 Manifest[Detection]
                       │
                       │  evaluate(detection, fixture, engine)
                       ▼
       ┌───────────────────────────────┐
       │  Engine (protocol)            │
       │  replay(pcap, source)         │
       │     -> ReplayResult           │
       └───────────────────────────────┘
            ▲                ▲
            │                │
   SuricataEngine        ZeekEngine
   (eve.json sids)       (notice.log notes)
```

A "signal" is an opaque string. For Suricata it is the sid rendered as
text; for Zeek it is the notice name. Strings either way, so the harness
and tests have no engine-specific code in them.

The manifest itself is treated as untrusted input even though it is
checked-in data. Every path it names is resolved and required to live
inside the repository before any subprocess can see it. Every detection's
signal must actually appear in its source file. ATT&CK ids must be
well-formed. A typo in the YAML fails the validator, not the rule
engine downstream.

The fixtures are built by code, not captured. `fixtures/generate.py` pins
MAC, IP, port, sequence number and timestamp on every packet, and CI
regenerates the directory and diffs it against the committed pcaps. There
is no way for the test traffic to silently drift away from what the
detections were written against. The same shape applies to
`docs/ATTACK.md`, which is generated from the manifest and diffed in CI.

What this design buys is that a new engine adds one class and one CI
step, and that a new detection adds one source file, two fixtures and
one manifest entry. Everything else is generated, validated or replayed.

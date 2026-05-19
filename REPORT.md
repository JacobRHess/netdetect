# netdetect: a project report

## What this is

`netdetect` is a network-detection-engineering project I built to make the
gap between "I wrote a rule" and "I know the rule works" mechanical. Every
detection in the repository ships with two packet captures: one the
detection must alert on, and one benign capture it must stay silent on. CI
replays every capture through a real detection engine on every push. A rule
that stops working, or starts matching everything, fails the build.

It is a small repository on purpose. The point is the methodology, not
breadth.

## Top-line claim

Seven detections across two engines (Suricata, Zeek), three of them
behavioural. Every detection has a true-positive and a true-negative
fixture, generated deterministically from code. Every fixture is replayed
through the real engine in CI; the latest green main-branch run produces
the HTML report attached to this README as an artifact. No claim in this
repository is unproven.

## What's in it

Engines:

- **Suricata** (signatures): `dns-tunneling`, `cobalt-strike-http`,
  `icmp-tunnel`, `ssh-nonstandard-port`.
- **Zeek** (behavioural scripts): `periodic-beaconing`, `nxdomain-burst`,
  `large-long-flow`.

Per-detection blind spots are documented in `docs/DETECTIONS.md`. The
ATT&CK mapping in `docs/ATTACK.md` is generated from the manifest and
CI-diffed against the source, so it cannot drift or carry a blank cell.

## Methodology

`detections.yaml` is the single source of truth. It maps each detection to
its engine, its source file, the one signal that proves it (a Suricata sid
or a Zeek notice name), the ATT&CK techniques it touches, and its
fixtures.

The harness depends on an `Engine` protocol with a single operation:
`replay(pcap, source) -> ReplayResult`. `SuricataEngine` reports
`signature_id`s from `eve.json`; `ZeekEngine` reports notice names from
`notice.log`. Signals are opaque strings either way, so the harness and
tests are engine-agnostic. A third engine adds one class and one CI step.

The fixtures are synthesised on purpose. Captured malware traffic cannot
be shipped, reviewed, or trusted packet by packet. Code-built traffic can
be read in full in `fixtures/generate.py`, every field is fixed
(MAC, IP, ports, sequence numbers, timestamps), and CI regenerates the
directory and diffs it against the committed pcaps. There is no way for
the test traffic to silently drift away from what the detections were
written against.

The validation contract is strict. An `alert` fixture must make exactly
that detection's signal fire. A `clean` fixture must not. Both halves are
required to pass. A source file that fails to load is raised as an engine
error, not left to look like a detection that simply did not fire.

## Engineering choices that matter

- **Defensive subprocess**: argument lists, never a shell. Private temp
  directory per run. Wall-clock timeout. 50 MB cap on engine output. The
  `# noqa: S603` and bandit `B404`/`B603` skips on those call sites
  document the threat model rather than suppress it.
- **Manifest as untrusted input**: every path is resolved and required to
  live inside the repository. ATT&CK ids must be well-formed. The signal
  named by a detection must actually appear in its source file. More
  than a dozen one-bad-input-per-error-path tests guard the validator.
  The audit pass added a 1 MB cap on the YAML before parsing.
- **Supply-chain**: `uv.lock` checked in, CI uses `uv sync --frozen`.
  Third-party GitHub Actions pinned to commit SHAs. `bandit` and
  `pip-audit` run on every push. The one CVE pip-audit currently flags
  (`GHSA-cq46-m9x9-j8w2` in scapy `load_session`) is unreachable from this
  codebase; the ignore is explicit and documented next to the code, not
  silent.
- **Type discipline**: `mypy --strict` clean. Coverage gate ≥ 90%
  (currently 92%) on every module except the engine wrappers, which are
  exercised by real replays in CI.
- **No AI cruft**: every doc comment exists because the *why* is not
  obvious from the code, and every blind spot in `docs/DETECTIONS.md` is
  written down on purpose.

## How to evaluate

For a 15-minute review:

1. Open `report.html` from the latest CI artifact (Actions tab >
   `netdetect-report`) to see the validation result.
2. Read `docs/ARCHITECTURE.md` for the seam.
3. Skim `docs/DETECTIONS.md` for the detection logic and blind spots.
4. Look at one detection end to end: pick `periodic-beaconing`, then
   `rules/zeek/beaconing.zeek`, `fixtures/generate.py::beaconing_alert`,
   `detections.yaml`. Same loop for every detection.

For a deeper look: `src/netdetect/manifest.py` and
`src/netdetect/engine.py` are the substrate; everything else is
generated, validated or replayed.

## Honest scope

- Seven detections is a sample, not full kill-chain coverage. The
  substrate is the deliverable; new detections are a small, well-defined
  change.
- The behavioural detectors are heuristics with documented limits.
  Jittered beacons defeat the periodic detector by design; a long-enough
  capture beats it back.
- The engines themselves (Suricata, Zeek) are outside the trust boundary.
  This project takes their output, it does not vouch for their internals.

## Roadmap

- A third engine (the `Engine` protocol exists exactly for this; the next
  natural fit is a flow-stats engine that does not need a packet-level
  parser).
- A statistics-driven detection that joins signal across pairs of
  detections.
- Branch protection on `main` and a SECURITY advisory workflow on the
  repo itself (Actions tab > Security policy is in `SECURITY.md`).

## Contact

Jacob Hess. GitHub `@JacobRHess`. Repository:
`https://github.com/JacobRHess/netdetect` (private at time of writing;
collaborator access on request).

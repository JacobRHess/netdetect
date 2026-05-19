# Security

## Threat model

netdetect runs untrusted-looking inputs (PCAPs, rule files, scripts)
through detection engines and reads back their output. In practice the
inputs in this repository are checked-in artefacts, but the code treats
them as untrusted on purpose:

- Manifest paths are resolved and required to live inside the
  repository. A `detections.yaml` that points at `/etc/passwd` is
  rejected before any subprocess sees it.
- Subprocesses are always invoked with argument lists, never through a
  shell. A hostile filename cannot become a command.
- Each engine run is in a private temp directory, never the repo, so a
  replay cannot clobber tracked files.
- Each engine run is wall-clock bounded. A capture that wedges a parser
  fails the case instead of hanging CI.
- Engine output is parsed defensively with a 50 MB ceiling per file. A
  runaway capture is reported, not loaded into memory.
- The manifest itself has a 1 MB ceiling before YAML is parsed at all.

The detection engines themselves (Suricata, Zeek) are not in this
project's trust boundary. Use packaged builds. Run replays on isolated
captures.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository
(Security tab > "Report a vulnerability") with a description and, if
possible, a minimal reproducer. I will respond within seven days.

For anything sensitive enough that GitHub itself is the wrong channel,
email `hess.jacobr@gmail.com` with the subject prefix `[netdetect
security]`.

## Known accepted risks

- **GHSA-cq46-m9x9-j8w2** (scapy `load_session` code execution): scapy
  is used here only as a packet-builder for synthetic test fixtures,
  never to load session files. The vulnerable code path is unreachable
  from this codebase. The advisory has no patched release as of
  publication; the ignore is documented in `.github/workflows/ci.yml`
  with the same justification. Revisit when scapy ships a fix.

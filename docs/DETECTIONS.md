# Detections

One section per rule: what it keys on, why that is a reasonable signal, what it
will miss, and what it will false-positive on. The blind spots are the point.
A detection you cannot describe the edges of is a detection you cannot tune.

## dns-tunneling (sid 9000001)

**ATT&CK:** T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol,
T1071.004 Application Layer Protocol: DNS

**Logic.** Alerts on a DNS query whose first label is 45+ characters drawn
from a base32/base64/hex alphabet. Tunnels (iodine, dnscat2) and DNS exfil
encode payload into the query name, which forces a long label from a small
character set. Human-named hosts almost never produce a 45-character single
label.

**Misses.** Tunnels that stay under the length floor by using many short
queries instead of a few long ones. Tunnels over DoH or DoT, which never
appear as plaintext DNS on the wire. Encodings outside the matched alphabet.

**False positives.** Some CDNs and antivirus/telemetry products use long
encoded labels that look almost identical to a tunnel. In production this
should be paired with destination rarity and query-volume-per-domain rather
than fired on alone. The rule is a strong lead, not a verdict.

## cobalt-strike-http (sid 9000002)

**ATT&CK:** T1071.001 Application Layer Protocol: Web Protocols,
S0154 Cobalt Strike

**Logic.** Requires all three default-profile markers on one established HTTP
GET: the `/__utm.gif` beacon URI, the stock `Trident/7.0 ... rv:11.0` user
agent the framework ships with, and a `Cookie` header (the default profile
carries beacon metadata there). One marker alone is weak; the combination is
high confidence for an unmodified beacon.

**Misses.** Any operator who edits the Malleable C2 profile, which is most of
them. A changed URI, user agent, or metadata location defeats this. This is a
known-bad signature for lazy deployments and training ranges, not a generic
Cobalt Strike catch. Behavioural beacon detection (jitter and interval
analysis on the connection metadata) is the durable approach and is tracked
as future work.

**False positives.** Low. The three-marker combination is specific enough that
benign traffic effectively does not produce it. The cost is the narrow miss
surface above.

## icmp-tunnel (sid 9000003)

**ATT&CK:** T1095 Non-Application Layer Protocol, T1572 Protocol Tunneling

**Logic.** Alerts on an ICMP echo request with a payload over 800 bytes. A
normal echo carries a small fixed payload (Linux 56 bytes, Windows 32). Loki,
icmptunnel and ptunnel-style channels need a large payload to carry useful
data, so size alone separates them from benign pings.

**Misses.** A tunnel that fragments itself into many small echoes to stay
under the threshold. Tunnels riding ICMP types other than echo.

**False positives.** Path-MTU discovery tooling and some network monitors
send large echo requests. In production pair this with destination rarity and
rate, since a real tunnel produces a sustained stream to one host rather than
an occasional large probe.

## periodic-beaconing (Zeek notice `NetDetect::Beaconing`)

**ATT&CK:** T1071.001 Application Layer Protocol: Web Protocols

**Logic.** This is the behavioural one. The Zeek script records the start
time of every connection per source/destination pair. At the end of the
capture it takes the gaps between consecutive connections for each pair and
computes the coefficient of variation (standard deviation over mean). A human
browses in bursts and idles unpredictably, so the gaps vary wildly and the
coefficient is large. An implant checking in on a timer produces gaps that
barely move. Over enough connections (default 6) with a tight enough spread
(default coefficient under 0.10) the script raises a notice. It never inspects
payload, so it works on encrypted C2.

**Misses.** Jittered beacons are the explicit counter: randomising the sleep
widens the spread on purpose, and a wide enough jitter slips under the
threshold. Very long sleep intervals need a capture long enough to collect
the minimum number of samples. A beacon that varies its destination every
check-in never accumulates samples against one pair.

**False positives.** Anything that legitimately polls on a fixed timer:
software update checks, NTP, monitoring agents, some pull-based CI. In
production this wants an allowlist of known schedulers and pairing with
destination reputation. It is a strong lead on *unexplained* regularity, not
a verdict on regularity itself.

## nxdomain-burst (Zeek notice `NetDetect::NXDOMAINBurst`)

**ATT&CK:** T1568.002 Dynamic Resolution: Domain Generation Algorithms,
T1071.004 Application Layer Protocol: DNS

**Logic.** DGA-driven implants try a stream of algorithmically generated
hostnames. Most do not exist. The script counts NXDOMAIN responses per
originating host and notices any source that crosses the threshold (default
8). It needs no payload inspection and works fine when the resolver is
internal.

**Misses.** DGAs that cache the resolved name and stop guessing once a
candidate works. Implants that target a single short-lived domain rather
than a list. Threshold-evading low-and-slow generation.

**False positives.** Hosts running recursive resolvers; users with broken
search domains; antivirus or reputation tooling that intentionally fans out
to many names. In production this wants pairing with parent-domain rarity
and a per-host baseline.

## ssh-nonstandard-port (sid 9000004)

**ATT&CK:** T1571 Non-Standard Port, T1572 Protocol Tunneling

**Logic.** SSH announces itself in the first line the server sends:
`SSH-2.0-...`. The rule excludes the conventional SSH ports (22 and 2222)
and matches that banner anywhere else. High confidence because the banner is
the protocol's own self-identification, not a heuristic.

**Misses.** SSH tunnels wrapped in a TLS outer; SSH after a non-SSH banner
exchange; ports explicitly added to the exclusion list because they host
real SSH.

**False positives.** Honeypots and bastions that legitimately publish SSH
on an alternate port. Both are usually known; allowlisting their dst host
plus port is the right move in production.

## large-long-flow (Zeek notice `NetDetect::LargeLongFlow`)

**ATT&CK:** T1041 Exfiltration Over C2 Channel

**Logic.** Either dimension alone is normal somewhere on a real network: a
long-lived management session moves little data, a single big download
finishes quickly. A connection that runs long *and* moves real outbound
volume is the staged-exfil shape. The script flags any connection where
duration and originator bytes both exceed configurable thresholds.

**Misses.** Exfil that is short-lived and fast (single bulk push). Exfil
fragmented across many connections to many hosts so no one connection
crosses both thresholds. Any threshold-aware tool that paces itself just
under the limits.

**False positives.** Legitimate large transfers to one destination: cloud
backup, video uploads, software-distribution mirrors. Thresholds shipped
here are deliberately low to keep fixtures small; in production they want
raising plus destination reputation.

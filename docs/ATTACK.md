# ATT&CK coverage

Generated from `detections.yaml`. Regenerate after manifest changes:

```bash
uv run python -m netdetect.attackdoc > docs/ATTACK.md
```

| Technique | Name | Detection | Engine | Signal |
|-----------|------|-----------|--------|--------|
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | dns-tunneling | suricata | 9000001 |
| T1071.004 | Application Layer Protocol: DNS | dns-tunneling | suricata | 9000001 |
| T1071.001 | Application Layer Protocol: Web Protocols | cobalt-strike-http | suricata | 9000002 |
| S0154 | Cobalt Strike | cobalt-strike-http | suricata | 9000002 |
| T1095 | Non-Application Layer Protocol | icmp-tunnel | suricata | 9000003 |
| T1572 | Protocol Tunneling | icmp-tunnel | suricata | 9000003 |
| T1071.001 | Application Layer Protocol: Web Protocols | periodic-beaconing | zeek | NetDetect::Beaconing |

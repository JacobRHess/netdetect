"""Build every fixture PCAP from code, byte-for-byte reproducibly.

Captured malware traffic cannot be shipped, reviewed, or trusted line by line.
Synthesised traffic can. Every packet here has fixed MACs, IPs, ports,
sequence numbers, IP IDs and timestamps, so two runs on two machines produce
identical files. CI regenerates these and fails on any diff, which means the
fixtures can never silently drift away from what the rules were written
against.

Run directly to (re)write fixtures/pcaps:

    python -m fixtures.generate
"""

from __future__ import annotations

from pathlib import Path

from scapy.all import (
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    wrpcap,
)

PCAP_DIR = Path(__file__).resolve().parent / "pcaps"

CLIENT_MAC = "02:00:00:00:00:01"
GATEWAY_MAC = "02:00:00:00:00:02"

CLIENT_IP = "10.20.30.40"
RESOLVER_IP = "10.20.30.53"
SERVER_IP = "203.0.113.10"

CLIENT_PORT = 49152
ISN_CLIENT = 100000
ISN_SERVER = 500000

T0 = 1_700_000_000.0
DT = 0.005

# 60 hex characters. Comfortably past the rule's 45-char floor and far longer
# than any human-named DNS label.
TUNNEL_LABEL = "a3f1c0de5b6079e2d4488acf1029bd6677aa55cc3311ee99bb22dd44f00e1357"[:60]


def _stamp(packets: list, base: float = T0) -> list:
    for index, pkt in enumerate(packets):
        pkt.time = base + index * DT
    return packets


def _l2_client() -> Ether:
    return Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)


def _l2_server() -> Ether:
    return Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)


def dns_tunneling_alert() -> list:
    qname = f"{TUNNEL_LABEL}.sync.example.com"
    pkt = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=RESOLVER_IP, id=1, ttl=64)
        / UDP(sport=CLIENT_PORT, dport=53)
        / DNS(id=0x1111, rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
    )
    return _stamp([pkt])


def dns_tunneling_benign() -> list:
    pkt = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=RESOLVER_IP, id=1, ttl=64)
        / UDP(sport=CLIENT_PORT, dport=53)
        / DNS(id=0x2222, rd=1, qd=DNSQR(qname="www.example.com", qtype="A"))
    )
    return _stamp([pkt])


def _tcp_exchange(request: bytes, response: bytes) -> list:
    """A complete, correctly sequenced HTTP/1.1 conversation on port 80."""
    r = len(request)
    q = len(response)

    syn = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=1, ttl=64)
        / TCP(sport=CLIENT_PORT, dport=80, flags="S", seq=ISN_CLIENT, window=64240)
    )
    synack = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=1, ttl=64)
        / TCP(
            sport=80,
            dport=CLIENT_PORT,
            flags="SA",
            seq=ISN_SERVER,
            ack=ISN_CLIENT + 1,
            window=65160,
        )
    )
    ack = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=2, ttl=64)
        / TCP(
            sport=CLIENT_PORT,
            dport=80,
            flags="A",
            seq=ISN_CLIENT + 1,
            ack=ISN_SERVER + 1,
            window=64240,
        )
    )
    req = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=3, ttl=64)
        / TCP(
            sport=CLIENT_PORT,
            dport=80,
            flags="PA",
            seq=ISN_CLIENT + 1,
            ack=ISN_SERVER + 1,
            window=64240,
        )
        / Raw(load=request)
    )
    req_ack = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=2, ttl=64)
        / TCP(
            sport=80,
            dport=CLIENT_PORT,
            flags="A",
            seq=ISN_SERVER + 1,
            ack=ISN_CLIENT + 1 + r,
            window=65160,
        )
    )
    resp = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=3, ttl=64)
        / TCP(
            sport=80,
            dport=CLIENT_PORT,
            flags="PA",
            seq=ISN_SERVER + 1,
            ack=ISN_CLIENT + 1 + r,
            window=65160,
        )
        / Raw(load=response)
    )
    resp_ack = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=4, ttl=64)
        / TCP(
            sport=CLIENT_PORT,
            dport=80,
            flags="A",
            seq=ISN_CLIENT + 1 + r,
            ack=ISN_SERVER + 1 + q,
            window=64240,
        )
    )
    fin_c = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=5, ttl=64)
        / TCP(
            sport=CLIENT_PORT,
            dport=80,
            flags="FA",
            seq=ISN_CLIENT + 1 + r,
            ack=ISN_SERVER + 1 + q,
            window=64240,
        )
    )
    fin_s = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=4, ttl=64)
        / TCP(
            sport=80,
            dport=CLIENT_PORT,
            flags="FA",
            seq=ISN_SERVER + 1 + q,
            ack=ISN_CLIENT + 1 + r + 1,
            window=65160,
        )
    )
    last_ack = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=6, ttl=64)
        / TCP(
            sport=CLIENT_PORT,
            dport=80,
            flags="A",
            seq=ISN_CLIENT + 1 + r + 1,
            ack=ISN_SERVER + 1 + q + 1,
            window=64240,
        )
    )
    return _stamp([syn, synack, ack, req, req_ack, resp, resp_ack, fin_c, fin_s, last_ack])


_CS_UA = "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko"


def cobaltstrike_http_alert() -> list:
    request = (
        b"GET /__utm.gif HTTP/1.1\r\n"
        b"Host: cdn.content-delivery.net\r\n"
        b"User-Agent: " + _CS_UA.encode() + b"\r\n"
        b"Cookie: KQ8vYx1Zp2sJ7nF4mD0aQwRtUuIiOoPpAaSsDdFfGgHhJjKkLlZzXxCcVv==\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: image/gif\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    return _tcp_exchange(request, response)


def cobaltstrike_http_benign() -> list:
    request = (
        b"GET / HTTP/1.1\r\n"
        b"Host: www.example.com\r\n"
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        b"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\n"
        b"Accept: text/html\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Content-Length: 13\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b"<html></html>"
    )
    return _tcp_exchange(request, response)


def _icmp_payload(length: int) -> bytes:
    return bytes((i * 37 + 11) % 256 for i in range(length))


def icmp_tunnel_alert() -> list:
    pkt = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=1, ttl=64)
        / ICMP(type=8, id=0x4242, seq=1)
        / Raw(load=_icmp_payload(1024))
    )
    return _stamp([pkt])


def icmp_tunnel_benign() -> list:
    pkt = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=1, ttl=64)
        / ICMP(type=8, id=0x4242, seq=1)
        / Raw(load=_icmp_payload(56))
    )
    return _stamp([pkt])


def _tcp_connection(dst_ip: str, sport: int, isn_c: int, isn_s: int, start: float) -> list:
    """A minimal open-and-close TCP connection Zeek will log as one conn.

    Timestamps are anchored at ``start`` with fixed sub-second offsets, so the
    only thing that varies between a beacon's connections is ``start`` itself.
    """
    flags_seq = [
        ("S", isn_c, 0, 0.000),
        ("SA", isn_s, isn_c + 1, 0.001),
        ("A", isn_c + 1, isn_s + 1, 0.002),
        ("FA", isn_c + 1, isn_s + 1, 0.050),
        ("FA", isn_s + 1, isn_c + 2, 0.051),
        ("A", isn_c + 2, isn_s + 2, 0.052),
    ]
    packets = []
    for ip_id, (flags, seq, ack, offset) in enumerate(flags_seq, start=1):
        from_client = flags in ("S", "A", "FA") and ip_id in (1, 3, 4, 6)
        if from_client:
            eth, src, dst, sp, dp = _l2_client(), CLIENT_IP, dst_ip, sport, 443
        else:
            eth, src, dst, sp, dp = _l2_server(), dst_ip, CLIENT_IP, 443, sport
        pkt = (
            eth
            / IP(src=src, dst=dst, id=ip_id, ttl=64)
            / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=64240)
        )
        pkt.time = start + offset
        packets.append(pkt)
    return packets


def beaconing_alert() -> list:
    """Ten check-ins to one host, exactly 30s apart: textbook beacon."""
    packets: list = []
    for k in range(10):
        packets += _tcp_connection(
            dst_ip=SERVER_IP,
            sport=41000 + k,
            isn_c=100_000 + k * 1000,
            isn_s=500_000 + k * 1000,
            start=T0 + k * 30.0,
        )
    return packets


def beaconing_benign() -> list:
    """A handful of one-off connections to different hosts at human,
    irregular times. No source/destination pair recurs, so the detector
    never has enough samples to call anything periodic."""
    offsets = [0.0, 17.0, 53.0, 122.0, 310.0]
    packets: list = []
    for k, off in enumerate(offsets):
        packets += _tcp_connection(
            dst_ip=f"203.0.113.{21 + k}",
            sport=42000 + k,
            isn_c=200_000 + k * 1000,
            isn_s=600_000 + k * 1000,
            start=T0 + off,
        )
    return packets


def _dns_pair(
    qname: str,
    sport: int,
    dns_id: int,
    rcode: int,
    answer_ip: str | None,
    start: float,
) -> list:
    """One DNS query/response pair as Zeek will see it on the wire."""
    query = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=RESOLVER_IP, id=dns_id, ttl=64)
        / UDP(sport=sport, dport=53)
        / DNS(id=dns_id, rd=1, qd=DNSQR(qname=qname, qtype="A"))
    )
    answer = (
        DNSRR(rrname=qname, type="A", rdata=answer_ip, ttl=300) if answer_ip is not None else None
    )
    response = (
        _l2_server()
        / IP(src=RESOLVER_IP, dst=CLIENT_IP, id=dns_id, ttl=64)
        / UDP(sport=53, dport=sport)
        / DNS(
            id=dns_id,
            qr=1,
            rd=1,
            ra=1,
            rcode=rcode,
            qd=DNSQR(qname=qname, qtype="A"),
            an=answer,
        )
    )
    query.time = start
    response.time = start + 0.005
    return [query, response]


def nxdomain_burst_alert() -> list:
    """Twelve dead-end lookups from one host: a DGA fingerprint."""
    labels = [
        "a3f2c0",
        "bc91d8",
        "ee0014",
        "9911aa",
        "5d6e7f",
        "12abcd",
        "ff0102",
        "deadc0",
        "abc123",
        "777fed",
        "0badf0",
        "01beef",
    ]
    packets: list = []
    for k, label in enumerate(labels):
        packets += _dns_pair(
            qname=f"{label}{k:02d}.example-rand.net",
            sport=50000 + k,
            dns_id=0x4000 + k,
            rcode=3,
            answer_ip=None,
            start=T0 + k * 0.5,
        )
    return packets


def nxdomain_burst_benign() -> list:
    """Three ordinary lookups, all NoError with an answer."""
    queries = [
        ("www.example.com", "93.184.216.34"),
        ("api.example.com", "93.184.216.35"),
        ("cdn.example.com", "93.184.216.36"),
    ]
    packets: list = []
    for k, (name, ip) in enumerate(queries):
        packets += _dns_pair(
            qname=name,
            sport=51000 + k,
            dns_id=0x5000 + k,
            rcode=0,
            answer_ip=ip,
            start=T0 + k * 1.0,
        )
    return packets


def _ssh_session(server_port: int) -> list:
    """A TCP session whose server side speaks the SSH banner first."""
    banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
    sport = 49200
    isn_c, isn_s = 700_000, 800_000

    flow = [
        (_l2_client(), CLIENT_IP, SERVER_IP, sport, server_port, "S", isn_c, 0, 1, 0.000, b""),
        (
            _l2_server(),
            SERVER_IP,
            CLIENT_IP,
            server_port,
            sport,
            "SA",
            isn_s,
            isn_c + 1,
            1,
            0.001,
            b"",
        ),
        (
            _l2_client(),
            CLIENT_IP,
            SERVER_IP,
            sport,
            server_port,
            "A",
            isn_c + 1,
            isn_s + 1,
            2,
            0.002,
            b"",
        ),
        (
            _l2_server(),
            SERVER_IP,
            CLIENT_IP,
            server_port,
            sport,
            "PA",
            isn_s + 1,
            isn_c + 1,
            2,
            0.005,
            banner,
        ),
        (
            _l2_client(),
            CLIENT_IP,
            SERVER_IP,
            sport,
            server_port,
            "A",
            isn_c + 1,
            isn_s + 1 + len(banner),
            3,
            0.006,
            b"",
        ),
        (
            _l2_client(),
            CLIENT_IP,
            SERVER_IP,
            sport,
            server_port,
            "FA",
            isn_c + 1,
            isn_s + 1 + len(banner),
            4,
            0.010,
            b"",
        ),
        (
            _l2_server(),
            SERVER_IP,
            CLIENT_IP,
            server_port,
            sport,
            "FA",
            isn_s + 1 + len(banner),
            isn_c + 2,
            3,
            0.011,
            b"",
        ),
        (
            _l2_client(),
            CLIENT_IP,
            SERVER_IP,
            sport,
            server_port,
            "A",
            isn_c + 2,
            isn_s + 2 + len(banner),
            5,
            0.012,
            b"",
        ),
    ]
    out: list = []
    for eth, src, dst, sp, dp, flags, seq, ack, ip_id, offset, payload in flow:
        pkt = (
            eth
            / IP(src=src, dst=dst, id=ip_id, ttl=64)
            / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=64240)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = T0 + offset
        out.append(pkt)
    return out


def ssh_nonstandard_alert() -> list:
    return _ssh_session(server_port=8443)


def ssh_nonstandard_benign() -> list:
    return _ssh_session(server_port=22)


def _bulk_flow(payload_size: int, duration_seconds: float) -> list:
    """One TCP connection that carries a single large segment then idles
    before tearing down, so Zeek records both volume and duration."""
    payload = bytes((i * 31 + 7) % 256 for i in range(payload_size))
    sport = 49250
    isn_c, isn_s = 900_000, 1_000_000
    r = len(payload)

    syn = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=1, ttl=64)
        / TCP(sport=sport, dport=4443, flags="S", seq=isn_c, window=64240)
    )
    synack = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=1, ttl=64)
        / TCP(sport=4443, dport=sport, flags="SA", seq=isn_s, ack=isn_c + 1, window=65160)
    )
    ack = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=2, ttl=64)
        / TCP(sport=sport, dport=4443, flags="A", seq=isn_c + 1, ack=isn_s + 1, window=64240)
    )
    push = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=3, ttl=64)
        / TCP(sport=sport, dport=4443, flags="PA", seq=isn_c + 1, ack=isn_s + 1, window=64240)
        / Raw(load=payload)
    )
    push_ack = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=2, ttl=64)
        / TCP(sport=4443, dport=sport, flags="A", seq=isn_s + 1, ack=isn_c + 1 + r, window=65160)
    )
    fin_c = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=4, ttl=64)
        / TCP(sport=sport, dport=4443, flags="FA", seq=isn_c + 1 + r, ack=isn_s + 1, window=64240)
    )
    fin_s = (
        _l2_server()
        / IP(src=SERVER_IP, dst=CLIENT_IP, id=3, ttl=64)
        / TCP(
            sport=4443, dport=sport, flags="FA", seq=isn_s + 1, ack=isn_c + 1 + r + 1, window=65160
        )
    )
    last_ack = (
        _l2_client()
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=5, ttl=64)
        / TCP(
            sport=sport, dport=4443, flags="A", seq=isn_c + 1 + r + 1, ack=isn_s + 2, window=64240
        )
    )

    syn.time = T0 + 0.000
    synack.time = T0 + 0.001
    ack.time = T0 + 0.002
    push.time = T0 + 0.010
    push_ack.time = T0 + 0.011
    # The teardown lands after the requested duration. Zeek's c$duration is
    # last-seen minus first-seen, so this is what dilates the connection.
    fin_c.time = T0 + duration_seconds
    fin_s.time = T0 + duration_seconds + 0.001
    last_ack.time = T0 + duration_seconds + 0.002
    return [syn, synack, ack, push, push_ack, fin_c, fin_s, last_ack]


def large_long_flow_alert() -> list:
    return _bulk_flow(payload_size=8000, duration_seconds=15.0)


def large_long_flow_benign() -> list:
    return _bulk_flow(payload_size=200, duration_seconds=0.1)


FIXTURES = {
    "dns_tunneling.alert.pcap": dns_tunneling_alert,
    "dns_tunneling.benign.pcap": dns_tunneling_benign,
    "cobaltstrike_http.alert.pcap": cobaltstrike_http_alert,
    "cobaltstrike_http.benign.pcap": cobaltstrike_http_benign,
    "icmp_tunnel.alert.pcap": icmp_tunnel_alert,
    "icmp_tunnel.benign.pcap": icmp_tunnel_benign,
    "beaconing.alert.pcap": beaconing_alert,
    "beaconing.benign.pcap": beaconing_benign,
    "nxdomain_burst.alert.pcap": nxdomain_burst_alert,
    "nxdomain_burst.benign.pcap": nxdomain_burst_benign,
    "ssh_nonstandard.alert.pcap": ssh_nonstandard_alert,
    "ssh_nonstandard.benign.pcap": ssh_nonstandard_benign,
    "large_long_flow.alert.pcap": large_long_flow_alert,
    "large_long_flow.benign.pcap": large_long_flow_benign,
}


def build_all(into: Path | None = None) -> list[Path]:
    target = into or PCAP_DIR
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, builder in FIXTURES.items():
        path = target / name
        wrpcap(str(path), builder())
        written.append(path)
    return written


if __name__ == "__main__":
    for path in build_all():
        print(f"wrote {path}")

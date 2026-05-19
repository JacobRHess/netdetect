##! T1568.002 Domain Generation Algorithms
##! T1071.004 Application Layer Protocol: DNS
##!
##! DGA-driven malware looks up many algorithmically-generated names. Most
##! resolve to nothing. A single source host pulling a flood of NXDOMAINs
##! over a short window is the giveaway. We count NXDOMAIN responses per
##! originating host; anything past the threshold raises a notice. Recursive
##! resolvers and very busy hosts can produce false positives, so in
##! production this wants pairing with parent-domain rarity. Documented
##! in docs/DETECTIONS.md.

@load base/frameworks/notice

module NetDetect;

export {
    redef enum Notice::Type += { NXDOMAINBurst };

    option min_nxdomain = 8;
}

global nx: table[addr] of count &default=0;

event dns_rejected(c: connection, msg: dns_msg, query: string,
                   qtype: count, qclass: count)
    {
    nx[c$id$orig_h] += 1;
    }

event zeek_done()
    {
    for ( host in nx )
        if ( nx[host] >= min_nxdomain )
            NOTICE([$note=NetDetect::NXDOMAINBurst,
                    $msg=fmt("%s produced %d NXDOMAIN responses",
                             host, nx[host])]);
    }

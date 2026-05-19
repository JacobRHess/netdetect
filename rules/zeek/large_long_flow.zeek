##! T1041 Exfiltration Over C2 Channel
##!
##! A flow that runs long *and* moves real volume out of the network is the
##! shape staged exfil takes. Either dimension alone is normal somewhere on
##! the network: a long-lived management session is short on bytes, a single
##! big download is short in time. The combination is what makes this worth
##! looking at. Thresholds are deliberately low here so the test fixture
##! stays small; in production they want raising and pairing with destination
##! reputation. See docs/DETECTIONS.md.

@load base/frameworks/notice

module NetDetect;

export {
    redef enum Notice::Type += { LargeLongFlow };

    option min_duration = 10sec;
    option min_orig_bytes = 5000;
}

event connection_state_remove(c: connection)
    {
    if ( ! c?$duration || ! c?$orig )
        return;
    if ( c$duration < min_duration )
        return;
    if ( c$orig$size < min_orig_bytes )
        return;

    NOTICE([$note=NetDetect::LargeLongFlow,
            $msg=fmt("%s -> %s ran %.1fs and sent %d application bytes",
                     c$id$orig_h, c$id$resp_h, c$duration, c$orig$size)]);
    }

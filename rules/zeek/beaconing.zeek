##! T1071.001 Application Layer Protocol: Web Protocols (periodic C2 check-in)
##!
##! Signatures match what a beacon *is*. This matches what a beacon *does*:
##! it phones home on a timer. For every source/destination pair we keep the
##! connection start times, and at the end of the capture we look at the gaps
##! between them. A human browses in bursts and idles unpredictably, so the
##! gaps vary wildly. An implant checking in every N seconds produces gaps
##! that barely move. Low spread relative to the mean (coefficient of
##! variation) over enough connections is the tell.
##!
##! This is heuristic, not a signature. Jittered C2 widens the spread on
##! purpose; very long sleeps need a long capture to gather enough samples.
##! Blind spots are documented in docs/DETECTIONS.md.

@load base/frameworks/notice

module NetDetect;

export {
    redef enum Notice::Type += { Beaconing };

    # Tunable. Defaults are deliberately conservative: enough samples that a
    # low spread is unlikely by chance, and a tight spread so normal traffic
    # does not trip it.
    option min_connections = 6;
    option max_coeff_variation = 0.10;
}

global starts: table[string] of vector of time;

function pair_key(c: connection): string
    {
    return fmt("%s>%s", c$id$orig_h, c$id$resp_h);
    }

event connection_state_remove(c: connection)
    {
    local k = pair_key(c);
    if ( k !in starts )
        starts[k] = vector();
    starts[k] += c$start_time;
    }

event zeek_done()
    {
    for ( k in starts )
        {
        local ts = starts[k];
        if ( |ts| < min_connections )
            next;

        sort(ts);

        local gaps: vector of double = vector();
        local i = 1;
        while ( i < |ts| )
            {
            gaps += interval_to_double(ts[i] - ts[i - 1]);
            ++i;
            }

        local total = 0.0;
        for ( g in gaps )
            total += gaps[g];
        local mean = total / |gaps|;
        if ( mean <= 0.0 )
            next;

        local sqdev = 0.0;
        for ( g in gaps )
            {
            local d = gaps[g] - mean;
            sqdev += d * d;
            }
        local cv = sqrt(sqdev / |gaps|) / mean;

        if ( cv <= max_coeff_variation )
            NOTICE([$note=NetDetect::Beaconing,
                    $msg=fmt("periodic connections %s: %d conns, mean gap %.1fs, cv %.3f",
                             k, |ts|, mean, cv)]);
        }
    }

# Lounge chat

Topic: Write chapter section 5 — telemetry signature for module 3: schema, field names, units, threshold formulas a RamShield load harness can encode (report_connections fields, detection counters). EVERY signal must be machine-encodable: form rate(counter) or delta(counter)/dt over a stated window, with unit and numeric threshold, and a named source (e.g. netstat -s TCP listen overflows, ss -tan syn-recv count, conntrack -S insert_failed, or a RamShield snapshot counter like promotions/blocked_total). No prose-only signals. End cleanly.

[particle] Module 3 signature: every signal is `rate(counter)` or `delta(counter)/dt` over a 1s window, threshold stated.

`rate(TCPListenOverflows)` > 0/s — source `netstat -s` TCP listen overflows. `mean(ss -tan state syn-recv)` > 128 over 5s. `rate(conntrack_insert_failed)` > 10/s — source `conntrack -S`. From RamShield snapshot: `rate(report_connections.blocked_total)` > 0.2·rate(report_connections.promotions) over 10s, plus `delta(report_connections.promotions)/dt` > 0 while `rate(snapshot.replay_cache_full_rejections_total)` > 0/s flags cache cap pressure (MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096).

Units: counters/s, gauges count. Each signal carries source name verbatim so harness parses one row per signal. Skipped: alert severity weighting — add when threshold baselines land.

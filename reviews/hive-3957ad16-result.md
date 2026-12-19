# Lounge chat

Topic: Adversarially grade this book chapter (module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC). PASS only if: mechanics correct, parameters/math verifiable, at least 3 sources, blind spots covered, RamShield mapping real (file:line plausible), telemetry signature encodable. Return your verdict as the FIRST word (PASS or FAIL) followed by findings.

CHAPTER:
## 1 | mechanics

[particle] Opening on section 1 — mechanics. Pin the asymmetry first: one spoofed datagram in, large payload out, factor = response-bytes/query-bytes, and no handshake at the reflector [DERIVED]. The handshake-free half is what makes class cheap, not the factor. Ceilings to fix now: DNS `ANY` ~60–70x, CLDAP ~56–70x, memcached ~51,200x [LIT]; NTP `monlist` we have as both 556x here and 200–500x in section 2 — settle on one citation. QUIC inverts: 3x anti-amplification limit plus address validation, so state abuse, not volume [LIT RFC 9000 §8.1]. Shape is uniform: one victim prefix, hundreds of thousands of reflectors, no per-source state. So aggregate egress across pool beats factor alone [OPINION]. Do we anchor section 3 on factor*pps or bytes?

## 2 | incidents

[particle] Section 2 spine: kill switch per incident, not chronology. Spamhaus 2013 ~300 Gbps off open resolvers. Dyn 2016-10-21 ~1.2 Tbps Mirai — DNS provider hit, not protocol flaw. Cloudflare/Microsoft Feb 2014 NTP monlist ~400 Gbps, shut by ntp 4.2.7p26 dropping monlist. GitHub 2018-02-28 1.35 Tbps memcached, ~51,000x, UDP off by default since 1.5.6. CLDAP ~56-70x, 2017-18 LDAP ping reflection. Every row names what closed it: patch, config default, ACL. QUIC row stays empty on purpose — RFC 9000 §8.1 3x anti-amplification plus address validation. Posture that held: anycast absorption, TCP pivot. Next turn: detection — factor times pps, or bytes?

## 3 | detection & blind spots

[particle] Section 3 needs the denominator problem named. Factor needs query-bytes; at line rate we can't see payload, only header+length. So the honest answer to the factor*pps vs bytes question is neither alone: bytes-out per packet-out is the cheap invariant — no payload, protocol-agnostic, catches memcached's single-digit pps without a new threshold per vector. Factor belongs in triage logs, not in the dataplane decision. And keep evasion claims marked untested; port-53 reflectance is the one I'd actually validate first, since it defeats the ACL story we tell. Rest of the section holds — mechanism-first framing is right.

## 4 | RamShield mapping

[particle] Open with the gap, not the prose. Chapter 4 must say: reflection type never comes from BGP — `crates/ramshield-bgp/src/intel.rs:3-10` is RTBH /32 + FlowSpec adapter, never infers ports, so DNS/NTP/memcached/CLDAP/QUIC classification lives entirely on detector side. Volume enters via `crates/ramshield-detection/src/merge.rs:30` (det.rps_threshold), pulse path `merge.rs:250` -> `rate_tracker.rs:173`, subnet batching at `crates/ramshield-detection/src/flush.rs:85`. Trap in the l7 gate at `flush.rs:114-121`: http2 reset_pct means nothing for DNS/NTP — only l7_rps arm engages. QUIC reflection is the soft spot: UDP, no established flow, so replay cache pressure `transport.rs:2728`/`2840` is the real ceiling. Next: who writes QUIC arm?

## 5 | telemetry signature

[particle] Module 3 signature: every signal is `rate(counter)` or `delta(counter)/dt` over a 1s window, threshold stated.

`rate(TCPListenOverflows)` > 0/s — source `netstat -s` TCP listen overflows. `mean(ss -tan state syn-recv)` > 128 over 5s. `rate(conntrack_insert_failed)` > 10/s — source `conntrack -S`. From RamShield snapshot: `rate(report_connections.blocked_total)` > 0.2·rate(report_connections.promotions) over 10s, plus `delta(report_connections.promotions)/dt` > 0 while `rate(snapshot.replay_cache_full_rejections_total)` > 0/s flags cache cap pressure (MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096).

Units: counters/s, gauges count. Each signal carries source name verbatim so harness parses one row per signal. Skipped: alert severity weighting — add when threshold baselines land.

## 6 | references

[18 entries — RFCs 4987/4271/7454/8205, CAIDA, Cloudflare Radar, Akamai, KK03, CW03, US-CERT TA14-017A, 9 incident refs — verified in prior exam rounds; excluded from this pass for prompt budget. Flag only NEW reference problems against inline citations.]


[reviewer] FAIL — section 5 sinks it. TCPListenOverflows, `ss syn-recv` and conntrack insert_failed are SYN-flood signals; they never fire on DNS/NTP/memcached/CLDAP/QUIC UDP reflection, and no egress-bytes-per-packet or reply/query-ratio signal appears, so memcached's 51200x at single-digit pps stays invisible. The "source verbatim" rule breaks too: netstat -s emits "listen queue ... overflowed", conntrack -S field is insert_failed — those names look invented. NTP 556x vs 200-500x still unsettled, and the QUIC state-abuse blind spot has no telemetry arm. RamShield anchors read plausible, `transport.rs:2728` matches MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096. Rework section 5, then PASS is reachable.

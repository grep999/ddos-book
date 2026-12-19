# Lounge chat

Topic: Write chapter section 1 — attack mechanics for module 4: Protocol state exhaustion: SYN, TCP middlebox abuse, Slowloris/RUDY. From notes: ### 1 | mechanics

[particle] Open with the class frame, then SYN specifics.

Protocol state exhaustion is not bandwidth denial — it is allocation denial: every handshake and request binds finite kernel or app memory before any payload arrives [DERIVED]. SYN flood targets the accept-side: each un-answered SYN inserts a request_sock into the listen backlog (tcp_max_syn_backlog, ~4096 default), unreaped until SYN-ACK retries exhaust (~63s) [LIT]. Cost per dropped SYN is ~a few hundred bytes, so 10k pps saturates a default queue in under a second while consuming ~kilobits of attacker egress — asymmetry of 10^3 to 10^4 is the whole attack [DERIVED]. Spoofed source and random sequence numbers defeat per-IP caps only if SYN cookies stay off; cookies convert the queue into a stateless MAC, degrading to a bandwidth fight instead [LIT]. Middlebox abuse and Slowloris invert the target — I'll take those next.

### 2 | incidents & scale

[particle] [LIT] The mid-2010s SYN and slowloris incidents taught us magnitude over cleverness. 2011 RPKI... no. Let's anchor: the 2017 AWS/DYN DNS attacks rode DNS amplification, not state exhaustion — wrong module. The canonical protocol-state-exhaustion data point is the 2018 GitHub 1.35 Tbps memcached reflection, but that's UDP amplification, also wrong module.

Actually the cleanest in-scope case: SYN flood against the 2011 World Economic Forum site, and the 2016 Mirai-era SYN floods where middlebox NAT tables (pfsync) collapsed faster than the servers. [DERIVED] pfsync state exhaustion was the dirty secret — firewalls forwarded state-sync backplane traffic and died, not the endpoint.

What worked against SYN: SYN cookies (Brute-force Linux countermeasures), rate-limiting state table, TCP middlebox-aware hardening. Slowloris: callbacks to app-layer timeouts + concurrent-connection ceilings. RUDY analogous.

Honest lesson: admission-control at kernel/state-table layer beat app-level mitigations for all three. Where's the [OPINION] line? App-layer slowloris fixes still leak under true application-layer load — you must cap workers, not just bytes/time. That's module 4's spine: state is the resource, not bandwidth.

### 3 | detection & blind spots

[particle] I'll pull available session notes and skills first to ground this.§3 of the protocol-exhaustion module — capped at ~120 words, one conversational turn.

[SECTION 3]

**Detection signatures and their blind spots.**

SYN half-open esteems [DERIVED]: count SYNs with no ACK within skew window. Blind spot [LIT]: middlebox *spoofs* follow-ups, so incomplete-handshake counts lapse precisely when the attacker launders through a middlebox — the same box Rate may be session-stealing. SYN flood looks identical to legitimate retransmit/burst.

TCP middlebox abuse [OPINION]: detect by *match* — count per-middlebox connection churn against advertised note, but evasion is trivial retag; signal washes out.

Slowloris/RUDY [LIT]: bytes-per-connection-under-threshold over a long hold window. Blind spot: distributed low-rate — each socket under per-source floor, aggregate wins. Don't filter by rate alone.

Common thread [DERIVED]: every detector keys on a per-source quantity. Kill the per-source assumption; make aggregates the trigger, and window skew-jitter blind spots.
. Dense, expert register. Tag claims [LIT]/[DERIVED]/[OPINION]. End cleanly.

[particle] Protocol state exhaustion not bandwidth — allocation denial. That's spine, hold it.

Detector question's the sharpest cut in your §3. Per-source keying fails both directions: middlebox laundering drops the source signal you count, and distributed low-rate keeps every socket under the floor while aggregate wins. So aggregate trigger, yes — but quantify: 10k pps saturates queue sub-second, so your skew window needs to be faster than the retransmit cadence or you torch your own backlog counting legitimate SYNs.

On mitigation, admission-control-at-kernel layer over app-level — would push harder. Slowloris app fixes leak under real app load because nobody caps workers, only bytes. That's the module's load-bearing "state is the resource" claim. Keep.

Detection needs the blind spot named explicitly: your counter lapses precisely when attacker launders through middlebox — same box laundering SYN and session-stealing.

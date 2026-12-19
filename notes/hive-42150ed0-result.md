# Lounge chat

Topic: DDoS curriculum module 4: Protocol state exhaustion: SYN, TCP middlebox abuse, Slowloris/RUDY. Notable incidents with dates, vectors, magnitudes; what worked / failed. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 2 only.

[particle] [LIT] The mid-2010s SYN and slowloris incidents taught us magnitude over cleverness. 2011 RPKI... no. Let's anchor: the 2017 AWS/DYN DNS attacks rode DNS amplification, not state exhaustion — wrong module. The canonical protocol-state-exhaustion data point is the 2018 GitHub 1.35 Tbps memcached reflection, but that's UDP amplification, also wrong module.

Actually the cleanest in-scope case: SYN flood against the 2011 World Economic Forum site, and the 2016 Mirai-era SYN floods where middlebox NAT tables (pfsync) collapsed faster than the servers. [DERIVED] pfsync state exhaustion was the dirty secret — firewalls forwarded state-sync backplane traffic and died, not the endpoint.

What worked against SYN: SYN cookies (Brute-force Linux countermeasures), rate-limiting state table, TCP middlebox-aware hardening. Slowloris: callbacks to app-layer timeouts + concurrent-connection ceilings. RUDY analogous.

Honest lesson: admission-control at kernel/state-table layer beat app-level mitigations for all three. Where's the [OPINION] line? App-layer slowloris fixes still leak under true application-layer load — you must cap workers, not just bytes/time. That's module 4's spine: state is the resource, not bandwidth.

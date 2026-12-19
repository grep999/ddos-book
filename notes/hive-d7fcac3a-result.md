# Lounge chat

Topic: DDoS curriculum module 4: Protocol state exhaustion: SYN, TCP middlebox abuse, Slowloris/RUDY. Detection approaches for this class and their blind spots/evaded variants. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 3 only.

[particle] I'll pull available session notes and skills first to ground this.§3 of the protocol-exhaustion module — capped at ~120 words, one conversational turn.

[SECTION 3]

**Detection signatures and their blind spots.**

SYN half-open esteems [DERIVED]: count SYNs with no ACK within skew window. Blind spot [LIT]: middlebox *spoofs* follow-ups, so incomplete-handshake counts lapse precisely when the attacker launders through a middlebox — the same box Rate may be session-stealing. SYN flood looks identical to legitimate retransmit/burst.

TCP middlebox abuse [OPINION]: detect by *match* — count per-middlebox connection churn against advertised note, but evasion is trivial retag; signal washes out.

Slowloris/RUDY [LIT]: bytes-per-connection-under-threshold over a long hold window. Blind spot: distributed low-rate — each socket under per-source floor, aggregate wins. Don't filter by rate alone.

Common thread [DERIVED]: every detector keys on a per-source quantity. Kill the per-source assumption; make aggregates the trigger, and window skew-jitter blind spots.

# Lounge chat

Topic: DDoS curriculum module 4: Protocol state exhaustion: SYN, TCP middlebox abuse, Slowloris/RUDY. Mechanics only: exactly how this attack class works, its parameters, traffic pattern, typical scale. Dense, expert register. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 1 only, complete sentences, end cleanly.

[particle] Open with the class frame, then SYN specifics.

Protocol state exhaustion is not bandwidth denial — it is allocation denial: every handshake and request binds finite kernel or app memory before any payload arrives [DERIVED]. SYN flood targets the accept-side: each un-answered SYN inserts a request_sock into the listen backlog (tcp_max_syn_backlog, ~4096 default), unreaped until SYN-ACK retries exhaust (~63s) [LIT]. Cost per dropped SYN is ~a few hundred bytes, so 10k pps saturates a default queue in under a second while consuming ~kilobits of attacker egress — asymmetry of 10^3 to 10^4 is the whole attack [DERIVED]. Spoofed source and random sequence numbers defeat per-IP caps only if SYN cookies stay off; cookies convert the queue into a stateless MAC, degrading to a bandwidth fight instead [LIT]. Middlebox abuse and Slowloris invert the target — I'll take those next.

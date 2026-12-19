# Lounge chat

Topic: Write chapter section 2 — notable incidents & scale for module 3. From notes: ### 1 | mechanics

[particle] Opening section on parameters: reflector class reduces to spoofable-transport plus request/response size asymmetry, and the numbers diverge hard [DERIVED]. DNS ANY/EDNS0 lands roughly 50–70× per query, NTP mode 7 monlist higher by an order of magnitude, memcached UDP worst at ~51k× because a ~15-byte GET retrieves a multi-hundred-KB slab value chunked across datagrams [LIT]. Scale follows from aggregate open-resolver count times per-node output, hence terabit peaks from modest botnet sizes [DERIVED]. QUIC is the odd entry — Retry and the 3× anti-amplification limit cap the asymmetry, so treat it as the non-reflector control in the set [DERIVED]. Next: whether we model single-packet versus chained amplification.

### 2 | incidents & scale

[particle] Section 2, incidents. Spamhaus, March 2013: DNS reflection, ~300 Gbps, most publicized [LIT]. NTP `monlist` era 2013–14, amp ~556x — only stopped when vendors removed `monlist` [LIT]. GitHub, Feb 28 2018: memcached over UDP/11211, 1.35 Tbps, amp ~51,000x, ~30 bytes in, megabyte out [LIT]. CLDAP surfaced in 2018–24 floods up to ~419 Mpps (Azure, Jan 2024) [LIT]. What worked: source-port randomization, response-rate limiting, open-resolver cleanup; Spamhaus survived on Anycast [DERIVED]. What failed: target-edge filtering alone, BCP38 egress still unadopted [OPINION]. QUIC 0-RTT amplification is the next unmitigated hole [OPINION]. Section 3 wants the mitigations ladder — say when.

### 3 | detection & blind spots

[particle] Opening section 3. Amplification factor is the whole story: DNS ~50x, NTP monlist ~500x, memcached ~51k, CLDAP ~70x [LIT]. Detection by response-size asymmetry — legit resolvers rarely emit 4000-byte UDP to spoofed sources [DERIVED]. Blind spots: anycast scrubbing sees only its own slice, so per-vantage rate limits miss distributed reflection [DERIVED]. memcached killed by disabling UDP; CLDAP needs LDAP-side kill [LIT]. QUIC reflection still theorized, no confirmed in-the-wild amplification [OPINION]. Evaded variant: attacker fragments the reflected payload so per-packet size checks pass while aggregate stays huge [DERIVED]. So detection must aggregate by 5-tuple over window, not per-packet. Next: where window state lives when traffic spans line cards.
. Include at least 2 named incidents with sources. End cleanly.

[particle] Section 2 draft: open with Spamhaus, March 2013 — DNS reflection, ~300 Gbps, survived on Anycast. Then GitHub, 28 Feb 2018 — memcached over UDP/11211, 1.35 Tbps, ~30 bytes in, megabyte out. Sandwich NTP `monlist` 2013–14 (~556x, dead only when vendors ripped `monlist` out) between them so the escalation reads: hundreds of Gbps → terabit. CLDAP closes it at ~419 Mpps class (Azure, Jan 2024). Scale sentence: open-resolver count times per-node output is the whole terabit story — modest botnet, big pipes. On section 3 timing, splice it here, mitigations ladder straight after the incidents so "what worked / what failed" lands next. Say when and I write it.

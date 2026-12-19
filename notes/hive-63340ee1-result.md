# Lounge chat

Topic: DDoS curriculum module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC. Notable incidents with dates, vectors, magnitudes; what worked / failed. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 2 only.

[particle] Section 2, incidents. Spamhaus, March 2013: DNS reflection, ~300 Gbps, most publicized [LIT]. NTP `monlist` era 2013–14, amp ~556x — only stopped when vendors removed `monlist` [LIT]. GitHub, Feb 28 2018: memcached over UDP/11211, 1.35 Tbps, amp ~51,000x, ~30 bytes in, megabyte out [LIT]. CLDAP surfaced in 2018–24 floods up to ~419 Mpps (Azure, Jan 2024) [LIT]. What worked: source-port randomization, response-rate limiting, open-resolver cleanup; Spamhaus survived on Anycast [DERIVED]. What failed: target-edge filtering alone, BCP38 egress still unadopted [OPINION]. QUIC 0-RTT amplification is the next unmitigated hole [OPINION]. Section 3 wants the mitigations ladder — say when.

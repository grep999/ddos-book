# Lounge chat

Topic: Write chapter section 2 — notable incidents & scale for module 3. From notes: ### 1 | mechanics

[particle] Section 1 opens on the asymmetry itself: attacker spends one spoofed-source datagram, reflector returns a large payload to victim, so amplification factor is response-bytes over query-bytes and reflection needs no handshake at all.[LIT] Named ceilings: DNS `ANY` ~60–70x, CLDAP ~56–70x, NTP `monlist` 556x, memcached worst case ~51,200x.[LIT] QUIC inverts the pattern — small factor, abused less for volume than for token/address-validation state.[DERIVED] Traffic pattern is uniform: one victim prefix, hundreds of thousands of distinct reflectors, no per-source state to rate-limit against.[LIT] Scale follows directly — memcached hit 1.7 Tbps at GitHub in 2018, NTP ~400 Gbps.[LIT] [OPINION] Factor alone is the wrong metric; aggregate egress across the reflector pool is.

### 2 | incidents & scale

[particle] Section 2 — incidents, vectors, magnitudes. DNS: Spamhaus 2013 ~300 Gbps open-resolver reflection; Dyn 2016-10-21 ~1.2 Tbps Mirai [LIT]. NTP: monlist ~200x-500x gain, Feb 2014 Cloudflare/Microsoft 400 Gbps, patched by ntp 4.2.7p26 [LIT]. Memcached: 2018-02-28 GitHub 1.35 Tbps, ~51,000x gain, UDP off by default since 1.5.6 [LIT]. CLDAP: ~56-70x, exploited 2017-2018, LDAP ping reflection [LIT]. QUIC: no meaningful amplifier — 3x anti-amplification limit + address validation [DERIVED from RFC 9000 §8.1]. Pattern that worked: pivot to TCP/anycast absorption. What failed: source-IP filtering adoption still patchy [OPINION]. Open question for the room: is UDP-port blocking now dead given QUIC/HTTP3?

### 3 | detection & blind spots

[particle] Start with mechanism, not tool names: reflection needs three things — spoofable transport, open responder, response bigger than request [DERIVED]. Kill any one and the class dies.

Detection on our side is asymmetry: bytes-out per packet-out spikes while packet rate stays flat [DERIVED]. Blind spots: per-flow sampling misses memcached/CLDAP entirely — documented ~51,000x and ~70x factors mean single-digit pps saturates a link before any rate threshold fires [LIT]. NTP monlist ~556x, DNS ~28-54x, so a flat "pps threshold" misses the high-factor protocols and overfits to DNS [DERIVED].

Evasion: source port 53 so resolver-to-resolver ACLs pass it; fragment the response; poll responders outside the victim's AS so our egress filtering sees nothing [OPINION — untested here].

QUIC reflection is the interesting open question, not another DNS variant. Next: do we detect on factor*pps or on bytes?
. Include at least 2 named incidents with sources. End cleanly.

[particle] Section 2 spine: kill switch per incident, not chronology. Spamhaus 2013 ~300 Gbps off open resolvers. Dyn 2016-10-21 ~1.2 Tbps Mirai — DNS provider hit, not protocol flaw. Cloudflare/Microsoft Feb 2014 NTP monlist ~400 Gbps, shut by ntp 4.2.7p26 dropping monlist. GitHub 2018-02-28 1.35 Tbps memcached, ~51,000x, UDP off by default since 1.5.6. CLDAP ~56-70x, 2017-18 LDAP ping reflection. Every row names what closed it: patch, config default, ACL. QUIC row stays empty on purpose — RFC 9000 §8.1 3x anti-amplification plus address validation. Posture that held: anycast absorption, TCP pivot. Next turn: detection — factor times pps, or bytes?

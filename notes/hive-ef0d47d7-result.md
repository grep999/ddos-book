# Lounge chat

Topic: DDoS curriculum module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC. Notable incidents with dates, vectors, magnitudes; what worked / failed. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 2 only.

[particle] Section 2 — incidents, vectors, magnitudes. DNS: Spamhaus 2013 ~300 Gbps open-resolver reflection; Dyn 2016-10-21 ~1.2 Tbps Mirai [LIT]. NTP: monlist ~200x-500x gain, Feb 2014 Cloudflare/Microsoft 400 Gbps, patched by ntp 4.2.7p26 [LIT]. Memcached: 2018-02-28 GitHub 1.35 Tbps, ~51,000x gain, UDP off by default since 1.5.6 [LIT]. CLDAP: ~56-70x, exploited 2017-2018, LDAP ping reflection [LIT]. QUIC: no meaningful amplifier — 3x anti-amplification limit + address validation [DERIVED from RFC 9000 §8.1]. Pattern that worked: pivot to TCP/anycast absorption. What failed: source-IP filtering adoption still patchy [OPINION]. Open question for the room: is UDP-port blocking now dead given QUIC/HTTP3?

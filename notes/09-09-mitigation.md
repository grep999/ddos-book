### 1 | mechanics

Mitigation is a layered pipeline: source-side, network-side, edge-side, and protocol-side. BCP 38 (RFC 2827) — ingress filtering at the edge: an ISP drops packets whose source address is not from its customer prefix, killing spoofed-source reflection at the origin. Network-side: RTBH (Remotely Triggered Black Hole, RFC 5635) — the victim ISP announces a /32 to a black-hole community; upstreams discard; crude but total. FlowSpec (RFC 5575/RFC 8955) — BGP-announced flow rules that discard or rate-limit a specific prefix/port set; surgical, but rule-count grows with the attack. Scrubbing centers — traffic is steered through a cleaning farm (deep packet inspection + rate shaping), clean traffic tunneled back; cost is latency and capacity, which is why scrubbing is rented per-event. Anycast diffusion — the same address is announced from many POPs; a volumetric flood splits across POPs, and the per-POP load drops. CDN absorption — the CDN's edge (Cloudflare, Akamai) is a vastly larger pipe with per-customer rate limits; it absorbs volumetric floods upstream of the origin. Protocol-side: SYN cookies, RST/ICMP rate limiting, HTTP/2 stream caps — cheap per-connection defenses that remove the cheap-packet advantage.

### 2 | incidents & scale

- **Spamhaus vs Cyberbunker (2013)** — 300 Gbps CDN/Akamai-absorbed after upstream filtering; largest then-record; drove industry-wide anti-spoofing commitments [LIT].
- **Mirai vs OVH/Dyn (2016, cross-cite module 7)** — OVH absorbed 1.1 Tbps using its own anycast edge; Dyn's DNS resolution loss showed that mitigation must target the *service*, not just the pipe [LIT].
- **GitHub 2018 memcached amplification** — 1.35 Tbps peak absorbed by Akamai Prolexic within ~8 minutes; showed scrubbing-center speed matters as much as capacity [LIT].
- **AWS Shield 2020** — 2.3 Tbps CLDAP reflection event absorbed by AWS's own edge [LIT].
- **HTTP/2 Rapid Reset (Oct 2023, cross-cite module 5)** — Cloudflare and AWS mitigated within hours via per-connection stream caps, not volumetric absorption; the attack was protocol-level, so the fix was protocol-level [LIT].

### 3 | detection & blind spots

- **BCP 38 blind spot: partial deployment** — only effective where deployed; the CAIDA Spoofer Project still measures persistent spoofing capability on significant parts of the Internet [LIT].
- **RTBH blind spot: collateral** — /32 black-hole drops the victim IP entirely; no partial service. Combined with `protected-prefix floor`, RamShield refuses to RTBH protected prefixes even if attacked [DERIVED].
- **FlowSpec blind spot: rule velocity** — rule generation rate during an attack can exceed BGP convergence; hundreds of rules/min is normal, and stale rules accumulate [DERIVED].
- **Scrubbing blind spot: latency and cost** — steering traffic through a cleaning farm adds tens of ms and per-GB cost; not viable for latency-critical or always-on services [DERIVED].
- **Anycast blind spot: origin concentration** — diffusion spreads the flood, but anycast cannot help when the attack targets a single-POP origin or a specific anycast node's uplink [DERIVED].
- **CDN blind spot: non-CDN traffic** — CDN absorption only applies to traffic that transits the CDN; direct-to-origin floods (DNS, game servers, custom protocols) bypass it [DERIVED].
- **Protocol-side blind spot: attacker asymmetry** — SYN cookies work because SYN flood is cheap to defend at per-connection cost; HTTP/2 Rapid Reset showed that cheap *client* operations can still be expensive for the server even with per-connection defenses, requiring protocol-level caps [DERIVED].

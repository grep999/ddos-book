### 1 | mechanics

## Module 2 — Volumetric floods · Section 1: Class definition and cost model

**1.1 Definition by exhausted resource.** A volumetric flood is defined by the finite aggregate it consumes — ingress link capacity, forwarding rate, or per-packet header state — not by the protocol it wraps; the victim's application logic is never reached [LIT]. Protocol-state floods (SYN, ACK) exhaust state tables and application floods exhaust CPU while consuming negligible bandwidth [LIT]. Volumetric traffic is **goodput-blind**: no handshake, no completed transaction, no routed return path, hence spoofed sources are viable and ingress filtering at the source is the only structural mitigation [LIT].

**1.2 Two currencies: bps and pps.** Link saturation is a bps problem; forwarding-engine saturation is a pps problem. One minimum-size Ethernet frame is 64 bytes (46 bytes IP + 18 bytes header/FCS) and costs 84 bytes on the wire with the 8-byte preamble/SFD and 12-byte inter-frame gap [DERIVED]:

```
10 GbE  : 10e9 / (84 * 8)  = 14.88 Mpps
40 GbE  :                      59.5 Mpps
100 GbE :                     148.8 Mpps
```

At 64 bytes the attacker delivers 46 bytes of IP per 84 wire bytes (55% of line rate) yet forces one parse, lookup, and queue decision per 84 bytes [DERIVED]. A 1 Mpps minimum-size stream is only ~672 Mbps but consumes the entire per-packet budget of a midrange software forwarder that sustains ~50 Gbps (≈4 Mpps) of 1500-byte traffic [DERIVED]. Consequence: mitigation capacity is provisioned in **pps**, and Gbps-only sizing measures the wrong axis [OPINION]. The pps axis is now the binding constraint in the wild, not the bps axis [LIT].

**1.3 UDP flood.** High-rate datagrams to a single /32, payload padded to a chosen size (0 or random so payload-hash signatures miss), destination ports drawn uniformly over 0–65535 so no port ACL covers the set [LIT]. Closed ports yield ICMP type 3 code 3, but `net.ipv4.icmp_ratelimit` (default 1000 ms interval, i.e. roughly one error packet per second per destination, gated by `icmp_ratemask`) prevents self-limiting; the errors remain a victim-side signature [DERIVED]. No per-packet kernel state is needed and spoofing is not required for effect — it is used to defeat per-source rate limiting and to make attribution expensive [LIT].

**1.4 ICMP flood.** Echo request at 64–1500 bytes with randomized identifiers and sequence numbers; a second variant reuses the error path (destination-unreachable, time-exceeded), which no host filters wholesale without breaking PMTUD [LIT]. Historic `smurf` used a spoofed source plus directed broadcast so every subnet host answered one request; BCP 34/BCP 38 and default `no ip directed-broadcast` removed that economics, and it is rare in measured traffic [LIT]. Operators avoid ICMP for volumetric work because edge filtering makes the delivered fraction unpredictable [OPINION].

**1.5 Fragment floods — two sub-classes, routinely conflated.** **(a) Tiny-fragment volumetric:** IPv4 non-initial fragments carrying the legal minimum 8 bytes of data, i.e. 20-byte IP header + 8 bytes = 28 IP bytes per datagram, padded to the 64-byte frame minimum, so the attacker pays 84 wire bytes for 28 IP bytes (33% delivery) [DERIVED]. Fragments per second, not bits, is the saturation axis — the cheapest available way to consume per-packet capacity [DERIVED]. **(b) Reassembly-state exhaustion:** randomized identification fields with no completing final fragment, forcing reassembly entries that time out (Linux `ipfrag_time` 30 s, queue bounded by `ipfrag_high_thresh` 4 MiB / `ipfrag_low_thresh` 3 MiB) [DERIVED]. This is a state attack carried on a volumetric vehicle: it wins by holding table slots for `ipfrag_time` at a fill rate far below line rate [DERIVED]. Overlapping and missing-first-fragment patterns (teardrop lineage) are integrity/evasion primitives, not volumetric ones, and are dropped by RFC 5722-style overlap rejection [LIT].

**1.6 Amplification math.** Reflection converts one attacker packet into a larger victim-directed response from a third party:

```
A = R / S     byte amplification (response / request, on wire)
U = r * A     victim load, r = attacker send rate in bytes/s
U = n * r * A across n reachable reflectors
```

Attacker egress is multiplied by `A` at zero added cost, and the reflector absorbs the asymmetry [DERIVED]. Measured per-protocol factors [LIT]:

```
memcached (UDP 11211)   ~10k-51k x
NTP mode 6 monlist      ~206-556 x  (patched servers no longer answer)
CharGEN (19)            ~358 x
DNS (ANY/DNSSEC)        ~50-70 x    (historically ~179 x with large ANY)
CLDAP (389)             ~56-70 x
SSDP (1900)             ~30 x
SNMPv2 (161)            ~6-8 x
```

Worked case: 100 kpps of 200-byte requests (160 Mbps egress) at a conservative `A = 10,000` yields `1e5 * 200 * 10000 * 8 ≈ 1.6 Tbps` at the target — the arithmetic class behind the 2018 GitHub (1.35 Tbps) and 2020 AWS (2.3 Tbps) events [DERIVED, LIT]. Prerequisites are enumerable and strict: source-spoofing capability, a reachable population with the service open and unfiltered, and a response larger than the request [LIT]. Remove spoofing (BCP 38) or the open service and `A` collapses to 0 regardless of population size [DERIVED].

**1.7 Traffic pattern and typical scale.** Discriminative features: single destination /32 or /128 with overwhelming unidirectional flow and no matching return traffic; source-address entropy approaching uniform over the allocated space; uniform per-source rates (spoofed botnet, not a real population); random or fixed destination-port draw; size distribution clustered at one or two modes [LIT]. Carpet-bombing distributions across a /24 defeat per-IP thresholds and are the main evasion of pattern-based detection [LIT]. Those same five features separate a volumetric flood from a flash crowd, which is bidirectional, Zipf-distributed in source, and correlated with application-level demand [OPINION]. Observed scale spans 100s of Gbps (commodity booter traffic) to multi-Tbps reflection events, with the record pps figure 398 Mpps (HTTP/2 Rapid Reset, 2023) confirming pps as the binding axis [LIT].

Section 1 fixes the cost model and per-protocol mechanics; Section 2 covers spoofing feasibility and ingress-filtering economics.

Corrections applied vs source: 64-byte-frame payload restated as 46 bytes/84 wire (55%, not 512 bytes/6.7%); 1 Mpps minimum-size = 672 Mbps, not 537; `icmp_ratelimit` is a 1000 ms interval, not 1000/s; memcached worked example recomputed to 1.6 Tbps (prior 3.6 Tbps off by 10x). Added pps-axis record figure and carpet-bombing to the pattern set; dropped duplicated spoofing rationale from 1.3/1.6.

### 2 | incidents & scale

# Module 2 — Volumetric Floods: UDP, ICMP, Fragments, Amplification

Scope: attacks saturating link capacity or packet-processing paths (bps/pps/fps), not app-layer (module 3) or state-exhaustion-only (module 4).

## 2.1 Three saturable resources

| Resource | Binding at | Cheap attacker unit |
|---|---|---|
| Bandwidth (bps) | transit/peering, last mile | amplification [DERIVED] |
| Packet rate (pps) | NIC queue, RX softirq, stateless ACL | small-packet flood [LIT] |
| Flow/reassembly state (fps) | conntrack, frag queues, session tables | fragment/multi-flow flood [LIT] |

[OPINION] 2013-2016 defenses were bps-shaped; post-2018 damage was pps/fps-shaped. Tune detection to the axis the attack spends.

## 2.2 UDP floods

Spoofed plain UDP: A≈1, trivially sourced, unfilterable by content. Scales only with botnet size.

[DERIVED] 1 Gbps at 1500 B payload ≈ 83.3 kpps; at 64 B ≈ 1.95 Mpps — same bandwidth, 23× packet-rate pressure. Why bots use small packets.
Signature: uniform dst port, near-uniform spoofed src, no application-conforming reply. Indistinguishable from legit per-packet; only aggregate volume/entropy. [LIT] Entropy spoof detection degrades under partial spoofing.

## 2.3 ICMP floods, smurf, fraggle

- Echo/ping flood: A≈1, bandwidth = attacker_bps [LIT].
- Smurf (1997-2000): echo request to **directed broadcast**, victim src spoofed; every host replies. [DERIVED] A ≈ N live hosts; /24 with 100 hosts ≈ 100×; literature commonly quotes up to ~200× [LIT].
- Fraggle: UDP variant — discard(9), echo(7), chargen(19) to broadcast [LIT].

Kill conditions by leverage:
1. **RFC 2644 (1999)** — stop forwarding directed broadcasts; `no ip directed-broadcast` default in IOS-class releases. The single change that ended smurf as a class. [LIT]
2. Refuse spoofed/source-routed requests — BCP 38/84 (§2.8).

[OPINION] Smurf is a teaching case: fix 26 years deployed. Use it for amplification arithmetic, move on.

## 2.4 Fragmentation attacks

Two families, wrongly merged:

**(a) Malformed-fragment bugs** — Ping of Death (reassembled > 65,535 B), Teardrop/NewTear/Bonk/Boink (overlapping `frag_off`), Nestea (negative offset). Kernel crash/hang class, fixed 1996-1998 Linux/Windows/BSD [LIT]. Historical only.

**(b) Fragment floods / reassembly-state exhaustion** — volume, no bug. Non-initial fragments carry no L4 header, so:
- stateless L4 ACLs cannot match port/protocol [LIT]
- conntrack and uRPF cannot validate them [LIT]
- evasive: fragment a spoofed UDP datagram so payload lands where no filter inspects [LIT]

[DERIVED] Max fragments for one IPv4 datagram: floor((65535−20)/8) = 8,189 full 8-B fragments + 3-B tail → **≈8,190 fragments / 65,535 B**.
[DERIVED] At 8-B minimum fragment: 20 B header + 8 B payload = 28 B on wire carrying 8 B → **3.5× wire-to-payload, 250% header overhead**.
[DERIVED] Real lever is reassembly state. Linux defaults `net.ipv4.ipfrag_high_thresh` = 4 MiB, `ipfrag_time` = 30 s [LIT]. At ~1 KiB queue state/fragment: 4,194,304/1024 ≈ 4,096 resident / 30 s ≈ **137 fps to saturate a default queue** — rounding error of a botnet. [OPINION] This asymmetry, not parsing bugs, is why fragmentation belongs here.

[LIT] Most modern CPE/firewalls drop non-first fragments outright — mitigates the flood, black-holes legit IPsec/DTLS/PMTUD. Enforce MTU/MSS clamp at edge; treat remaining fragmentation as anomalous.

## 2.5 Amplification / reflection math

A = response_bytes / request_bytes; reflection = spoofed victim source. [LIT] Both required; either alone is not an attack.

```
victim_bps   ≈ N_reflectors × A × request_bps_per_reflector
attacker_bps ≈ victim_bps / A
```

[DERIVED] Attacker bandwidth to reach **1 Tbps** at victim:

| Vector | A | Attacker bps |
|---|---|---|
| Plain UDP / ICMP | 1 | 1 Tbps |
| DNS (typical ≤512 B answers) | ~50 | 20 Gbps |
| NTP monlist | ~556 | ~1.8 Gbps |
| Memcached | ~51,000 | ~19.6 Mbps |

Read as the answer to "why 2018": amplification, not botnet growth, was the discontinuity.

[DERIVED] PPV cross-check (GitHub 2018): 1.35 Tbps / 126.9 Mpps = 10.6 kbit/pkt ≈ **1,330 B mean** — ~1 KB memcached values inside 1500 B MTU: bandwidth- *and* pps-shaped at once.
[DERIVED] Byte and pps amplification diverge: `get x\r\n` is 7 B, so 51,000× A implies ~51,000× the response packets per request; a 20 Mbps attacker at 28 B frames ≈ 89 kpps in, ~4.6 Gpps out only at minimum-size values — real large values make pps amplification far lower than byte amplification. [OPINION] Teach the divergence; operators consistently size on the wrong axis.

Never cite A without stating the request size it is measured against; vendor "up to N×" is best-case max-response/min-query [LIT, ranges vary by source].

## 2.6 Reflector classes

[LIT] Ranges vary with query/response size.

| Protocol | Port | A (typ.) | Status |
|---|---|---|---|
| DNS | 53/udp | ~28-54× (higher w/ EDNS0) | open resolvers still abundant |
| NTP | 123 | ~556× (`monlist`) | CVE-2013-5211; `disable monitor` |
| SSDP | 1900 | ~30× | UPnP-exposed CPE |
| CLDAP | 389/udp | ~56-70× | AD domain controllers |
| SNMP | 161 | ~6× (higher w/ GetBulk) | default community strings |
| Chargen | 19 | ~358× | legacy |
| Memcached | 11211 | up to ~51,000× | UDP off by default from 1.5.6 (2018) [LIT] |

## 2.7 Incidents

| Date | Target | Vector | Magnitude | Outcome |
|---|---|---|---|---|
| 2013-03 | Spamhaus | DNS reflection, open resolvers | ~300 Gbps peak; congestion at IXes | anycast + upstream filtering; exposed DNS as default reflector [LIT] |
| 2016-09 | KrebsOnSecurity | Mirai IoT, direct+mixed | ~620 Gbps | Akamai dropped him as customer [LIT] |
| 2016-09 | OVH | Mirai, ~145k IoT | ~1 Tbps claimed | partial mitigation [LIT] |
| 2016-10-21 | Dyn DNS | Mirai, queries to managed DNS | ~1.2 Tbps claimed | multi-hour outage of Twitter/Spotify/GitHub; showed *managed DNS* as concentration point [LIT] |
| 2018-02-28 | GitHub | Memcached reflection, 11211 | **1.35 Tbps / 126.9 Mpps** | ~10 min; Prolexic + re-architected LB tier [LIT]. Canonical cheap-to-express case |
| 2020-02 | AWS | vector reporting varies [LIT] | 2.3 Tbps / ~293 Mpps | Shield, no reported customer impact [LIT] |
| 2020-06 | Cloudflare customer | packet-rate flood | 754 Mpps | mitigated; pps as binding axis [LIT] |
| 2021-11 | Azure customer | UDP reflection (reported) | 3.47 Tbps | mitigated; largest disclosed in that era [LIT] |
| 2023-07 | Cloudflare-fronted | HTTP/2 Rapid Reset | ~201 Mrps | app-layer, **not** volumetric — boundary marker only [LIT] |

[OPINION] "Largest ever" is a snapshot, not a ceiling. Re-verify before publication.

## 2.8 What worked

1. **BCP 38 / RFC 2827 (2000)** — ingress filtering at source. Kills spoofing, hence all reflection at once. [LIT]
2. **BCP 84 / RFC 3704** — uRPF approximation where BCP 38 is politically hard. [LIT, weaker: asymmetric routing + fragments break it]
3. **RFC 2644 (1999)** — no directed-broadcast forwarding. Killed smurf/fraggle. [LIT]
4. **Reflector hygiene** — `disable monitor`, close open resolvers, memcached UDP off ≥1.5.6, DNS RRL (draft-vixie-dns-rrl, never an RFC). [LIT]
5. **Anycast + absorb capacity** — only approach that survived 1 Tbps+ without upstream cooperation. [LIT]
6. **RTBH (RFC 3882/5635) + upstream scrubbing** — coarse, immediate. [OPINION] Right for a 10-minute memcached burst, wrong as standing strategy.
7. **Stateless edge ACLs** on known reflector ports (11211, 123, 1900, 389, 19, 161) — cheap, no state to exhaust. [LIT]

## 2.9 What failed

1. **Per-source-IP rate limits** under spoofing — every packet looks like a new offender. [LIT]
2. **Stateful inspection in path** — conntrack tables fill before bandwidth does; pairs with §2.4 fps math. [LIT]
3. **Blocking all ICMP** — black-holes PMTUD (needs ICMPv4 type 3 code 4; RFC 4890 guidance for v6). [LIT] Flood problem becomes silent-hang problem.
4. **Revealing origin IP** — MX records, direct-to-origin subdomains, historical DNS. Bypasses scrubbing entirely. [LIT] Recurring post-2016 root cause.
5. **Assuming per-protocol cleanup fixes the class** — closing memcached left DNS/CLDAP open. [OPINION] Budget for the next reflector.
6. **bps-only telemetry** — netflow at 1:1000 hides pps peaks that already dropped the NIC. [OPINION] Instrument pps at the interface.

## 2.10 Detection: three axes, not one

[DERIVED] Minimum viable signal set: interface pps vs baseline, bps vs committed rate, new-flow rate, plus per-protocol reply/request byte ratio — a suddenly reply-heavy server is the amplification fingerprint (victim *emits* far more than it receives).

## Self-check

```python
assert abs(1e12/50 - 20e9) < 1e6
assert abs(1e12/556 - 1.798e9) < 1e6
assert abs(1e12/51000 - 19.6e6) < 1e5
assert round(1.35e12/126.9e6/8) == 1330        # bytes/pkt, GitHub 2018
assert (65535-20)//8 == 8189                   # full fragments + 1 tail = 8190
assert round(4*1024*1024/1024/30) == 137       # fps to fill default frag queue
```

Skipped: no primary-source verification of §2.7 magnitudes, no exploit/PoC detail. Add when: before publication — grep each incident row against vendor postmortem URL (Akamai/Cloudflare/AWS/Azure) and cite per row.

### 3 | detection & blind spots

## 3. Detection: approaches, blind spots, evaded variants

*single answer; one source supplied, deduped internally*

### 3.1 Sensor placement decides what detection is possible at all

Volumetric damage lands at link rate, seconds scale. >100Gbps paths saturate in <5s; any pipeline with 15s export windows sees only aftermath. [DERIVED]

| Vantage | Sees | Cannot see |
|---|---|---|
| Victim edge | fan-in, per-dst pps/bps, payload if L7 | spoofed src identity, reflector set |
| Upstream/scrubber | aggregate + flow records | sub-window bursts, payload |
| Reflector side | request/response ratio, true src | victim aggregate state |

"Crowd detected a flood" is meaningless without named vantage. [OPINION] Every detector spec states its vantage.

### 3.2 Approach classes

**A. Threshold / baseline anomaly (EWMA, Holt-Winters)**
Signal: per-dst pps/bps deviation. Blind: diurnal drift; flash crowd; threshold set from peak not baseline; *baseline poisoning* — attack longer than baseline window becomes "normal". [DERIVED] Pair long reference (days) with short detection window (seconds), not one window. [OPINION]

**B. Entropy / distribution collapse**
Signal: src-IP entropy drop ⇒ spoofed flood. Blind: real-IP botnets (Mirai-class IoT) keep entropy high — entropy detects *spoofing*, not flooding. [LIT] CGNAT/NAT legitimately collapses src entropy. [DERIVED]

**C. Fan-in ratio (pkt per src per dst)**
Signal: spoofed UDP flood ⇒ ~1 pkt per src per dst. Same signature from resolvers, monitoring probes, CGNAT; pair with src-prefix diversity to cut FP. [DERIVED]

**D. Protocol-semantic / stateless validation**
Signal: malformed headers, impossible flags, fragment anomalies. Blind: *reflection is protocol-conformant* — legit resolver, legit reply, nothing violated. Zero recall on amplification. [DERIVED]

**E. Amplification-specific: response/request ratio at reflector**
Signal: out/in bytes per src; open-resolver/NTP/CLDAP/memcached exposure scan. Fix is BCP38 + recursion restriction upstream, not detection. [LIT] Cannot deploy at victim — victim sees only amplified side. [DERIVED]

**F. Packet-size / fingerprint**
Signal: size clusters — DNSSEC ANY ~3–4 kB, NTP monlist many ~440-byte datagrams, memcached multi-packet (worst ≈5×10⁴×). [LIT] Blind: low-factor chains, padding; clusters vanish under multi-vector mix. [DERIVED]

**G. Anti-spoof validation (uRPF, TTL/IP-ID/OS consistency)**
Signal: TTL inconsistent with claimed src. Blind: stacks randomize IP ID; crafted packets carry prefix-conforming TTL. Weak alone; useful as scoring feature. [DERIVED]

**H. Flow telemetry (NetFlow/IPFIX/sFlow)**
Structural blind spots: sampling (commonly 1:1000) misses short bursts; exporter cache exhaustion drops records *during* flood — telemetry pipeline is itself a target; aggregation loses per-packet size/flag. [DERIVED] Line-rate local counters + sFlow viable; export-only not. [OPINION]

**I. Classifier / ML**
Blind: concept drift, adversarial feature padding and pacing, label scarcity at onset, FP cost. Secondary scoring, not first line, for volumetric. [OPINION]

### 3.3 Fragment-specific detection and its trap

Signals: non-first fragment with no matching first; overlapping offsets; offset==0 with payload <16 B (tiny-fragment); fragment-ID collision rate per src; IPv6 extension-header chain depth. [DERIVED]

Trap: reassembly state *is* the attack surface — a stateful per-flow fragment tracker becomes the memory-exhaustion victim. [DERIVED] Stateless filtering is cheap but coarse: dropping all fragments breaks large DNS/DNSSEC responses and IPv6 PMTUD, creating pressure to disable the filter. [DERIVED] L4-only detectors blind — non-first fragments carry no L4 header; flood presents as "unknown protocol", silently bucketed.

ICMP corollary: rate-limiting ICMP at the router also rate-limits the *signal*; blanket ICMP drop is not acceptable auto-mitigation — ICMPv6 PTB mandatory for IPv6 correctness. [LIT]

### 3.4 Evaded variants, mapped to detector each defeats

| Variant | Mechanism | Defeats |
|---|---|---|
| Low-and-slow volumetric | below static threshold, fills link over minutes | A |
| Pulsing / on-off | period shorter than averaging window | A, H |
| Multi-vector rotation | rotate port/protocol/reflector | per-port counters, F |
| Prefix-conforming spoof | consistent /24, consistent TTL | B, G |
| Real-IP botnet | compromised IoT, no spoof | B, C |
| Reflector-mediated | legit open resolver/NTP/CLDAP/memcached | D, G |
| Fragment obfuscation | tiny first fragment, overlap, ext-header chain | D, line-rate parsers |
| Telemetry starvation | fill flow cache/TCAM, exhaust exporter CPU | H and all flow-derived |
| Encrypted/opaque | QUIC/HTTP3 flood, DoH-hidden DNS | payload-based L7 |
| More-specific routing | /24 steers around scrubbing | any scrubber-centric design |
| Peak-masking | attack during legit peak | A |

### 3.5 Detection requirements implied

1. Per-vantage detector with declared input (packets vs flows vs ratios) — no cross-vantage inference. [OPINION]
2. Sub-second local counters at line rate; flow export corroboration only. [DERIVED]
3. Amplification class needs reflector-side data; if absent, say so — do not claim coverage. [DERIVED]
4. Mitigation excludes blanket ICMP drop and fragment drop — both break correctness. [LIT]
5. Every detector ships its §3.4 blind-spot list; no list = untested against evasion. [OPINION]

Next: section 4 (mitigation: RTBH, scrubbing, rate-limit placement) unless outline says otherwise.

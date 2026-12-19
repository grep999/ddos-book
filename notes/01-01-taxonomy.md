### 1 | mechanics

# Module 1 — Attack Taxonomy & the DDoS Kill Chain

## 1.1 What is being exhausted

A denial-of-service attack succeeds when attacker traffic makes a finite defender resource unavailable to legitimate users faster than the defender can replenish or expand it. The drained resource is almost never "the link" alone; it is one of four coupled pools, and a correct taxonomy keys on *which pool the attack drains*, not on packet type. [DERIVED]

- **Bandwidth (bps).** Aggregate ingress exceeds the committed rate of a circuit, interface, or upstream port. Saturates the pipe before any device inspects packets. [DERIVED]
- **Forwarding rate / forwarding state (pps, flows/s).** Small packets exhaust per-packet processing, TCAM entries, session tables, or interrupt budget long before bytes fill the link. A 60-byte flood at 10 GbE line rate is ~14.88 Mpps; the pps ceiling, not the bit ceiling, binds first. [DERIVED]
- **Connection and transaction state.** Half-open TCP, TLS handshake slots, NAT/conntrack entries, and load-balancer persistence tables are consumed per half-connection and aged out slowly. [LIT]
- **Application work (req/s, CPU, DB, cache).** Each request triggers disproportionate backend cost — a search query, a join, a password hash. The network is healthy; the application is the bottleneck. [LIT]

The three operational metrics — bits/s, packets/s, requests/s — are not interchangeable, and a defense tuned to one is blind to the other two. [OPINION]

Single-source DoS is the degenerate case: one origin, one rate ceiling, trivially filtered by source. DDoS is distinguished by **distribution** (many origins defeat source-based filtering) and often by **reflection** (attacker never sends to the victim directly). [DERIVED]

## 1.2 The kill chain

The DDoS kill chain is a dependency graph, not a strict sequence; competent actors run stages concurrently and loop back when a vector is mitigated. [OPINION] Five stages, each with distinct mechanics:

**Stage 1 — Reconnaissance and profiling.** Map the victim's ingress path, hosting provider, IP ranges, and — critically — shared *upstream* dependencies (authoritative DNS, CDN origin, TLS termination). Enumerate exposed reflection surfaces (open resolvers, exposed memcached/CLDAP/SSDP) and the victim's rate ceilings. Output: the cheapest resource to drain. [DERIVED]

**Stage 2 — Resource acquisition.** Three interchangeable supply models: (a) a **botnet** of compromised hosts, giving real source IPs and full TCP stacks; (b) a **booter/stresser** service renting pre-built reflection capacity; (c) **spoofed reflection** against third-party amplifiers the attacker does not own. The supply choice fixes the achievable vector set, because spoofing capability and per-source bandwidth are properties of the supply, not the payload. [LIT]

**Stage 3 — Weaponization.** Select the vector matched to Stage 1's bottleneck. Packet-level crafting sets IP ID, TTL, fragmentation, TCP flags, and payload size to maximize drained resource per unit attacker cost. Here the amplification factor and packet-size distribution are fixed. [DERIVED]

**Stage 4 — Command and launch.** Distribute the launch order over C2, or submit an order to a stresser API. Coordination tolerates seconds of skew; synchronized "pulse" launches exist specifically to defeat rate-based auto-scaling by alternating overload and recovery. [LIT]

**Stage 5 — Sustainment and adaptation.** Attacker observes mitigation — drops, scrubbing announcement, new anycast path — and rotates vectors: volumetric to L7, sync to async, TCP to UDP, hunting the residual gap. Denial is held until the objective is met. [OPINION]

Intent belongs in the taxonomy, not only vector: a DDoS is frequently the *distraction*, with the real intrusion landing on a different surface while responders fight the flood. [LIT]

## 1.3 Taxonomy by layer and mechanism

**(A) Volumetric / flood.** Raw UDP, ICMP echo, and malformed-packet floods aimed at saturating bps or pps. No protocol violation; the volume *is* the attack. Parameters: aggregate rate, packet-size distribution, source-address entropy. [DERIVED]

**(B) Reflection and amplification.** Attacker sends a request with a **spoofed source address equal to the victim's**, and third-party servers return their (larger) responses to the victim. Two independent multipliers compound: **reflection** (attacker never receives the traffic, so there is no return path to filter) and **amplification factor** (response bytes ÷ request bytes). High-factor surfaces and approximate factors [LIT]:

| Protocol / service | Port | Approx. amplification |
|---|---|---|
| DNS (ANY, DNSSEC) | 53 | ~28–54× |
| NTP (monlist) | 123 | ~200–550× |
| memcached (UDP) | 11211 | up to ~51,000× |
| CLDAP | 389 | ~50–70× |
| SSDP | 1900 | ~30× |
| CharGen | 19 | ~350× |

Defense must break the loop at the *amplifier* (close open resolvers) or at the *edge* (BCP38 ingress filtering to stop spoofing), because victim-side filtering only sees the amplified response, never the trigger. [DERIVED]

**(C) Protocol / state exhaustion.** SYN flood fills the half-open queue with spoofed SYNs whose handshakes never complete; ACK and RST floods burn firewall and load-balancer state lookups; fragmented-packet and IP-option floods exhaust reassembly buffers. Binding parameter: state-table size versus entry creation-and-aging rate. [LIT]

**(D) Application layer (L7).** HTTP GET/POST floods, Slowloris (many slow, incomplete requests holding connections open), RUDY (slow POST bodies), TLS renegotiation floods, and algorithmic-complexity attacks (HashDoS) that force worst-case CPU per request. Low bandwidth, few connections — volumetric defenses never trigger; detection requires per-request behavioral baselines. [LIT]

**(E) Composite patterns.** *Multi-vector* attacks drive every pool simultaneously. *Carpet bombing* spreads traffic across an entire /24 or allocation so per-IP thresholds never fire. *Pulse-wave* attacks oscillate on/off to defeat static rate limits and to induce costly scale-out/scale-in churn. [LIT]

## 1.4 Traffic-pattern parameters that define the class

Every instance is describable by a parameter vector; the vector, not the label, determines mitigation. [DERIVED]

- **Aggregate rate** (bps and pps) and **per-source rate** — separates botnet (many modest flows) from amplification (few huge responses) from single-hose stresser.
- **Source-address distribution** — spoofed (uniform random / reflection) versus real (botnet). Spoofed sources defeat reputation; real sources permit takedown.
- **Packet-size distribution** — small packets maximize pps pressure, large packets maximize bps pressure.
- **TCP-state legitimacy** — full three-way handshakes (harder to filter, consumes real state) versus spoofed half-open (filterable by SYN-cookie/validation).
- **Amplification factor** — leverage ratio; governs attacker cost.
- **Temporal shape** — constant, ramping, pulse, or burst; decides whether rate-based auto-scaling helps or hurts.
- **Vector count** — single versus multi-vector.

## 1.5 Scale and the cost asymmetry

Reported peak volumetric attacks have entered the single-digit terabit range — the 2018 GitHub memcached reflection at ~1.35 Tbps, the 2020 AWS event at ~2.3 Tbps, and multi-hundred-million-pps events reported through 2023. [LIT] Figures are vendor-reported; treat as order-of-magnitude, not precise. [OPINION]

The defining property is **asymmetry**: attacker's marginal cost is the rental of botnet or amplifier capacity, while the defender provisions for peak and pays for scrubbing capacity that idles off-peak. Amplification widens the gap directly — one small spoofed request buys a large response at a third party's expense. This asymmetry, not any single vector, is why DDoS stays cheap to mount and expensive to absorb, and why the taxonomy above is organized around *which resource is cheapest for the attacker to drain* rather than around packet formats. [DERIVED]

Section 1 fixes the resource model, the five kill-chain stages, the layer-based vector classes, and the parameter vector that together define an attack instance. Section 2 consumes that parameter vector and derives detection signals and mitigation placement from it.

---

Merged: kept all four resource pools, 14.88 Mpps derivation, five-stage chain, A–E classes, amplification table, seven-parameter vector, scale+asymmetry. Dropped: duplicate single-source definitions, repeated "vector not label" restatements, redundant spoofing notes. Note: only one source answer supplied — nothing to cross-merge.

### 2 | incidents & scale

## 2. The DDoS kill chain

### 2.1 Frame choice

Taxonomy answers *what is thrown*; kill chain answers *what attacker must acquire first*. [DERIVED] Load-bearing: every phase before launch is where defense cheap; after launch, defense expensive. Taxonomy-only curricula train defenders to buy capacity; kill-chain trains them to buy time-to-detect. [OPINION]

Caveat: kill chain is *planning* artifact, not observed sequence. Real incidents skip/merge phases (Mirai skipped P2 — botnet self-assembling). Treat as capability prerequisites, not gates. [OPINION]

### 2.2 Phases

**P0 — Objective & coercion model.** Attacker defines success: outage, reputational, extortion, competitive harm, distraction from concurrent fraud, forum status. [DERIVED] No observable at target — only in extortion mail, bragging, co-occurring intrusion. [DERIVED] Key modifier: success often = *partial* degradation. Dyn Oct 2016 did not kill Twitter; it killed DNS resolution for Twitter, indistinguishable to users. [LIT] Model-all-packets-dropped under-invests in resolver resilience.

**P1 — Recon & profiling.** Enumerate IPs, ASNs, contract bandwidth, transit, single-DNS-provider dependency, WAF/CDN presence, L7 session-cost asymmetry. [DERIVED] Weak warning: pre-attack scanning of victim's specific resolver and origin IPs. [DERIVED]

**P2 — Resource accumulation.** Three economically distinct routes:

1. *Recruit* — malware conscription. Mirai distinguished by credential-list telnet/SSH brute force on default creds, no exploit. [LIT] Source published Oct 2016 [LIT]; descendants (Satori 2017, Meris 2021 via MikroTik RouterOS, Aisuru 2024-25) still dominant supply. [LIT]
2. *Rent* — booter/stresser marketplaces, ~$5-20 short bursts to four-figure monthly APIs. [LIT] Makes P2 a purchasing decision for most actors, not capability build. [DERIVED]
3. *Borrow internet protocols* — any UDP service with large response-to-request ratio = free amplifier, no infection. [DERIVED] Collapses P2 into P3; explains why amplification eras cluster on protocol defaults.

**P3 — Weaponization.** Pick vector class, spoofing feasibility, amplification factor, shaping to defeat specific mitigation. [DERIVED] Hinges on source-address spoofing still possible on path — i.e. incomplete ingress filtering. [LIT]

**P4 — Staging & launch.** Sync bots, distribute control (IRC in Trin00/TFN/Stacheldraht gen [LIT]; HTTP/C2 and P2P later), pick ramp. Pre-2010 ramps step functions; modern pulse to defeat threshold auto-scaling. [DERIVED]

**P5 — Sustain & adapt.** Rotate vectors, escalate, re-target origin when CDN absorbs edge, exploit mitigation refresh latency. Where most *long* incidents live. [DERIVED]

**P6 — Exploit outage / exit.** Withdraw, monetize (second-wave demand), or sustain low-rate to prevent recovery. [DERIVED]

### 2.3 Incidents mapped to phases

Vendor figures are vendor's own telemetry: tag [LIT], never "independently audited".

| Date | Event | Vector | Magnitude | Phase |
|---|---|---|---|---|
| 1988-11 | Morris worm | self-propagating, accidental exhaustion | ~6,000 hosts [LIT] | not DDoS; P2 realism |
| 1999-2000 | Trin00 / TFN / TFN2K / Stacheldraht | UDP, SYN, ICMP, smurf; IRC C2 [LIT] | first distributed tooling, no meaningful peaks [LIT] | P2/P4 — C2 architecture born |
| 2000-02 | Yahoo, eBay, CNN, Amazon, Buy.com, ZDNet | SYN flood | Yahoo ~1 Gbps [LIT] | P1/P0 — economic not volumetric damage |
| 2002-10-21 | DNS root servers | ICMP/UDP/TCP flood, all 13 | 9 of 13 impaired, none fully down [LIT] | P3 — anycast + over-provision survives |
| 2007-04/05 | Estonia | HTTP floods, botnet, ~128 source networks claimed [LIT] | multi-week, state-adjacent [OPINION attribution] | P5 — sustain, political |
| 2008-08 | Georgia | HTTP/scanning floods during armed conflict [LIT] | co-occurrence, not size | P6 |
| 2013-03 | Spamhaus | DNS reflection via open resolvers + anycast abuse | ~300 Gbps [LIT] | P3 — amplification era opens |
| 2014-15 | NTP monlist, SSDP, CHARGEN, LDAP, RPC | UDP reflection | NTP ~556x [LIT] | P2 collapses into P3 |
| 2016-10-21 | Dyn | Mirai IoT botnet vs DNS provider | ~100k+ devices; outage across Twitter/Spotify/Netflix/Reddit [LIT] | P1 — single-DNS dependency |
| 2018-02-28 | GitHub | memcached reflection | 1.35 Tbps [LIT] | P3 — misconfigured memcached UDP |
| 2018-02-28 | unnamed (Arbor/NETSCOUT) | memcached | 1.7 Tbps claimed [LIT] | same week |
| 2020-02 | AWS Shield report | UDP reflection, CLDAP-class | 2.3 Tbps [LIT] | P3 ceiling rise |
| 2021-11 | Azure (Europe) | UDP | 2.4 Tbps [LIT]; Azure 3.47 Tbps Jan 2022 [LIT] | P3 |
| 2023-08 | Google / Cloudflare | HTTP/2 Rapid Reset (CVE-2023-44487) | Google 398 M rps, Cloudflare 201 M rps [LIT] | P3 — L7 request-rate era |
| 2024-10 | Cloudflare | UDP, ~13,000 IoT, Mirai-variant | 5.6 Tbps [LIT] | P3 |
| 2025-09 | Cloudflare | Aisuru botnet, UDP | 22.2 Tbps / 10.6 Bpps [LIT] | P3 |

Read by phase, not peak: peak inflates ~10x per era while defense that actually held is almost never more capacity. [DERIVED]

### 2.4 What worked / failed, by phase

**P2 — failed:** IoT patching. Mirai source Oct 2016 [LIT]; Aisuru 2025 records on same default-cred mechanism [LIT]. Nine years, no structural fix. [DERIVED]

**P2 — partially worked:** booter takedowns + payment-rail pressure. Europol/US actions produce visible dips and immediate reconstitution. [LIT] Suppression, not removal. [DERIVED]

**P3 — decisively worked:** memcached. Late Feb-early Mar 2018 removal of UDP exposure collapsed a class of 1 Tbps+ vectors within days. [LIT] Why: small patchable server population with clear owner, unlike consumer IoT. [DERIVED]

**P3 — worked:** HTTP/2 Rapid Reset. Disclosure + near-simultaneous vendor mitigations, Aug 2023 [LIT]. Again patchable population. [DERIVED]

**P3 — failed:** BCP38 / ingress filtering. Spoofing-dependent reflection still pays after ~25 years advocacy. [LIT] Highest-leverage unfixed item in whole chain. [OPINION]

**P4/P5 — worked:** anycast + scrubbing + BGP Flowspec. DNS roots survived 2002 on anycast and over-provisioning alone [LIT] — no scrubbing. [DERIVED]

**P5 — failed:** single-provider concentration. Dyn failure was *provider* failure, not victim under-provisioning; mitigation assuming scrubbing provider up must answer "and if it is the target?" [DERIVED]

**P6 — weakly worked:** extortion non-payment paired with real reporting. Armada Collective-style letters (2015-17) [LIT] worked on reputation from prior real attack; coercive asset is credulity, not capacity. [OPINION]

### 2.5 Where the frame breaks

1. **Merged P2/P3.** Open UDP reflector makes acquisition free and instantaneous; no procurement to detect. [DERIVED]
2. **Linear sequencing false at L7.** Rapid Reset needed no Mirai-scale botnet — only request concurrency, commodity. [DERIVED] Acquisition-phase detection misses L7 entirely. [OPINION]
3. **P0 invisible.** No technical observable separates extortion from distraction from status. "Detect early in chain" silently means "P1 at best". [DERIVED]
4. **Volumetric bias.** Phase-centric curricula bias to P3/P4 big numbers while majority of *counted* incidents are small, short, application-layer. [LIT] [DERIVED]

Section 3 pivots to *cost asymmetry*: why P5 sustain is cheap for attacker, expensive for defender — that asymmetry, not peak bandwidth, is the weapon. [DERIVED]

→ skipped: added attributions/citations beyond supplied answer; add when source list available.

### 3 | detection & blind spots

Merged from one source (particle). De-duped: anycast, encryption, time-scale, metric conflation moved out of per-detector rows into §3.2 only. No content invented.

---

## 3. Detection approaches, blind spots, evaded variants

Tags: `[LIT]` documented in RFCs/papers/vendor docs; `[DERIVED]` chained inference from cited facts; `[OPINION]` judgment.

### 3.0 Placement rule (read before catalog)

- Sensor must sit above the layer that saturates. Victim-side box saturates with the link: at line-rate it observes only residue. "Detect at origin" fails exactly for the class it is meant to catch. `[DERIVED]`
- Three placement classes, each blind to the others' view: edge/CPE (XDP/eBPF counters, per-CPU), transit/upstream (flow export, BGP, IXP telemetry), origin/app (session state, L7 semantics). `[DERIVED]`
- Reflection/amplification must be detected on reflector **egress**, not victim ingress. `[DERIVED]`

### 3.1 Approach catalog

**D1 Volumetric threshold (bps/pps, per-interface, per-destination)**
- Mech: EWMA baseline delta on interface counters; top-N talkers from flow export. `[LIT]`
- Blind: baseline drift (product launch, patch day, backup window); short bursts hidden by averaging window. `[DERIVED]`
- Evade: low-and-slow; pulse-and-wave with period below the EWMA window; carpet bombing across /24 so no single destination trips. `[DERIVED]`

**D2 Flow telemetry (NetFlow v9/IPFIX/sFlow, commonly 1:1000)**
- Blind: 1:1000 sampling misses slowloris and sparse-per-source floods; estimator variance widens at low counts; export+collector delay (30–60 s) rules out sub-minute response; no payload. `[LIT]` sampling limitation; `[DERIVED]` latency consequence.

**D3 Signature / BPF payload match**
- Mech: match amplification response patterns (DNS `ANY`, NTP `monlist`, memcached, CLDAP, WS-Discovery), malformed TCP flag combos. `[LIT]`
- Blind: no signature exists for exhaustion attacks — valid-handshake floods and L7 floods carry no bad byte. Signature set needs maintenance per new amplification vector. `[DERIVED]`
- Evade: mutate payload; use protocol-conformant responses (open resolver answering a legitimate-looking query); rotate reflector protocol. `[DERIVED]`

**D4 Protocol-state / stack anomaly (SYN backlog, half-open count, conntrack occupancy, incomplete-TLS ratio)**
- Blind: requires victim-stack visibility; full-handshake bots leave zero state anomaly; conntrack flood can take the sensor down before it alarms. `[DERIVED]`
- Evade: complete handshake then idle (slowloris, RUDY class) `[LIT]`; reset before timeout to keep table churn under threshold. `[DERIVED]`

**D5 Per-source rate limit / top-talker**
- Blind: NAT/CGNAT aggregation punishes innocent co-tenants; spoofed sources break attribution entirely. `[DERIVED]`
- Evade: distributed botnet keeps per-source rate below limit; source spoofing; IPv6 /64 rotation (one host holds effectively unbounded addresses) `[LIT]`; residential-proxy pool with real, unspoofed IPs. `[DERIVED]`

**D6 L7 / application-layer (per-session rate, UA+header anomaly, JS/PoW challenge, cache-miss ratio at CDN)**
- Mech: cache-miss rate is the correct signal for cache-busting floods — request rate looks normal while origin load explodes. `[DERIVED]`
- Blind: real-browser mimicry; challenge farms solve PoW/JS at cost; API clients generate false positives with no browser telemetry. `[DERIVED]`
- Evade: cache-busting random query string; session warming (get valid cookie first); pace under per-IP limit while rotating IPs; HTTP/2 multiplexing hides per-connection request rate; DoH/ECH hides SNI and DNS. `[DERIVED]`

**D7 Statistical / entropy / cardinality**
- Blind: entropy is not directional — uniform-random spoofing raises source-IP entropy, but a botnet matching the legit distribution does not. Threshold tuning is dataset-specific and does not transfer. `[DERIVED]`
- Evade: match legitimate feature distribution; pad entropy by mixing benign-looking traffic. `[DERIVED]`
- Dataplane hazard: unbounded key cardinality in an eBPF map is a cardinality bomb — attacker randomizes key space, evicts legitimate entries, degrading detection **and** mitigation path simultaneously. Bound the table; use per-CPU counters plus heavy-hitter sketch (space-saving / count-min). `[DERIVED]`

**D8 Darknet / backscatter**
- Mech: traffic to unused prefix = scanning + backscatter; infer spoofed floods without victim cooperation. `[LIT]` (CAIDA backscatter line of work)
- Blind: blind to non-spoofed floods, to filtered/rate-limited replies, and to attacks aimed only at live IPs; needs large dark prefix. `[LIT]`
- Evade: use real botnet IPs (no spoofing) — backscatter vanishes. `[DERIVED]`

**D9 Control-plane / upstream (BGP anomaly, IXP telemetry, threat feed, RTBH trigger counts)**
- Blind: visibility only where peered; private interconnect and encrypted transit hide the volume; thresholds are upstream-owned, not yours. `[DERIVED]`
- Evade: confine attack to one PoP/region; path selection; withdrawal churn to mask signal. `[OPINION]`

**D10 Fingerprint / behavioral (JA3/JA4, TLS extension order, HTTP/2 SETTINGS, JS+mouse telemetry)**
- Blind: uTLS and real browser automation defeat JA3 ordering; absent entirely for non-browser API traffic. `[LIT]` uTLS; `[DERIVED]` API gap.
- Evade: replay a real stack fingerprint; randomize per-request to break clustering. `[DERIVED]`

**D11 ML / unsupervised clustering**
- Blind: base-rate fallacy dominates. At attack prevalence 1e-6 and FPR 1e-3, expect roughly 1000 false alarms per true one at the alarm gate. `[DERIVED]` (arithmetic: 1e-3 / 1e-6 ≈ 1e3)
- Blind: concept drift; training-feed poisoning via slow probe traffic; unexplainable alarm blocks the mitigation decision; inference latency in the dataplane. `[DERIVED]`
- Evade: distribution shift and mimicry; probe slowly to poison baseline before the real run. `[DERIVED]`

### 3.2 Cross-cutting blind spots

- Encryption + encapsulation: ECH/DoH/DoT/QUIC/IPsec/GRE remove L7 and often L4 signal. `[DERIVED]`
- Anycast scatter: per-PoP thresholds never fire while the aggregate is fatal. `[DERIVED]`
- Time-scale mismatch: 10 s scrape interval cannot resolve a 1 s burst that already forces retransmit timeouts. `[DERIVED]`
- Metric conflation: bps threshold misses small-packet floods whose damage is pps/CPU, not bandwidth. `[DERIVED]`
- No "who caused it" correlation: your own retry storm, thundering-herd after deploy, or SDK retry amplification is indistinguishable from an L7 flood at the origin sensor. Without causality correlation you chase bots while your own clients are the flood. `[DERIVED]`
- Distributed correlation: clock skew across sensors breaks the join window; NTP-bounded skew must be smaller than the correlation window or the join silently misses. `[DERIVED]`
- Closed-loop amplification: every blind spot above becomes an incident only when detection is wired to mitigation — one false alarm becomes dropped legitimate traffic. `[DERIVED]`

### 3.3 Detector acceptance criteria (minimum before calling it "detection")

- Report MTTD as a distribution, not a mean. `[OPINION]`
- Report FPR at the operating point plus PR curve at the **true** base rate, not the balanced test set. `[DERIVED]`
- Adversarial validation: replay the evaded variants in §3.1, not only public pcaps — public DDoS datasets are saturated and models overfit them. `[OPINION]`
- Cost asymmetry: missed-attack cost vs false-alarm mitigation cost, stated explicitly. `[OPINION]`

Coverage matrix:

| Approach | Volumetric | Proto exhaustion | L7 | Reflection | Low-and-slow |
|---|---|---|---|---|---|
| D1 threshold | good | weak | none | weak | none |
| D2 flow | good | weak | none | good | none |
| D3 signature | weak | none | none | good | none |
| D4 stack state | none | good | none | none | weak |
| D5 per-source | weak | weak | weak | none (spoof) | none |
| D6 L7 | none | none | good | none | weak |
| D7 entropy | weak | weak | weak | weak | none |
| D8 darknet | weak | none | none | good (spoofed only) | none |
| D10 fingerprint | none | none | good | none | weak |

Skipped: per-approach tuning guidance, dataset citations. Add when module 2 (baselines & thresholds) written.

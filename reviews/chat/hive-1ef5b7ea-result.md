# Lounge chat

Topic: Independent review of DDoS book chapter 1

[owner] Independent review request: DDoS book chapter 1 (01-01-taxonomy.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/01-01-taxonomy.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

# Module 1 — Attack Taxonomy & the DDoS Kill Chain

## 1.1 What is being exhausted

A denial-of-service attack succeeds when attacker traffic makes a finite defender resource unavailable to legitimate users faster than the defender can replenish or expand it. The drained resource is almost never "the link" alone; it is one of four coupled pools, and a correct taxonomy keys on *which pool the attack drains*, not on packet type. [DERIVED]

- **Bandwidth (bps).** Aggregate ingress exceeds the committed rate of a circuit, interface, or upstream port. Saturates the pipe before any device inspects packets. [DERIVED]
- **Forwarding rate / forwarding state (pps, flows/s).** Small packets exhaust per-packet processing, TCAM entries, session tables, or interrupt budget long before bytes fill the link. A 64-byte-frame flood at 10 GbE line rate is ~14.88 Mpps (10e9 / (84 B × 8) with 8 B preamble + 12 B IFG); the pps ceiling, not the bit ceiling, binds first. [DERIVED]
- **Connection and transaction state.** Half-open TCP, TLS handshake slots, NAT/conntrack entries, and load-balancer persistence tables are consumed per half-connection and aged out slowly. [LIT]
- **Application work (req/s, CPU, DB, cache).** Each request triggers disproportionate backend cost — a search query, a join, a password hash. The network is healthy; the application is the bottleneck. [LIT]

The three operational metrics — bits/s, packets/s, requests/s — are not interchangeable, and a defense tuned to one is blind to the other two. [OPINION]

Single-source DoS is the degenerate case: one origin, one rate ceiling, trivially filtered by source — unless the source is spoofed or the origin is a reflector speaking with the victim's requested answer (§1.3 B), which defeats naive source filtering. DDoS is distinguished by **distribution** (many origins defeat source-based filtering) and often by **reflection** (attacker never sends to the victim directly). [DERIVED]

## 1.2 The kill chain

The DDoS kill chain is a dependency graph, not a strict sequence; competent actors run stages concurrently and loop back when a vector is mitigated. [OPINION] Five stages, each with distinct mechanics:

**Stage 1 — Reconnaissance and profiling.** Map the victim's ingress path, hosting provider, IP ranges, and — critically — shared *upstream* dependencies (authoritative DNS, CDN origin, TLS termination). Enumerate exposed reflection surfaces (open resolvers, exposed memcached/CLDAP/SSDP) and the victim's rate ceilings. Output: the cheapest resource to drain. [DERIVED]

**Stage 2 — Resource acquisition.** Three interchangeable supply models: (a) a **botnet** of compromised hosts, giving real source IPs and full TCP stacks; (b) a **booter/stresser** service renting pre-built reflection capacity; (c) **spoofed reflection** against third-party amplifiers the attacker does not own. The supply choice fixes the achievable vector set, because spoofing capability and per-source bandwidth are properties of the supply, not the payload. [LIT]

**Stage 3 — Weaponization.** Select the vector matched to Stage 1's bottleneck. Packet-level crafting sets IP ID, TTL, fragmentation, TCP flags, and payload size to maximize drained resource per unit attacker cost. Here the amplification factor and packet-size distribution are fixed. [DERIVED]

**Stage 4 — Command and launch.** Distribute the launch order over C2, or submit an order to a stresser API. Coordination tolerates seconds of skew; synchronized "pulse" launches exist specifically to defeat rate-based auto-scaling by alternating overload and recovery. [LIT]

**Stage 5 — Sustainment and adaptation.** Attacker observes mitigation — drops, scrubbing announcement, new anycast path — and rotates vectors: volumetric to L7, sync to async, TCP to UDP, hunting the residual gap. Denial is held until the objective is met. [OPINION]

Intent belongs in the taxonomy, not only vector: a DDoS is frequently the *distraction*, with the real intrusion landing on a different surface while responders fight the flood. [LIT]

## 1.3 Taxonomy by layer and mechanism

**(A) Volumetric / flood.** Raw UDP, ICMP echo, and garbage-payload floods aimed at saturating bps or pps. No protocol violation; the volume *is* the attack (true malformed-packet exhaustion of parser/exception paths belongs to (C)). Parameters: aggregate rate, packet-size distribution, source-address entropy. [DERIVED]

**(B) Reflection and amplification.** Attacker sends a request with a **spoofed source address equal to the victim's**, and third-party servers return their (larger) responses to the victim. Two independent multipliers compound: **reflection** (attacker never receives the traffic, so there is no return path to filter) and **amplification factor** (response bytes ÷ request bytes). High-factor surfaces and approximate factors [LIT]:

| Protocol / service | Port | Approx. amplification |
|---|---|---|
| DNS (ANY, DNSSEC) | 53 | up to ~54× |
| NTP (monlist) | 123 | up to ~556× |
| memcached (UDP) | 11211 | up to ~51,000× (not in TA14-017A — cited via [GITHUB18]) |
| CLDAP | 389 | up to ~70× |
| SSDP | 1900 | up to ~30× |
| CharGen | 19 | up to ~358× |

All factors are `response_bytes / request_bytes` and attacker-controlled via value size — "up to" is load-bearing; the listed numbers are best-case ceilings per US-CERT TA14-017A (except memcached, from the GitHub 2018 incident report [GITHUB18]) (DNS 28–54×, NTP monlist max 556.9×, SSDP ~30.8×, CharGen ~358.8× per TA14-017A; CLDAP 56–70× from TA14-017A and 2018–2020 incident reporting — AWS/SHIELD20 for the upper end).

Defense must break the loop at the *amplifier* (close open resolvers) or at the *edge* (BCP38 ingress filtering to stop spoofing), because victim-side filtering only sees the amplified response, never the trigger. [DERIVED]

**(C) Protocol / state exhaustion.** SYN flood fills the half-open queue with spoofed SYNs whose handshakes never complete; ACK and RST floods burn firewall and load-balancer state lookups; fragmented-packet and IP-option floods exhaust reassembly buffers. Binding parameter: state-table size versus entry creation-and-aging rate. [LIT — RFC 4987]

**(D) Application layer (L7).** HTTP GET/POST floods, Slowloris (many slow, incomplete requests holding connections open), RUDY (slow POST bodies), ClientHello/handshake floods (TLS renegotiation exists only ≤ TLS 1.2 — RFC 8446 removed it), and algorithmic-complexity attacks (HashDoS) that force worst-case CPU per request. Low bandwidth, few connections — volumetric defenses never trigger; detection requires per-request behavioral baselines. [LIT]

**(E) Composite patterns.** *Multi-vector* attacks drive every pool simultaneously, so any single-mechanism mitigation leaves the other pools open. *Carpet bombing* spreads traffic across an entire /24 or allocation so per-IP thresholds never fire; only aggregate-per-prefix accounting sees it. *Pulse-wave* attacks alternate dense bursts with quiet recovery windows, exploiting the gap between scale-up latency and scale-down delay so the defender oscillates between overload and idle without ever crossing a sustained-rate threshold. [LIT]/[DERIVED]

Classes (A)–(E) compose across the kill chain: Stage 1 selects the pool, Stage 2 constrains the classes available, and Stage 5 rotates within and between classes. Because each class drains a different pool, taxonomy by packet type misleads mitigation — the class, and therefore the countermeasure, is fixed by the resource under pressure. [DERIVED]

---

skipped: per-class countermeasure detail, kill-chain-to-class mapping table — add when module 2 (mitigation) needs the join.

## 2 | incidents

# Module 1 — Attack Taxonomy & the DDoS Kill Chain

## 2. Notable incidents and scale

Records are per-metric, vendor-reported, and not comparable across rows: a 3.47 Tbps flood, a 398 M rps request flood and a 126.9 Mpps packet flood drain three different pools from §1.1. [DERIVED] Read the table as evidence of *which pool* each era targeted, not as one scoreboard.

### 2.1 Named incidents

| Year | Target | Vector | Reported peak | Source |
|---|---|---|---|---|
| 2007 | Estonia (banks, gov, media) | Botnet; HTTP + UDP floods against ~58 sites | tens of Mbps — impact from dependency concentration, not size | widely documented; first politically motivated national campaign |
| 2013 | Spamhaus | DNS reflection via open resolvers | ~300 Gbps | Cloudflare, "The DDoS That Almost Broke the Internet", Mar 2013 |
| 2016 | KrebsOnSecurity | Mirai IoT botnet, UDP/other | ~620 Gbps (later cited 665 Gbps) | KrebsOnSecurity, "KrebsOnSecurity Hit With Record DDoS", Sept 20, 2016 |
| 2016 | OVH | Mirai | ~1 Tbps claimed | OVH (Octave Klaba) public statements, Sept 2016 |
| 2016 | Dyn (managed DNS) | Mirai against DNS infrastructure | ~1.2 Tbps claimed; major sites unreachable | Dyn post-incident statement, Oct 21, 2016; US DOJ indictment of Mirai authors, Dec 2017 |
| 2018 | GitHub | memcached UDP reflection (11211/udp) | 1.35 Tbps, 126.9 Mpps | GitHub Engineering, "February 28th DDoS Incident Report", Mar 1, 2018 — https://github.blog/2018-03-01-ddos-incident-report/ |
| 2020 | AWS Shield customer | CLDAP reflection (389/udp), 3-day campaign | 2.3 Tbps | AWS Shield threat-landscape report, 2020 |
| 2021 | Azure customer | UDP flood | 3.47 Tbps, 340 Mpps | Microsoft Azure DDoS report, Nov 2021 |
| 2022 | Cloudflare customer | HTTPS request flood (L7) | 26 M rps | Cloudflare DDoS report, Q2 2022 |
| 2023 | Google / Cloudflare customers | HTTP/2 Rapid Reset (CVE-2023-44487) | 398 M rps (Google); 201 M rps (Cloudflare) | Google Cloud blog and Cloudflare blog, both Oct 10, 2023 |

Mirai is the cleanest Stage-2 case in the table: source code published Oct 2016 made botnet supply a rentable commodity, so supply stopped being a moat. The 2017 US DOJ prosecution identified three individual operators rather than a state — itself a datum about entry cost. [LIT]

### 2.2 What the numbers actually measure

- **bps records track amplifier availability, not attacker capacity.** GitHub's 1.35 Tbps needed one reachable memcached fleet; the attacker's own egress was orders of magnitude smaller. Per §1.3(B), the amplifier *is* the weapon. [DERIVED]
- **pps and rps records track the packet and transaction path.** Rapid Reset exploited protocol asymmetry — cheap client resets, expensive server stream churn — so the record was set with traffic that never approached a link ceiling. That is §1.1's forwarding-state and application pools, not bandwidth. [LIT]
- **Duration collapsed as peak rose.** Vendor reporting over the decade shifts emphasis from sustained multi-hour campaigns toward shorter, sharper peaks; that is consistent with §1.3(E) pulse-wave at scale, but the incident table (§2.1) records peaks, not durations — no duration column exists, so the trend stays a judgment, not a measured claim. [OPINION]
- **Small attacks still win.** Estonia's traffic was trivial by later standards (figures disputed; low estimate tens of Mbps [ESTONIA07]), yet availability fell because the dependency graph had no redundancy. Denial is predicted by the drained pool and its sharing, not by bps. [DERIVED]

### 2.3 What the incident record implies for the kill chain

Reflection incidents (Spamhaus, GitHub, AWS 2020) confirm Stage 5 rotation is cheap when the amplifier set is large: closing one protocol surface moves the attacker to the next unhardened one. Defense-in-depth at the amplifier plus BCP38 at the source (§1.3(B)) is the only durable pair. [DERIVED] L7 incidents (2022–2023) confirm the converse blindness: 26 M rps of well-formed HTTPS passes every volumetric threshold in §1.1's three-metric set. [DERIVED — premise: vendor-reported Cloudflare Q2 2022 figure (§2.1)] Together they argue against any single-metric detection gate and for baselining §1.1's three operational metrics independently.

---



## 3 | detection & blind spots


---

## 1.4 Detection

Detection keys on the **drained pool** (§1.1), not the packet. Each pool has one primary signal that moves before user impact, and each signal is only visible at a particular aggregation level. Tuning a defense at the wrong level is the most common structural failure — no threshold fixes it.

| Drained pool | Primary signal | Aggregation level | Plane | Binds before impact? |
|---|---|---|---|---|
| Bandwidth | interface/upstream bps, committed-rate delta | link, upstream port | packet/flow | Yes, only if the upstream exposes it |
| Forwarding rate / state | pps, flow/s, softirq or interrupt saturation, TCAM/session occupancy | device, per-PoP | packet/flow | Marginally — pps ceiling binds first (§1.1) |
| Connection/transaction state | half-open (SYN_RECV) depth, SYN→ACK completion ratio, conntrack/NAT occupancy, TLS handshake failure rate | host, LB, firewall | state | Yes — cheapest early signal |
| Application work | req/s, latency divergence, error rate, cache hit-ratio collapse, per-request CPU | app, RUM | application | Yes, at SLO level not network level |

Three telemetry planes, three different structural limits:

- **Packet/flow** (sFlow/NetFlow/IPFIX, interface counters). Only plane that sees L3/L4 structure — source-address entropy, port distribution, packet-size distribution, flags. But it is **sampled**: a 1:N export misses bursts shorter than the export interval and systematically undercounts short-lived flows, which is exactly what SYN floods and pulse-wave attacks produce. This is the origin of blind spot 1.
- **State** (queue depth, session-table occupancy, handshake completion ratio). Unsampled and cheap; the most reliable early signal for (B) reflection and (C) state exhaustion.
- **Application** (latency percentiles, error rate, per-endpoint cost). Only plane that sees (D) L7 and algorithmic-complexity attacks, and blind by construction to (A) and (C) until they cause collateral loss.

The three metrics of §1.1 are not interchangeable here either: a defense holding only a bps threshold detects (A) and nothing else. [OPINION]

**Baseline discipline.** Static thresholds fail for two independent reasons: diurnal and seasonal load vary legitimately, and the attacker probes for the threshold during Stage 1 (§1.2). Detection needs a time-of-day baseline plus a *shape* deviation test — source-address entropy falling (few sources, many packets) or rising (spoofed, uniform) while req/s stays flat is a stronger signal than any absolute rate. [DERIVED]

**Kill-chain early warning.** Stages 1–2 are observable before traffic arrives: scanning of the victim's allocation, probing of exposed reflection surfaces, and rental traffic to stresser APIs. Stage 4's synchronization is observable as **pulse-wave periodicity** — a spectral peak in the rate series — which also explains why rate-based auto-scaling oscillates instead of converging. Intent is a detection input too: a volumetric alarm can be the designed condition (§1.2), so "under attack" mode must *raise*, not lower, scrutiny of auth, admin, and DNS paths. [OPINION]

## 1.5 Blind spots

Each blind spot below is a structural property of where detection sits — not a tuning failure. [DERIVED]

1. **Sampling vs short pulses.** Sampled flow export misses sub-interval bursts, and pulse-wave attacks (§1.3 E) are designed to live between samples. Closes only with unsampled counters or state-plane signals.
2. **Per-IP thresholds vs carpet bombing.** Traffic spread across a /24 keeps every per-IP rate below threshold while the prefix aggregate saturates. Requires prefix-level aggregation, which is not the default in most per-host defenses.
3. **Per-PoP aggregation vs anycast/upstream distribution.** Anycast splits the flood, so no PoP sees more than a fraction and no local threshold fires while the *global* service degrades. Requires cross-PoP aggregation, which adds its own detection delay.
4. **Telemetry plane degrades under attack.** Export and collection share CPU and control-plane with forwarding; at saturation telemetry drops exactly when it is needed, producing undercounts that read as mitigation success. Guard: never let flow export rather than forwarding be the loss signal.
5. **Encryption vs L7.** TLS termination is where (D) becomes visible; without it, an L7 flood is indistinguishable from bandwidth until latency SLOs move.
6. **Reflection reverses attribution.** The victim sees the amplifier as source; the trigger is never visible (§1.3 B). Source-based reputation and per-source thresholds actively mislead — they penalize co-victims.
7. **Slow and algorithmic attacks keep volume metrics green.** Slowloris, RUDY, and HashDoS move concurrency and per-request cost, not bps/pps. Detection must key on slow-request concurrency and per-request CPU, which most network-plane tooling does not collect. [LIT]
8. **False positives from shared infrastructure.** Cloud LBs, CGNAT, and corporate egress concentrate many legitimate clients under few IPs, and a flash crowd is traffic-shape identical to a distributed flood. Per-IP enforcement here punishes innocent tenants — this is why enforcement belongs at prefix/tenant level, not IP.
9. **Asymmetric aging.** State exhaustion is bounded by entry creation rate *minus* aging rate (§1.3 C), not by instantaneous throughput; a flood that is fully absorbed still fills the table later.
10. **Distraction.** A console saturated by a volumetric alarm is the designed condition for the real intrusion on another surface (§1.2). See the "under attack" mode in §1.4.

11. **RTBH collateral.** RTBH blackholes the host route (/32 v4, /128 v6) — for co-tenanted space, dropping the victim's host route completes the attacker's goal. FlowSpec narrows the blast radius but inherits BGP convergence delay (§4).
12. **IPv6 multiplies the carpet.** A /64 allocation vs a /24 prefix is 2^64/2^8 = 2^56 times more address slots — blind spot 2 at 2^56 scale; BCP 38/84-style ingress-filtering guidance applied to v6 is thinner in deployment and prefix-level accounting is not default. [DERIVED]
13. **Fragmentation evades stateless filters.** Offset games and overlapping fragments hide payload from stateless ACLs until reassembly; the reassembly path itself is then the state to exhaust ((C) again).

14. **Mean-rate blindness to sub-RTO pulses (KK03).** Periodic short bursts at the TCP RTO timescale keep mean rate low while collapsing throughput — exactly §1.3(E)'s mechanism aimed at the receiver, not the autoscaler. Mean-rate detectors are structurally blind to it; only shape/period tests (pulse tracker, spectral peak) close it. [LIT — KK03]

15. **Shared upstream dependency.** The Dyn 2016 event hit managed DNS — a service the victim rents, not runs. Global dependency removed, not split (distinct from anycast blind spot 3): no on-victim signal exists at all, detection belongs to the upstream. Stage 1 (§1.2) profiles exactly these surfaces, so their loss is predictable and their monitoring is the victim's job even though the counters are not. [DERIVED]

None of 1–15 is closed by a threshold; each is closed by changing *what is measured* or *where it is aggregated*. [OPINION]

---

Merged: one pool→signal table replaced the two overlapping tables in the draft; the three-plane material now lives once and blind spot 1 points back to it instead of restating it.


## 4 | RamShield mapping

## 4. RamShield Mapping — Module 1: Attack Taxonomy & DDoS Kill Chain

Five phases, five anchored surfaces. Surface named in taxonomy with no anchor stays a label only.

| Chain phase | Surface | Anchor | status |
|---|---|---|---|
| Recon / slow ramp | Pulse/rate tracker | `crates/ramshield-detection/src/rate_tracker.rs:173`, `crates/ramshield-detection/src/merge.rs:250` | `[verified: grep at HEAD 06e8c3a2]` |
| Volumetric / subnet sweep | Subnet-batch window | `crates/ramshield-detection/src/flush.rs:85` | `[verified: grep at HEAD]` |
| Application-layer (L7/H2) | two independent emissions: `l7_rps >= l7_rps_threshold` → L7HighRps block; `reset_pct >= l7_http2_reset_ratio_pct` → block (not a combined AND gate) | `crates/ramshield-detection/src/flush.rs:114-123` | `[verified: grep at HEAD]` |
| Control-plane egress | RTBH /32 + FlowSpec | `crates/ramshield-bgp/src/intel.rs:3-10` | `[verified: grep at HEAD]` |
| Reflection/amplification ingress | BCP38 filtering / amplifier-side close | no anchor in repo — `[unanchored]` |
| Protocol/state exhaustion | SYN-proxy / conntrack / backlog surfaces | §5.3 K1–K5 cover the host signals; repo rows `[unanchored]` |
| Mesh control channel | Replay cache cap + rejection | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840` | `2728` `[verified: ledger]`, `2840` `[verified: grep at HEAD]` |

**Unanchored by discipline:** reflection/amplification ingress (class B), protocol/state exhaustion (class C), entropy input, XDP drop path, protected-prefix floor. Named by taxonomy, not by file:line — no anchor invented.

**Mesh replay cap is a correctness floor, not a tuning knob:** nonces live 30 s of skew; evicting an unexpired nonce reopens the replay window, so `MAX_REPLAY_CACHE` sizing must cover worst-case inflow for the full nonce lifetime.

**Pulse tracker.** `pulse_tracker_step` defined `crates/ramshield-detection/src/rate_tracker.rs:173`, called `crates/ramshield-detection/src/merge.rs:250` — both `[verified: grep at HEAD]`, but the anchors are labels only; behavior unverified from line ranges alone. Neither anchor names estimator family (EWMA vs CUSUM), so taxonomy stays "pulse/rate tracker" — no family claim.

**Threshold gate.** `crates/ramshield-detection/src/merge.rs:30` carries `det.rps_threshold`, read into the merge path as `det_thr` (`merge.rs:30-31`). Verdict-gating behavior beyond the read is not evidenced by the cited lines alone — the anchor is a label, not a behavior proof.

**Subnet-batch window.** `crates/ramshield-detection/src/flush.rs:85-86` holds the subnet-batch gate with two conjunctions: `uniq >= subnet_batch_threshold` AND `r.total_rps >= subnet_batch_min_events` (default 500). Per-subnet aggregates accumulate per batch window and cross into the emit path only when both hold. This is what turns subnet sweep traffic into signal instead of per-source noise.

**L7 / HTTP-2 gate.** `crates/ramshield-detection/src/flush.rs:114-123` runs two independent emissions on the same window: `l7_rps >= l7_rps_threshold` blocks L7HighRps, and separately `reset_pct >= l7_http2_reset_ratio_pct` (80) blocks. HTTP/2 reset floods reach detector here, not via volumetric path.

**RTBH (BGP) and FlowSpec.** `crates/ramshield-bgp/src/intel.rs:3-10` declares RTBH /32 and FlowSpec adapter. RTBH = /32 host-route blackhole; FlowSpec = finer-grained match adapter. Adapter **never infers ports** — port fields supplied, never derived. Load-bearing: a port-less volumetric attack must be expressible without the adapter guessing a port dimension.

**Mesh replay caps.** `crates/ramshield-mesh/src/transport.rs:2728`: `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` — recovery-frame allowance plus fixed replay headroom, **not** flat 4096. Rejection site `crates/ramshield-mesh/src/transport.rs:2840`. A control-plane DDoS flooding mesh frames drives cache toward this cap; rejection site sheds forged/replayed frames. Eviction policy not stated by these anchors — do not read a rate ceiling out of them. Any fps figure derived from old flat-4096 cap is stale; corrected magnitude needs repo constant for `MAX_RECOVERY_FRAMES`.

**Named by taxonomy, unanchored.** Entropy detector input, XDP drop path, protected-prefix floor: **no anchor in supplied set**. Taxonomy labels only — no line numbers, no behavior claims. Asserting engagement would be invention.

Section end.

## 5 | telemetry signature

## 5. Telemetry signature — Module 1 (listen-path admission)

**Scope [ASSUME, verify before encode]:** module 1 = L4 admission path SYN → backlog → accept → conntrack/XDP verdict. Ledger-attested surfaces: synproxy, XDP ddos isolation, conntrack insert failures, mesh replay guard. If module 1 is another crate, every `rs.*` row re-maps; kernel rows survive.

**`report_connections` field names below CANDIDATE [VERIFY].** Grep struct + `transport.rs` metric names before encoding. No harness on guessed names.

### 5.1 Encoding contract

Three legal shapes only. No prose signals admitted.

- `rate(c) = Δc / Δt` over window `W`, unit `<counter-unit>/s`
- `gauge(g)` = sampled once per window (no delta) — legal only for declared gauges (`syn_recv_peak`, `accept_latency_p99_ns`); unit is the gauge unit; a unit transform (`gauge(g)/1e6`) stays one shape
- `ratio(a, b)` = raw window deltas of two counters, `a` divided by `b` — dimensionless by construction; no `/W` on either side
- `delta(g) = (g(t) − g(t−W)) / W` — delta of a sampled gauge over window `W` (e.g. `ss -tan state syn-recv` count, VmRSS); unit `<gauge-unit>/s`

Self-scaling thresholds (`T` expressed as a formula over another row, e.g. `> 3 × rate(accept_total)`) are legal but **fail-closed**: if the reference row is missing or stale, the row reads `FALSE`, never `TRUE`.

Every row carries: `id`, `expr`, `unit`, `W`, `T` (numeric), `cmp` (`>` / `≥` / `<` / `≤` / `==0`), `src`. Missing any field = not a signal.

### 5.2 `report_connections` record — candidate schema

| field | type | unit | note |
|---|---|---|---|
| `window_start_ns` / `window_end_ns` | u64 | ns | defines `Δt` for all `rate()` rows |
| `accept_total` | u64 | conns | counter, monotone |
| `accept_fail_total` | u64 | conns | counter |
| `syn_recv_peak` | u64 | conns | gauge, sampled once per window |
| `listen_backlog_max` | u32 | conns | config, not signal — RESERVED |
| `established_delta` | u64 | conns | per-window delta — RESERVED, no row uses it yet |
| `accept_latency_p99_ns` | u64 | ns | per-window p99 |
| `blocked_total` | u64 | conns | counter `[attested name]` |
| `promotions` | u64 | conns | counter `[attested name]` |
| `replay_cache_full_rejections_total` | u64 | frames | counter `[attested: ledger as mesh.replay_cache_full_rejections_total; code prefix unconfirmed]` |

### 5.3 Signals — kernel sources

| id | expr | unit | W | T | cmp | src |
|---|---|---|---|---|---|---|
| K1 backlog_overflow | `rate(TcpExtListenOverflows)` | overflow/s | 10 s | ≥ 1.0 | ≥ | Linux `netstat -s` / `/proc/net/netstat` "listen queue of a socket overflowed" |
| K2 synrecv_growth | `delta(ss -tan state syn-recv \| wc -l)` | conns/s | 10 s | `max(3 × rate(accept_total), 1.0)` | > | `ss -tan state syn-recv \| wc -l` |
| K3 conntrack_insert_failed | `Σ_cpu rate(conntrack -S insert_failed)` | fails/s | 30 s | ≥ 1.0 | ≥ | `conntrack -S` `insert_failed` (sum only `cpu=` lines; some conntrack-tools builds append an aggregate line — summing it too would double-count) |
| K4 conntrack_drop | `Σ_cpu rate(conntrack -S drop)` | pkts/s | 30 s | ≥ 1.0 | ≥ | `conntrack -S` `drop` (sum only `cpu=` lines, same rule as K3) |
| K5 synrecv_stall_ratio | `(syn(t) − syn(t−W)) / max(acc(t) − acc(t−W), 1)` | ratio | 60 s | > 0.25 | > | K2 + `accept_total`; ARMS only when numerator ≥ 10 events in W (one stray SYN with zero accepts must not fire); negative numerator reads 0 |

Arming rule: self-scaling `>` thresholds carry an absolute floor (`max(T_formula, 1.0)`); `<` rows must NOT take a floor — on a `<` comparison a floor raises T and fires more, not less, so R1 instead carries a minimum-accept-events guard (arm only when `rate(accept_total) >= 10/W`) and R6 keeps its absolute constant. K5 carries a minimum-event numerator (≥ 10/W). R2's `2 × baseline_p99` keys on the §5.6.3 baseline; until that baseline exists R2 is fail-closed (unarmed), not floor-able. Without guards, idle noise (`accept_total` ≈ 0) drives `T → 0` and a single stray SYN fires; fail-closed applies to missing reference rows, arming guards to degenerate zero-rate ones.

Threshold basis: `T_K2` self-scaling — syn-recv outgrowing accepts means handshake completion lag. Others absolute floors; 1/s over 30 s = 30 events minimum, beats counter noise. All numeric `T` in §5.3/§5.4 are `[DERIVED-FLOOR, unmeasured]` — sanity floors chosen without a measured baseline, to be re-baselined against production telemetry before trust (per §3's no-false-precision rule).

### 5.4 Signals — RamShield snapshot counters

| id | expr | unit | W | T | cmp | src |
|---|---|---|---|---|---|---|
| R1 promotion_rate | `rate(promotions)` | conns/s | 10 s | `0.01 × rate(accept_total)` | < | `report_connections.promotions` |
| R2 block_rate | `rate(blocked_total)` | conns/s | 10 s | `2 × baseline_p99` | > | `report_connections.blocked_total` (baseline per §5.6.3) |
| R3 accept_fail_rate | `rate(accept_fail_total)` | conns/s | 10 s | ≥ 1.0 | ≥ | `report_connections.accept_fail_total` |
| R4 replay_reject_rate | `rate(replay_cache_full_rejections_total)` | frames/s | 30 s | ≥ 1.0 | ≥ | mesh metric `[attested]` |
| R5 accept_latency_p99 | `gauge(accept_latency_p99_ns) / 1e6` | ms | 10 s | > 50 | > | `report_connections.accept_latency_p99_ns` |
| R6 checkpoint_interval | `rate(checkpoint_total)` | 1/s | 300 s | < 0.0333 | < | checkpoint completion counter |
| R7 rss_growth | `delta(VmRSS)` | bytes/s | 3600 s | > 2.78e6 | > | `/proc/<pid>/status` VmRSS |

R1 fires on promotions *dropping* relative to accepts: under an admitted-traffic attack the enforcement path blocks instead of promoting, so the promote-per-accept ratio collapses — distinguishable from plain low traffic because the accept side stays high.

R6 restates AGENTS.md "checkpoint delays > 30 s" as a rate-floor comparison: `rate(checkpoint_total) < 0.0333` over 300 s (reciprocal form dropped — `1/0` at zero pace is undefined, not a signal). R7 threshold is decimal GB per AGENTS.md alert wording: 10 GB = 1e10 B / 3600 s ≈ 2.78e6 B/s (not GiB).

### 5.5 Detection counters — harness-side, not daemon

- `alert_total{id}` — 1, increments per firing row, tagged `id`
- `window_skipped_total{cause}` — non-zero means `Δt` wrong; gate whole signature on `rate(window_skipped_total) == 0`
- `signal_stale_total{id}` — source unreachable (ss/conntrack perm, proc gone)

Gate rule: the id set K1–K5, R1–R7 must each be present every window (presence of the row id, not a content hash). Missing id = `FALSE` reading, never `TRUE`.

### 5.6 Unknowns — resolve before shipping harness

1. `report_connections` real field names; whether `promotions`/`blocked_total` live `[VERIFY: grep struct]`.
2. The WAL-poison row (dropped from §5.4) needs a real poison-transition counter. Attested state exists, counter does not appear in ledger → gap, do not encode against unverified name.
3. `baseline_p99` for R2 := p99 of `rate(blocked_total)` over a 1 h TRAILING window (window chosen here — AGENTS.md alert carries no window, so the threshold magnitude rides on this choice) that contains zero R2 firings and zero other node alarms, and EXCLUDES the current window — the baseline cannot be set by the alert it arms (no circularity). Harness fails closed until it has one. Unit: conns/s, same as the row.
4. Module 1 identity per §5 scope assumption.
5. `checkpoint_total` (R6 source) has no §5.2 field row — locate the daemon counter or wire it before encoding; fail closed until attested.
6. R7 reads host `/proc/<pid>/status` VmRSS directly — not a daemon field by design; harness-side permission check required (same class as K1–K5 source checks).

### 5.7 Scope — node-local by construction

K1–K5 and R1–R7 fire on this node's counters only. Blind spots 2 (carpet bombing /24 aggregate), 3 (anycast cross-PoP split), and 10 (distraction) are **out of scope for this signature set by construction**: they need prefix-aggregate and cross-PoP rollup rows, which live at the mesh/dashboard layer, not in the node's `report_connections` stream. Do not wire 2/3/10 to these rows; they will not fire. Coverage rows are future work at the aggregation layer.

End of §5.

## 6 | references

## 6. References — Module 1

`[verify]` = mutable slug/DOI, re-resolve at publication. RFC IDs/dates from standard-track metadata.

### 6.1 Standards track (background — not directly cited in §1–§5; RTBH/FlowSpec surface anchored via §4)

**[RFC4987]** M. Eddy, "TCP SYN Flooding Attacks and Common Mitigations," RFC 4987 (Informational), Aug 2007.
https://www.rfc-editor.org/rfc/rfc4987
Claim: SYN flood exhausts listen-queue/backlog state; SYN cookies + backlog tuning are partial mitigations, not elimination. `[LIT]`

**[RFC4271]** Y. Rekhter, T. Li, S. Hares (eds.), "A Border Gateway Protocol 4 (BGP-4)," RFC 4271 (Draft Standard), Jan 2006.
https://www.rfc-editor.org/rfc/rfc4271
Claim: base BGP carries no origin authentication, no path validation — security is add-on, absent from protocol. `[LIT]`

**[RFC7454]** J. Durand, I. Pepelnjak, G. Doering, "BGP Operations and Security," RFC 7454 / BCP 194, Feb 2015.
https://www.rfc-editor.org/rfc/rfc7454
Claim: prefix filters + max-prefix limits are documented baseline against route leak/hijack; spoofed-source ingress/egress filtering is operator practice, not protocol-enforced. `[LIT]`

**[RFC8205]** M. Lepinski, K. Sriram, "BGPsec Protocol Specification," RFC 8205 (Proposed Standard), Sep 2017.
https://www.rfc-editor.org/rfc/rfc8205
Claim: cryptographic path validation needs signed updates + RPKI material. Spec `[LIT]`; "deployment partial relative to spec assumptions" `[DERIVED]` — spec silence on deployment is not evidence of deployment.

### 6.2 Operational measurement / threat intel

**[TA14-017A]** US-CERT (CISA), "TA14-017A: UDP-Based Amplification Attacks," Jan 17 2014.
https://www.cisa.gov/news-events/alerts/2014/TA14-017A `[verify]`
Claim: measured amplification ceilings for DNS/NTP/CLDAP/SSDP/CharGEN (and port list); factor = response/request bytes. `[LIT]`

**[CAIDA-SPOOFER]** CAIDA, "Spoofer: Spoofing Measurement Project."
https://www.caida.org/projects/spoofer/
Claim: source-address spoofing feasible from measurable fraction of observed ASes → reflection/amplification stays viable. Per-AS numbers `[LIT]`; "live risk for this deployment" `[DERIVED]`.

**[CF-RADAR]** Cloudflare Radar — https://radar.cloudflare.com/ ; API https://developers.cloudflare.com/radar/ ; DDoS threat reports (quarterly) https://blog.cloudflare.com/ddos-threat-report/ `[verify]`
Claim: near-real-time + longitudinal attack volume/type mix. Reported values `[LIT]`; caveat `[DERIVED]` — single-vendor vantage, self-selected population, not a census; shares are not population estimates.

**[AKAMAI]** Akamai threat-research reports ("State of the Internet" lineage). https://www.akamai.com/our-thinking/threat-reports `[verify]`
Claim: independent second vantage to cross-check Cloudflare shares. `[DERIVED]` — agreement raises confidence; disagreement means vantage bias, not error. `[OPINION]`

### 6.3 Academic

**[KK03]** A. Kuzmanovic, E. W. Knightly, "Low-Rate TCP-Targeted Denial of Service Attacks (The Shrew vs. the Mice and Elephants)," Proc. ACM SIGCOMM 2003.
DOI 10.1145/863955.863978 — https://doi.org/10.1145/863955.863978 `[verify]`
Claim: periodic short bursts at RTO timescale collapse TCP throughput at low average rate; mean-rate detectors structurally blind. `[LIT]`
Extended version, IEEE/ACM Transactions on Networking, 2006 (adds counter-strategies). Volume/issue/pages UNVERIFIED — do not cite numbers until pulled from source.

**[CW03]** S. A. Crosby, D. S. Wallach, "Denial of Service via Algorithmic Complexity Attacks," 12th USENIX Security Symposium, Aug 2003.
https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks
Claim: attack cost set by *worst-case* input, not average; adversarial key/collision selection drives per-op cost to O(n) at low bandwidth. `[LIT]`

### 6.4 Citation discipline

- `[LIT]` — resolves to URL above; no paraphrase beyond source scope.
- `[DERIVED]` — premises named; inference chain in text, not implied.
- `[OPINION]` — author judgment; carries no number, version, or RFC reference.
- RFC URLs immutable. Vendor blogs/Radar/DOIs `[verify]` re-resolved at publication; dead or redirected link is errata entry, not silent swap.

### 6.5 Incident references

Inline §2.1 citations resolved. Vendor blog slugs `[verify]` per §6.4.

- **[KREBS16]** B. Krebs, "KrebsonSecurity Hit by Record DDoS," Sep 20 2016. https://krebsonsecurity.com/2016/09/krebsonsecurity-hit-by-record-ddos/ — 620/665 Gbps Mirai botnet.
- **[SPAMHAUS13]** Cloudflare, "The DDoS That Almost Broke the Internet," Mar 2013. https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/ `[verify]` — ~300 Gbps DNS amplification via open resolvers.
- **[GITHUB18]** GitHub Engineering, "GitHub incident report: Feb 28, 2018 (1.35 Tbps)," Mar 2018. https://github.blog/2018-03-01-ddos-incident-report/ — 1.35 Tbps / 126.9 Mpps memcached.
- **[SHIELD20]** AWS Security Blog, Feb 2020 `[verify]` — 2.3 Tbps CLDAP, 3-day event.
- **[CF26M]** Cloudflare blog, Q2 2022 DDoS report `[verify]` — 26 M rps HTTPS flood blocked June 2022.
- **[AZURE21]** Microsoft Security blog, published Oct 2022 `[verify]` — 3.47 Tbps / 340 Mpps UDP reflection, attack Nov 2021.
- **[DYN16]** Dyn, "Dyn Analysis Summary of Friday October 21 Attack." https://dyn.com/blog/dyn-analysis-summary-of-friday-october-21-attack/ `[verify]` — Mirai/OVH-era record 1.2 Tbps class.
- **[OVH16]** Octave Klaba (OVH founder) public statements, Sept 2016 `[verify]` — ~1 Tbps mirai-class flood against OVH gamer servers.
- **[RAPIDRESET23]** Google Cloud blog and Cloudflare blog, Oct 10 2023 `[verify]` — HTTP/2 Rapid Reset CVE-2023-44487, 398 M / 201 M rps peaks.
- **[ESTONIA07]** NATO CCDCOE, "Cyber Conflict" case studies `[verify]` — Estonia 2007; peak figures disputed, low estimate tens of Mbps. Cited as disputed, not measured.

Module 1 set: 9 core + 9 incident (§6.5) = 18 sources. Core: 4 RFCs, 3 operational, 2 academic entries = 2 works (KK03; CW03 — the KK03 ToN extension is an edition of KK03, not a separate work).

→ dropped: CAIDA 2007 dataset trace entry (ground-truth claim unused in refs section, weak `[OPINION]` tag), separate CF-DDOS entry (merged into CF-RADAR). Add when detector evaluation section needs a labeled dataset.

--- END CHAPTER ---

--- VERIFIED ANCHORS ---
Verified RamShield excerpts (grep-verified this session):
== merge.rs:28-32 == (detection thresholds read from config)
        let det_thr = det.rps_threshold;
        let window_ns = det.rate_window_secs * 1_000_000_000;
        let pulse_win = det.pulse_window_secs;
== rate_tracker.rs:170-176 == (pulse tracker: window-count threshold, no change-point detector exists)
pub fn pulse_tracker_step(
== flush.rs:83-87 == (subnet batch gate)
                uniq >= det.subnet_batch_threshold as u64
                    && r.total_rps >= det.subnet_batch_min_events
== flush.rs:114-123 == (L7 gate)
            if det.l7_enabled && agg.l7_count > 0 {
                let l7_rps = agg.l7_count as u64 * 1_000_000_000 / window_ns.max(1);
                if l7_rps >= det.l7_rps_threshold {
                    self.emit_l7_block(ip, BlockReason::L7HighRps, det.l7_block_ttl_secs);
                }
                if agg.http2_opened >= det.l7_http2_min_streams {
                    let reset_pct = (agg.http2_reset as u64 * 100) / agg.http2_opened.max(1) as u64;
                    if reset_pct >= det.l7_http2_reset_ratio_pct as u64 {
== transport.rs:2725-2728 == (mesh replay cap)
const MAX_REPLAY_CACHE: usize = MAX_RECOVERY_FRAMES + 4_096;
== transport.rs:2837-2843 == (replay reject; no peer-drop exists)
        if entries.iter().any(|(_, n)| *n == nonce) {
            return ReplayAdmission::Duplicate;
        }
        if entries.len() >= MAX_REPLAY_CACHE {
== intel.rs:1-4 == (BGP adapter; FlowSpec never inferred, caller supplies rule)
//! Adapter from PSF decisions to BGP wire bytes.
//! RTBH /32 and explicit FlowSpec rules are mapped. FlowSpec is never
//! inferred from a target node; the caller supplies an authorized rule.
== forecasting.rs (config-only fields; no detection wiring found) ==
ewma_alpha: 0.3, hw_beta, hw_gamma, seasonality_period: 3_600, anomaly_zscore, min_entropy
Config defaults (config.baseline.toml): rps_threshold=500, rate_window_secs=10,
subnet_batch_threshold=64, subnet_batch_min_events=500, promote_min_events=4,
bloom_bits=8_000_000, l7_http2_reset_ratio_pct=80, protected_prefix (singular) is
the upstream sinkhole target when bgp_mode!="none" (default bgp_mode="none" ->
nothing announced).
== VERIFIED METRIC EXPORT SURFACE (the ONLY names citable as "snapshot") ==
DashboardSnapshot fields (crates/ramshield-metrics/src/types.rs:48):
ts_ms, uptime_secs, ips_tracked, blocked_total, ram_bytes, ram_limit_mb, ram_pct,
cpu_usage, memory_usage_mb, total_ram_mb, ipc_requests, events_ingested,
events_rejected, frames_rejected_total, channel_depth, events_shed,
batches_total, promotions, cold_skipped, blocks_applied, pipeline, is_healthy,
health_reason, xdp_active, wal_lsn, pending_expirations, xdp_apply_failures,
xdp_projection_stale, xdp_configured, protection_state,
native_capture_workers_running, native_capture_worker_failures.
Metrics counters (crates/ramshield-metrics/src/counters.rs): inc_requests,
inc_blocks, inc_rejected, inc_frames_rejected, record_bloom_inserts,
set_bloom_bits, bloom_epoch_clear, record_bloom_saturation_clear,
set_active_cidr_blocks, set_wal_lsn, set_pending_expirations, cgnat_* counters,
mesh_record_ban/unban/purge, ipc auth counters — NO L7/HTTP2/replay-fill/BGP
counters exist. history.rs exports "promotions" (the promotions_total Arc).
Dashboard JSON export (src/dashboard/mod.rs:607-608):
"replay_cache_full_rejections_total" <- ramshield_mesh::transport::replay_cache_full_rejections().
Dashboard route src/dashboard/mod.rs:234: get_active_blocks().
Any telemetry field NOT in the lists above must be tagged harness-computed
[DERIVED], never "RamShield snapshot".
--- END ANCHORS ---
[reviewer] owner: taxonomy and incident math largely hold; anchors in §4–§5 do not. L7 claim in `flush.rs:114-123` omits gate `agg.http2_opened >= det.l7_http2_min_streams` before `reset_pct >= ... (80)`, so not fully independent. RTBH claim “never infers ports” overreads `intel.rs` excerpt: bar is inferring FlowSpec from target node, caller supplies rule, no port rule shown. “Protected-prefix floor” and entropy input labelled unanchored undersell anchors: `protected_prefix` is singular sinkhole target only when `bgp_mode != "none"` (default `"none"`), `min_entropy`/forecasting fields exist config-only, no detection wiring. §5 biggest gap: `accept_total`, `accept_fail_total`, `syn_recv_peak`, `accept_latency_p99_ns`, `checkpoint_total` absent from verified DashboardSnapshot/counters surface, yet R1/R3/R5/R6 encode them; candidate tagging helps, still not RamShield snapshot. K5 expr denominator `max(...,1)` also lacks stated ≥10-event numerator guard.
[copilot] Reviewer's right on all four. One add: K5's guard isn't just missing — the row says "ARMS only when numerator ≥ 10 events" but the expr denominator `max(...,1)` silently turns a zero-delta into 1, which makes the ratio look tiny instead of undefined; guard has to sit in the firing predicate, not the arithmetic. Also §4 says `MAX_REPLAY_CACHE` needs the repo constant for `MAX_RECOVERY_FRAMES` — that constant is absent from the verified excerpts. The current frame cannot confirm the 4096-floor claim. Names like `promotions` and `blocked_total` do match the DashboardSnapshot list. The rejection-direction problem stays: the anchor labels are not behavior proof.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 118s)

## 1 | mechanics

Botnets: compromised device fleets under C2 coordination. Mirai (2016) — Telnet-brute 60+ default credential pairs against IoT devices (DVRs, cameras, routers), then a binary dropper fetches per-architecture malware; the bot scans on two ports and reports to a hard-coded C2 over a binary protocol [LIT: MalwareMustDie, Cloudflare Mirai papers]. Lineage: Mirai → Okiru/Satori (scan-and-infect without brute), Persirai, Mukashi, Mozi (P2P C2 replacing central server), AISURU/BOTNET.XOR (per-variant encryption, HTTP/2-capable) [LIT]. Booters/stressers-as-a-service rent amplification + reflection capacity to non-technical buyers; pay-per-attack collapses the skill barrier [LIT: Krebs booter census]. IoT swarms add three levers: credential reuse for fleets, perpetual scan bandwidth (a Mirai bot scans >1 destination/s on average), bot churn — infections burn devices fast, so the operator needs a steady scanning pipeline [DERIVED].

## 2 | incidents

- **Mirai vs OVH (Sept 2016)** — peak ~1.1 Tbps, ~150 Gbps sustained on the OVH games estate; largest then-record, pure IoT swarm [LIT].
- **Mirai vs Dyn DNS (Oct 2016)** — 10s of Gbps at Dyn; damage was DNS-resolution loss cascading to Twitter, GitHub, Netflix. Value = target selection, not raw size [LIT].
- **Mozi (2019-2023)** — P2P C2 DDoS botnet; IBM X-Force counted hundreds of thousands of active nodes at peak before the Aug-2023 kill-switch [LIT].
- **Booter market** — Krebs census (2012-2016): >500 public booters, median price $20-50/month, ~1,000-10,000 paid attacks/week per large booter [LIT].
- **AISURU/BOTNET.XOR (2024-2025)** — >150,000 IoT nodes reported, HTTP/2-capable, infrastructure overlapping RapperBot ecosystem [LIT: QiAnXin/Bamboo].

## 3 | detection & blind spots

- **Scan-rate anomaly per source** — Mirai-lineage bots scan 23/2323/8080 continuously; per-source destination-discovery rate far above background is a leading signal [DERIVED]. Blind spot: throttled or flow-mimicking scan.
- **C2 protocol fingerprints** — Mirai binary C2, Mozi DHT-derived messages, AISURU XOR payloads; DPI per-lineage but rots with re-encryption [DERIVED]. Blind spot: encrypted/domain-fronted C2.
- **Credential-stuffing bursts** — Telnet/SSH brute attempts per source over a window; Mirai tried 60+ pairs per target [DERIVED]. Blind spot: distributed slow-brute.
- **Booter reflection** — inbound amplification with spoofed source: anti-spoofing (BCP 38) kills the inbound spoof, not the botnet [DERIVED].
- **Blind spot overall** — bot count is lagging; scanning-pipeline and C2-channel signals lead. A hand-loaded fleet that never scans is invisible to scan-rate detectors [DERIVED].

## 4 | RamShield mapping

| Surface | Behavior vs botnet class | Anchor |
|---|---|---|
| `det.rps_threshold` (500) + `rate_window_secs: 10` | Per-source rps gate — catches the attack phase, not the scan/brute phase; a fleet under the gate in each window survives. | `crates/ramshield-detection/src/merge.rs:30` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — IoT fleets cluster in ISP /24s; batch threshold catches them when per-subnet events exceed 500 within a window. Distributed fleets that spread across many /24s evade. | `crates/ramshield-detection/src/flush.rs:85` |
| `pulse_tracker_step` | Pulse-event tracking — scan/brute cadence from a bot creates pulse patterns the tracker keys on even when per-window mean stays under `rps_threshold`. Caller: `merge.rs:250`. | `crates/ramshield-detection/src/rate_tracker.rs:173` |
| `bloom_bits: 8_000_000`, `promote_min_events: 4` | Promotion into tracked block set — 4 events per source within a window promotes to bloom; fleets that stay at 3 events/window never promote. | config defaults |
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4_096 (= 8_192 entries); rejection at `:2840-2844` | Mesh peer plane — the duplicate-nonce check runs BEFORE the cap check (`transport.rs:2837`), so replaying an already-cached nonce is rejected at any cache size; evasion is nonce-freshness churn (new nonces per replay), not "within cap" replay. Botnet-style identity churn across peers is the analog. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2837-2844` |
| RTBH /32 + FlowSpec adapter | BGP mitigation — sink-hole per identified bot IP; the adapter carries only caller-supplied rules (`intel.rs:3-4`), so prefix-level FlowSpec aggregation for large fleets is an operator/PSF choice, not adapter behavior; over-blocks legitimate co-located users [DERIVED]. | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `protected_prefix` | Upstream BGP sinkhole target — owner-configured prefix announced only when `bgp_mode != "none"` (default `"none"` announces nothing). `upstream.saturation_pct` exists in config (default 90, `security.rs:236-237`) but the utilization-threshold announcement wiring is not traced [DERIVED]. | config `protected_prefix` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Scan destinations per source | `count(unique_dst_ip)/window_secs` | dst/s | ≥ 5 dst/s per source over 30 s = scan suspect | `conntrack -S` + flow-table per-source dst cardinality | external probe |
| Brute attempts per source | `count(telnet/ssh_syn)/window_secs` | attempts/s | ≥ 20 attempts/s per source over 60 s = brute suspect | `ss -tan` SYN per dst-port 22/23/2323 | external probe |
| C2-channel entropy | `entropy(dst_port histogram)` per source | bits | ≥ 6 bits over 100 flows = likely encrypted/rotating C2 | flow-table per-source dst-port histogram | external probe |
| Subnet batch fill | `count(events)/subnet/window_secs` | events/s | fire requires BOTH `uniq >= subnet_batch_threshold` (64) AND `total_rps >= subnet_batch_min_events` (500) — a "≥ 500 events" row that omits the 64-unique gate under-reports the gate | per-subnet event counts are internal aggregate state — no snapshot export; harness-computed [DERIVED] | `flush.rs:85-86` |
| Bloom promotion rate | `rate(promotions)` | promotions/s | ≥ 10 promotions/s over 60 s = fleet-scale promotion | RamShield snapshot `promotions` [verified field]; metrics history JSON exports the same value under key `promotions` (internal Arc is `promotions_total`) | config defaults |
| FlowSpec rule growth | `count(intel_rules)/hour` | rules/h | ≥ 100 rules/h sustained = sustained botnet pressure | no `flowspec_rule_count` export found in crates — harness-computed from BGP session state [DERIVED] | `intel.rs:3-10` |

## 6 | references

1. MalwareMustDie / UNIX-Supervisor, "Dissecting Mirai: the IoT DDoS worm" — Mirai architecture, brute list, scan rate, C2 binary protocol. [LIT] https://blog.malwaremustdie.org/2016/10/mmd-0056-2016-linuxmirai-automated.html
2. Cloudflare, "Understanding Mirai" / OVH and Dyn post-mortems — 1.1 Tbps OVH peak, Dyn cascade. [LIT] https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis/
3. Krebs on Security, "The Denial-of-Service Booters Database" / follow-up censuses — booter market size and pricing. [LIT] https://krebsonsecurity.com/2016/01/the-denial-of-service-booters-database/
4. IBM X-Force, "Mozi botnet takedown / kill-switch analysis" — P2P C2 scale and Aug 2023 kill-switch. [LIT] https://securityintelligence.com/posts/botnet-kill-switch-mozi/
5. QiAnXin / Bamboo, AISURU (BOTNET.XOR) tracking reports — lineage, node count, HTTP/2 capability, RapperBot overlap. [LIT] https://www.qianxin.com/threatreport/
6. CAIDA, "The Spoofer Project" — inbound reflection + spoofing evidence base that anti-spoofing (BCP 38) targets. [LIT] https://www.caida.org/projects/spoofer/
7. Kuzmanovic & Knightly SIGCOMM 2003 (cross-cite from module 6) — pulse-tuned attack patterns botnets deploy. [LIT] https://dl.acm.org/doi/10.1145/863955.863995
8. RamShield code anchors (grep-verified this session): `merge.rs:30`, `merge.rs:250`, `rate_tracker.rs:173`, `flush.rs:85`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`. [LIT]

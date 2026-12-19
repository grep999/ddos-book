## 1 | mechanics

The DDoS economy is an arms race between attack cost and defense cost. Attack side: booters/stressers rent amplification + reflection capacity; marginal cost per Gbps-second falls as more amplifiers come online — pricing per attack falls over time while peak capacity rises. Defense side: anycast + CDN absorb more capacity per dollar than any per-customer scrubbing farm, so the defense cost curve rises sub-linearly relative to attack capacity for the largest operators. This asymmetry is the industry's structural advantage — but only for operators who own the edge. Insurance: cyber policies cover business interruption from DDoS; premiums price the residual risk after the insured's own mitigation (BCP 38, scrubbing contract). The arms race dynamic: every new amplification vector meets a new filter, every new filter meets a new evasion — the equilibrium is a moving window, not a stable state.

## 2 | incidents

- **Booter market (Krebs census)** — >500 public booters, median $20-50/month, ~1,000-10,000 paid attacks/week per large booter [LIT].
- **GitHub 2018 memcached** — 1.35 Tbps peak, Akamai Prolexic absorbed within ~8 min; defense cost = standing contract, not per-incident [LIT].
- **AWS Shield 2020, 2.3 Tbps CLDAP** — absorbed by AWS edge; cost amortized across all AWS customers [LIT].
- **Cyber insurance market** — no public per-incident DDoS payout data consistently disclosed; industry reporting (Marsh, Hiscox) shows DDoS as named peril in most cyber policies since ~2018 [OPINION/LIT-hedge].
- **Attack cost floor** — cheapest observable attack is a booter "stress test" tier, historically $5-20 for a 15-60 s burst; actual market rates fluctuate and are not consistently public [OPINION/LIT-hedge].

## 3 | detection & blind spots

- **Cost asymmetry** — defender pays per POP, attacker per attack; defender's marginal cost of absorbing larger attacks is amortized, attacker's is not. Blind spot: attacker who uses a *free* amplification vector (public memcached, open DNS resolvers), paying zero marginal cost [DERIVED].
- **Insurance moral hazard** — coverage can reduce the incentive to invest in edge defense, raising residual loss when the insurer's limits cap out [OPINION].
- **Arms-race lag** — defenders who model the attacker's *current* capability, not the *next*, are always one vector behind; module 6's pulse tuning is the statistical-detector analog of this lag [DERIVED].
- **Booter pricing** — public booter prices are a lagging, noisy signal; actual marginal cost of launching an attack can be far lower when the operator already owns the botnet [DERIVED].
- **Attribution** — economic analysis of DDoS is hard because attribution is rare; incident-level cost curves are mostly reconstructed from defender-side telemetry only [DERIVED].

## 4 | RamShield mapping

| Surface | Economic role | Anchor |
|---|---|---|
| `rps_threshold: 500`, `rate_window_secs: 10` | Per-source gate — the *cheapest* defensive surface; a fixed threshold is nearly free to evaluate in XDP, which is why RamShield puts the fixed gate first and the statistical layers behind it. | `crates/ramshield-detection/src/merge.rs:30` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — amortizes detection cost across a /24 instead of per-source; the economics favor batching when fleet attacks cluster in ISP prefixes. | `crates/ramshield-detection/src/flush.rs:85` |
| `promote_min_events: 4`, `bloom_bits: 8_000_000` | Bloom-filter promotion — the actuator is nearly free per packet (a bloom lookup), the expensive path (RTBH/FlowSpec) is only invoked on promotion; an explicit cost-layering decision. | config defaults |
| `block_ttl_secs: 300`, `batch_block_enabled: true` | Temporary block with TTL — bounded defensive cost per decision; a permanent block would over-spend defense on an attacker who rotates sources. | config defaults |
| RTBH /32 + FlowSpec adapter | BGP mitigation — the *expensive* defensive surface, paid only when detection promotes; the adapter never infers ports (cost control: no over-broad rules). | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4_096 (= 8_192 entries); rejection at `:2837-2844` | Mesh peer-plane cap — bounded memory per peer, the defensive analog of a per-customer spend cap; over-cap arrivals get `ReplayAdmission::CacheFull` (reject + counter) — the FRAME is rejected, the peer is NOT disconnected (no peer-drop exists in transport.rs) [verified]. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2837-2844` |
| `protected_prefix` | Upstream BGP sinkhole target — announced only when `bgp_mode != "none"` (default `"none"`: nothing announced); an operator decision to sacrifice the configured prefix to save the uplink. `upstream.saturation_pct` exists in config (default 90) but the utilization trigger wiring is not traced [DERIVED]. | config `protected_prefix` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Capacity headroom ratio | `total_edge_capacity_bps / peak_attack_bps` | ratio | ≤ 1.0 = capacity-saturated; ≥ 3.0 = comfortable headroom — this is HEADROOM, not cost-per-Gbps; the economic-cost framing lives in §3 [DERIVED] | external anycast/CDN capacity telemetry | external probe |
| Promotion rate | `rate(promotions)` | promotions/s | ≥ 10/s over 60 s = fleet-scale attack (economic escalation) — threshold is an unsourced stance [DERIVED] | RamShield snapshot `promotions` (verified field) | threshold: stance [DERIVED] |
| Block-table utilization | `active_blocks / block_table_capacity` | ratio | ≥ 0.8 = block table near-full, older entries evicted early — threshold unverified [DERIVED] | dashboard route `get_active_blocks()` (`src/dashboard/mod.rs:234`) — an API endpoint, not a DashboardSnapshot struct field | `src/dashboard/mod.rs:234` |
| FlowSpec rule velocity | `count(flowspec_rules)/hour` | rules/h | ≥ 100/h sustained = BGP mitigation cost rising | no `flowspec_rule_count` export found in crates — harness-computed from BGP session state [DERIVED] | `intel.rs:3-10` |
| Bloom fill ratio | `bloom_inserts_total / bloom_bits` | ratio | ≥ 0.5 = false-positive risk, filter resize due | no `bloom_set_size` export — derived from metrics bloom-insert counter [DERIVED] | config `bloom_bits` |
| Replay cache churn | `rate(replay_cache_full_rejections_total)` | rejects/s | > 0 sustained = cache at cap [verified export: `src/dashboard/mod.rs:607-608` ← `transport::replay_cache_full_rejections()`]; no per-peer fill-ratio export exists | dashboard metrics export `replay_cache_full_rejections_total` | `transport.rs:2840-2844`, `src/dashboard/mod.rs:607` |

## 6 | references

1. Krebs on Security, "The Denial-of-Service Booters Database" (cross-cite module 7) — booter market size and pricing. [LIT] https://krebsonsecurity.com/2016/01/the-denial-of-service-booters-database/
2. GitHub Engineering, "DDoS incident report" (2018) — 1.35 Tbps memcached event absorbed by Akamai Prolexic in ~8 minutes. [LIT] https://github.blog/2018-03-01-ddos-incident-report/
3. AWS, "AWS Shield Threat Landscape Report" — 2.3 Tbps CLDAP reflection absorbed by AWS edge. [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
4. Cloudflare, "Inside Mirai" (cross-cite module 7) — OVH anycast absorption of 1.1 Tbps. [LIT] https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis/
5. CAIDA, "The Spoofer Project" — persistent spoofing capability, the supply side of the amplification market. [LIT] https://www.caida.org/projects/spoofer/
6. Marsh / Hiscox cyber-insurance market reporting — DDoS as named peril in cyber policies since ~2018. [OPINION/LIT-hedge] https://www.marsh.com/us/services/cyber-risk.html
7. Anderson, "Why Information Security is Hard — An Economic Perspective" (2001) — the classic economic asymmetry argument that frames this chapter. [LIT] https://www.cl.cam.ac.uk/~rja14/Papers/econ.pdf
8. RamShield code anchors (grep-verified this session): `merge.rs:30`, `flush.rs:85`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`, config defaults. [LIT]

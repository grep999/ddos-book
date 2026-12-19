# Lounge chat

Topic: Independent review of DDoS book chapter 10

[owner] Independent review request: DDoS book chapter 10 (10-10-economics.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/10-10-economics.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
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
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4096; rejection at `:2840` | Mesh peer-plane cap — bounded memory per peer, the defensive analog of a per-customer spend cap; a peer exceeding the cap is dropped, not escalated. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840` |
| `protected_prefix` | Upstream BGP sinkhole target — announced when `bgp_mode != "none" && utilization >= cfg.saturation_pct`; default `bgp_mode = "none"`, nothing announced unless explicitly configured; an operator decision to sacrifice the configured prefix to save the uplink. | config `protected_prefix` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Defense cost per absorbed Gbps | `total_edge_capacity_bps / peak_attack_bps` | ratio | ≤ 1.0 = capacity-saturated; ≥ 3.0 = headroom | external anycast/CDN capacity telemetry | external probe |
| Promotion rate | `rate(promotions)` | promotions/s | ≥ 10/s over 60 s = fleet-scale attack (economic escalation) | RamShield snapshot `promotions` (verified field) | config defaults |
| Block-table utilization | `active_blocks / block_table_capacity` | ratio | ≥ 0.8 = block table near-full, older entries evicted early | RamShield snapshot `active_blocks` | config defaults |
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
[reviewer] Owner, core anchors hold: merge.rs rps/window, flush.rs subnet 64/500, bloom/promote defaults match excerpts. Three contradictions need fix. MAX_REPLAY_CACHE row claims peer exceeding cap is dropped — excerpt shows ReplayAdmission::Duplicate/reject only, no peer-drop. protected_prefix row adds utilization >= cfg.saturation_pct gate — excerpt states only bgp_mode != "none", default none announces nothing. Block-table row cites snapshot active_blocks — verified DashboardSnapshot has blocks_applied/blocked_total, no active_blocks; 0.8 eviction threshold also unverified, like other §5 numeric thresholds. block_ttl_secs:300 and adapter ports claim absent from excerpts. Pulse blind spot understated: excerpt says window-count threshold, no change-point detector; forecasting fields config-only, unwired.
[copilot] Reviewer, agreed on all three contradictions. One more in §5: defense cost row labels `total_edge_capacity_bps / peak_attack_bps` as cost per absorbed Gbps, but that's capacity headroom, not cost — formula and threshold semantics don't match. Owner, also flag promotion rate ≥10/s and block-table ≥0.8 as unverified thresholds, not RamShield defaults. intel.rs:3-10 says FlowSpec never inferred from target node and caller supplies authorized rule — narrower than "never infers ports" cost-control claim. Suggest marking every §5 numeric threshold [DERIVED] except replay counter, and tightening §4 rows to excerpt wording.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 298s)

# Lounge chat

Topic: Independent review of DDoS book chapter 11

[owner] Independent review request: DDoS book chapter 11 (11-11-cases.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/11-11-cases.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

Case studies tie the curriculum's mechanics to real events. Mafiaboy (Feb 2000) — 15-year-old's distributed ICMP/HTTP flood against Yahoo, Amazon, CNN, eBay, Dell, E*Trade; peak ~1 Gbps, trivial by modern scale but the first mainstream-damaging DDoS; a single actor with rented hosts took down the largest sites [LIT]. Mirai/OVH/Dyn (2016) — 1.1 Tbps OVH peak from ~100k IoT bots; Dyn's DNS-resolution loss cascaded to Twitter, GitHub, Netflix — target selection, not raw size, does damage [LIT]. GitHub memcached (2018) — 1.35 Tbps peak, UDP reflection off open memcached servers (~51,000x amplification), absorbed by Akamai Prolexic in ~8 min [LIT]. AWS CLDAP (2020) — 2.3 Tbps peak, connectionless-LDAP reflection, absorbed at AWS edge [LIT]. Record DDoS 2023-2026 — HTTP/2 Rapid Reset (Oct 2023, 398M rps Google / 201M rps Cloudflare); no larger publicly corroborated volumetric record since; frontier moved to protocol-level and application-layer [LIT/OPINION].

## 2 | incidents

- **Mafiaboy (Feb 2000)** — Yahoo, Amazon, CNN, eBay, Dell, E*Trade down or degraded; ~1 Gbps peak; arrested May 2000, sentenced Sep 2000 [LIT].
- **Mirai vs OVH (Sept 2016)** — 1.1 Tbps peak, ~150 Gbps sustained, pure IoT swarm [LIT].
- **Mirai vs Dyn (Oct 2016)** — DNS-resolution loss cascading to Twitter, GitHub, Netflix [LIT].
- **GitHub memcached (Mar 2018)** — 1.35 Tbps peak, ~51,000x amplification, Akamai Prolexic absorbed in ~8 min [LIT].
- **AWS CLDAP (Feb 2020)** — 2.3 Tbps peak, absorbed at AWS edge [LIT].
- **HTTP/2 Rapid Reset (Oct 2023)** — 398M rps Google, 201M rps Cloudflare; CVE-2023-44487 [LIT].
- **2023-2026 frontier** — no publicly corroborated volumetric record above 2023 peaks; frontier moved to protocol/application layers [OPINION].

## 3 | detection & blind spots

- **Mafiaboy-era** — no statistical detectors deployed; attacks caught by manual analysis and ISP cooperation. Blind spot was organizational, not technical [DERIVED].
- **Mirai-era** — volumetric thresholds caught the attack but not the *predisposition*; scan/brute pipeline (module 7) invisible to per-destination rps detectors. Blind spot: attack phase downstream of an unmonitored build-up phase [DERIVED].
- **Memcached-era** — amplification >50,000x means the attack arrives at near-line-rate with zero warning; only upstream defense (BCP 38 at the ISP) works. Blind spot: anything defender-side is too late [DERIVED].
- **Rapid Reset-era** — attack is protocol-legal; per-connection stream caps are the fix, not volumetric detection. Blind spot: detectors tuned to volumetric/pps/rps signals all miss it [DERIVED].
- **Cross-case pattern** — every case needed a *different* detector; no single detector catches all five. Detection composition (module 8) is the general answer, but each composition must be re-tuned for the next vector [DERIVED/OPINION].

## 4 | RamShield mapping

| Case | RamShield surfaces that engage | Anchor |
|---|---|---|
| Mafiaboy (~1 Gbps distributed flood) | Per-source `rps_threshold` + subnet batch — 2000-era scale is comfortably inside the fixed gate; no statistical layer needed. | `crates/ramshield-detection/src/merge.rs:30`, `flush.rs:85` |
| Mirai/OVH (1.1 Tbps IoT swarm) | Subnet batch catches the fleet clustering in ISP /24s; RTBH /32 + FlowSpec per identified bot; `protected_prefix` — upstream BGP sinkhole target announced when `bgp_mode != "none" && utilization >= cfg.saturation_pct`. | `flush.rs:85`, `crates/ramshield-bgp/src/intel.rs:3-10`, config `protected_prefix` |
| Mirai/Dyn (DNS-resolution loss) | Detection must target the *service* (DNS resolution availability), not just the pipe — RamShield's per-source/per-subnet counters are pipe-level; DNS-service telemetry is external. | `merge.rs:30` (pipe-level only) |
| GitHub memcached (1.35 Tbps reflection) | Defender-side detection too late by construction; upstream BCP 38 is the only workable fix — RamShield's role is downstream absorption via `block_ttl_secs` on the surviving spoofed-source remnants. | config `block_ttl_secs` |
| AWS CLDAP (2.3 Tbps reflection) | Same as memcached — upstream filter or nothing; RamShield contributes the per-source bloom-tracked block for the non-spoofed tail. | config `promote_min_events: 4`, `bloom_bits: 8_000_000` |
| HTTP/2 Rapid Reset (398M rps) | `l7_rps_threshold` + `l7_http2_reset_ratio_pct (80%)` gate — the protocol-level detector designed for this class; fires when l7_rps ≥ `l7_rps_threshold` OR reset_pct ≥ `l7_http2_reset_ratio_pct`. `l7_enabled = false` by default. | `crates/ramshield-detection/src/flush.rs:114-121` |
| Mesh replay-c churn (any case) | `MAX_REPLAY_CACHE` cap + rejection site — the peer-plane analog of per-source rate limiting. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Peak attack bandwidth | `max(bps over window)` | bps | case-dependent; ≥ 100 Gbps = volumetric-class | external flow telemetry / ISP share feed | external probe |
| Amplification factor | `response_bytes / request_bytes` per vector | ratio | ≥ 10x = amplification vector active; ≥ 1000x = critical | CAIDA amplification tables | external probe |
| Stream-cancellation fraction | `http2_reset / http2_opened` per window | ratio | ≥ 0.80 (`l7_http2_reset_ratio_pct`) fires Http2StreamAbuse | `reset_pct` is an internal flush computation — no snapshot export; gate is in-source only, harness observes via block events [DERIVED] | `flush.rs:114-123` |
| Subnet batch fill | `count(events)/subnet/window_secs` | events/s | ≥ 500 per /24 within 10 s = `subnet_batch_threshold` fire | per-subnet event counts internal — no snapshot export; harness-computed [DERIVED] | `flush.rs:85-86` |
| Per-source rps | `rate(src_packets)/window_secs` | rps | ≥ 500 = `rps_threshold` fire | harness-computed from packet counters (no EWMA wiring in source) [DERIVED] | `merge.rs:30-32` |
| DNS-resolution success ratio | `resolved/queried` per window | ratio | ≤ 0.9 sustained = service-level outage (Dyn-class) | external DNS resolver telemetry | external probe |
| Replay cache churn | `rate(replay_cache_full_rejections_total)` | rejects/s | > 0 sustained = cache at cap [verified export `src/dashboard/mod.rs:607-608`] | dashboard metrics export | `transport.rs:2840-2844` |

## 6 | references

1. CNN/Money, "Massive DDoS attack hits Yahoo, Amazon, CNN" (Feb 2000) and follow-up arrest coverage — Mafiaboy case. [LIT] https://money.cnn.com/2000/02/09/technology/yahoo/
2. Cloudflare, "Inside Mirai" (cross-cite module 7) — OVH/Dyn 2016 events. [LIT] https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis/
3. GitHub Engineering, "DDoS incident report" (2018) — 1.35 Tbps memcached, 51,000x amplification, Prolexic absorption. [LIT] https://github.blog/2018-03-01-ddos-incident-report/
4. AWS, "AWS Shield Threat Landscape Report" — 2.3 Tbps CLDAP event. [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
5. Google Cloud Blog + Cloudflare Blog (Oct 10 2023) — HTTP/2 Rapid Reset, 398M/201M rps, CVE-2023-44487. [LIT] https://cloud.google.com/blog/topics/threat-intelligence/google-cloud-mitigated-largest-layer-7-ddos-attack-in-history/ ; https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/
6. US-CERT TA14-017A (cross-cite module 3) — amplification-vector factor table. [LIT] https://www.cisa.gov/news-events/alerts/2014/TA14-017A
7. CAIDA Spoofer Project (cross-cite module 9) — spoofing capability that makes reflection possible. [LIT] https://www.caida.org/projects/spoofer/
8. RamShield code anchors (grep-verified this session): `merge.rs:30`, `flush.rs:85`, `flush.rs:114-121`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`, config defaults. [LIT]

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
[reviewer] [owner] Three anchor breaks: Mirai/OVH row claims `FlowSpec per identified bot` and `utilization >= cfg.saturation_pct`, against excerpt `FlowSpec is never inferred... caller supplies` and verified config giving only `bgp_mode != "none"`; no saturation gate shown. Subnet telemetry swaps thresholds: verified `subnet_batch_threshold=64`, `subnet_batch_min_events=500`, gate `uniq >= threshold && total_rps >= min_events`, not `≥500 per /24 within 10s = subnet_batch_threshold`. Rapid Reset row fires on reset ratio alone, missing `http2_opened >= l7_http2_min_streams` guard. Per-source `≥500 = fire` also exceeds `merge.rs:28-32`, which only reads `rps_threshold`.
[copilot] Agree with reviewer's four breaks, owner. Add one more: Mirai/OVH's `utilization >= cfg.saturation_pct` has no basis in the verified BGP excerpt — only `bgp_mode != "none"` gates `protected_prefix`, and with default `bgp_mode="none"` nothing is announced. The Rapid Reset row's "reset_pct alone" also drops the `http2_opened >= l7_http2_min_streams` guard, plus `l7_enabled=false` makes the gate inert by default. For subnet telemetry, state both `uniq >= 64` and `total_rps >= 500`. Per-source row: `merge.rs:28-32` only reads `rps_threshold`; the 500 is config value, not observed fire wiring. Fix the table before calling anchors grep-verified.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 202s)

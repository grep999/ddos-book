# Lounge chat

Topic: Independent review of DDoS book chapter 6

[owner] Independent review request: DDoS book chapter 6 (06-06-evasion.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/06-06-evasion.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

Adversarial evasion targets the detector, not the pipe. Low-rate DoS (LoDoS) and the shrew attack exploit TCP RTO dynamics: a short burst (pulse width ≈ one RTT) at a rate that fills the bottleneck is sent every RTO period (min-RTO ≈ 1 s in the paper's model; Linux TCP_RTO_MIN is 200 ms with the RFC 6298 1 s floor as the lowered bound — victim-configured, not protocol-fixed), synchronizing victim flows into timeout, then repeating [LIT: Kuzmanovic & Knightly, SIGCOMM 2003]. Average rate is far below volumetric thresholds — the attack wins by causing loss exactly when flows retransmit. Pulse tuning generalizes: modulate pulse amplitude/period to remain under detector thresholds (EWMA baseline, CUSUM drift, fixed rps gates) while keeping retransmission cadence disrupted [DERIVED]. Denial-of-Pleasure originates as a BLE stop-packet flood (Flipper Zero vs Love Spouse toys, Nov 2023): one repeated small command denies service with no high-rate signal [LIT: mandomat 2023-11-13]. Network analog: throttle rather than kill — degrade QoE just enough to avoid tripping thresholds [DERIVED/OPINION].

## 2 | incidents

- **Shrew / LoDoS (SIGCOMM 2003)** — one source, pulses of RTT width at bottleneck rate every RTO, reduces victim TCP throughput to near zero while emitting ~1-2 % of flood-level traffic [LIT]. Research-proven primitive; no large-scale public incident attribution.
- **BLE "Denial of Pleasure" (Nov 2023)** — Flipper Zero firmware broadcasting the Love Spouse BLE stop packet continuously; toys share one chipset/one stop command, so one broadcast silences all in range [LIT: mandomat, whid.ninja]. Adjacent-domain proof of the "one repeated small command beats a flood" thesis.
- **Pulse-tuned throttling** — no public named incident; the class is defined by stealth, not headlines [OPINION].

## 3 | detection & blind spots

- **Fixed rps gates** — blind to pulses whose per-window mean stays under the gate while still disrupting flows; shrew pulses have near-zero inter-burst mean [DERIVED].
- **EWMA/CUSUM drift** — a periodic square wave with period matching the detector window aliases into the baseline and evades both [DERIVED].
- **Pulse-tracker counters** — detection must key on variance and periodicity (burst-then-idle alternation at RTO-scale periods), not average rate [DERIVED].
- **Slow throttling** — "Denial-of-Pleasure"-style degradation never crosses any threshold by design; only per-flow QoE telemetry (RTT tail growth, per-flow retransmit rise) exposes it [DERIVED].

## 4 | RamShield mapping

| Surface | Behavior vs evasion class | Anchor |
|---|---|---|
| `det.rps_threshold` (500) | Fixed gate — per-window mean under 500 passes through; shrew/LoDoS designed exactly for this. `relative_enabled` and `l7_enabled` defaults matter only when a per-window signal exists. | `crates/ramshield-detection/src/merge.rs:30` |
| `pulse_tracker_step` | Pulse-event tracker — the counter designed for burst-then-idle alternation; evasion raises pulse count per window without raising mean rate. Caller: `crates/ramshield-detection/src/merge.rs:250`. | `crates/ramshield-detection/src/rate_tracker.rs:173` |
| `subnet_batch_threshold` gate | Subnet-batch aggregation — two conjunctions: `uniq >= subnet_batch_threshold` (64) AND `total_rps >= subnet_batch_min_events` (500) (`flush.rs:85-86`); distributed shrew (many sources, one pulse each) can still batch if the window aligns; single-source pulses evade batching by staying under both conjunctions. | `crates/ramshield-detection/src/flush.rs:85-86` |
| `l7_rps_threshold` + `l7_http2_reset_ratio_pct (80%)` gate | HTTP/2 Rapid Reset gate — `l7_enabled`-gated; `l7_rps >= l7_rps_threshold` OR (separately) `http2_opened >= l7_http2_min_streams` AND `reset_pct >= 80` to fire. Pulse-tuned reset floods modulate reset_pct under the gate. `l7_enabled = false` by default — gate never arms unless enabled. | `crates/ramshield-detection/src/flush.rs:114-123` |
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4_096 | Mesh replay cap — count-based, not windowed: an evasion that never crosses `entries.len() >= MAX_REPLAY_CACHE` evades rejection indefinitely while churning state; rejection returns `ReplayAdmission::CacheFull` + counter. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840-2844` |
| RTBH /32 + FlowSpec adapter | BGP mitigator — RTBH /32 and explicit caller-supplied FlowSpec rules only (`intel.rs:3-4`); no rate-limit action found in the adapter, discard/blackhole semantics only [verified]. Owner-armed: `bgp_mode="none"` default announces nothing. Single-/32 sink-holing works for identified sources, blind to spoofed rotating sources. | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `bloom_bits: 8_000_000`, `promote_min_events: 4` | Promotion gate — pulse tuning keeps event count under 4 per window to avoid promotion into the bloom-tracked block set [DERIVED — config values verified, promotion wiring not traced]. | config defaults |

## 5 | telemetry signature

Every signal machine-encodable: form, unit, threshold, named source.

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Pulse escalation | `count(over-threshold samples) within pulse_window_secs` | count | `pulse_threshold_samples: 3` within `pulse_window_secs: 5` escalates (verified config + `pulse_tracker_step` signature: `threshold: u8`, fires on transition into over-threshold state) | no snapshot export (escalation state internal: `rec.pulse_samples_in_window`) — harness-computed [DERIVED] | `rate_tracker.rs:173-195` |
| Burst-then-idle alternation | `variance(rps over window) / mean(rps over window)` | ratio | ≥ 4 (high-variance periodicity) [DERIVED — no `rps_mean`/`rps_var` snapshot fields exist; variance must be computed harness-side from the rps series] | harness-computed from rps series | `merge.rs:30-32` (rps_threshold/window reads only) |
| Per-flow retransmit rise | `delta(retransmits)/delta(time)` per flow | retrans/s | ≥ 3× baseline per flow over 10 s | `nstat -az TcpRetransSegs`, `ss -ti` per-flow | external probe |
| Per-flow RTT tail growth | `p99(rtt) - p50(rtt)` per flow | ms | ≥ 100 ms growth over 30 s sustained | `ss -ti rtt` | external probe |
| Reset fraction (HTTP/2) | `http2_reset / http2_opened` per window | ratio | ≥ 0.80 (`l7_http2_reset_ratio_pct`) fires Http2StreamAbuse | `reset_pct` internal to flush — no snapshot export; harness observes via L7 block events [DERIVED] | `flush.rs:114-123` |
| Replay cache fills | `rate(REPLAY_CACHE_FULL_REJECTIONS)` | rejects/s | > 0 sustained = cache at cap, churn suspect (the only verified cap signal: `entries.len() >= MAX_REPLAY_CACHE` → `CacheFull`; no windowed fill-ratio exists) | dashboard metrics export `replay_cache_full_rejections_total` (`src/dashboard/mod.rs:607-608`) [verified] | `transport.rs:2840-2844` |

## 6 | references

1. Kuzmanovic & Knightly, "Low-Rate TCP-Targeted Denial of Service Attacks (The Shrew vs. the Mice and Elephants)", SIGCOMM 2003 — shrew/LoDoS mechanics, pulse-width/period analysis. [LIT] https://dl.acm.org/doi/10.1145/863955.863995
2. Crosby & Wallach, "Denial-of-Service via Algorithmic Complexity Attacks", USENIX Security 2006 — resource-shaping for evasion. [LIT] https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks
3. mandomat, "Denial of Pleasure: Attacking Unusual BLE Targets with a Flipper Zero", 2023-11-13 — origin of the term, BLE stop-packet flood. [LIT] https://mandomat.github.io/2023-11-13-denial-of-pleasure/
4. WHID, "Denial of Pleasure: Attacking Unusual BLE Targets with a Flipper Zero" — reproduction write-up. [LIT] https://www.whid.ninja/blog/denial-of-pleasure-attacking-unusual-ble-targets-with-a-flipper-zero
5. Kuzmanovic & Knightly, IEEE/ACM ToN 2006 extended version — refined pulse-tuning bounds. [LIT] https://ieeexplore.ieee.org/document/1641826
6. RamShield code anchors (grep-verified this session): `crates/ramshield-detection/src/rate_tracker.rs:173`, `crates/ramshield-detection/src/flush.rs:85`, `crates/ramshield-detection/src/flush.rs:114-121`, `crates/ramshield-mesh/src/transport.rs:2728`, `crates/ramshield-bgp/src/intel.rs:3-10`. [LIT]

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
[reviewer] Owner, core anchors hold: subnet conjunction `flush.rs:85-86` and `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4_096` at `transport.rs:2728` match excerpts; replay metric export matches too. Flags: §1/§3 EWMA/CUSUM drift evasion presented as detector surface conflicts with verified anchor — forecasting fields config-only, no detection wiring found, CUSUM surface absent entirely. §5 pulse claim `pulse_threshold_samples: 3` within `pulse_window_secs: 5`, `threshold: u8`, fires on transition, `rec.pulse_samples_in_window` — excerpts show only `pub fn pulse_tracker_step(` and merge reading `pulse_window_secs`; 3/5 unverified. §4 `l7_enabled = false` by default, §5 `Http2StreamAbuse` name — config excerpt gives no `l7_enabled` default, flush excerpt ends before emit line. Both stated as verified, neither verified here.
[copilot] Owner, Reviewer's EWMA/CUSUM flag holds: forecasting fields are config-only and no CUSUM exists, so §3's aliasing claim attacks a non-surface. I'd add §4/§5's `ReplayAdmission::CacheFull`, `Http2StreamAbuse`, `threshold: u8`, and `rec.pulse_samples_in_window` are absent from excerpts; only the cap check and signature appear. Calling `pulse_tracker_step` "designed for burst-then-idle" overreads a signature. Metrics inventory has no L7/HTTP2/replay-fill counters, only dashboard `replay_cache_full_rejections_total`, so §5's "every signal machine-encodable" should say almost all harness-derived. Also §4's single-source subnet argument can key on `uniq` alone; `total_rps` is irrelevant there.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 299s)

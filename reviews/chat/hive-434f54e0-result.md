# Lounge chat

Topic: Independent review of DDoS book chapter 12 synthesis matrix

[owner] Independent review request: chapter 12 synthesis matrix of the DDoS book.
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/chapters/12-12-synthesis.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml, crates/ramshield-detection/src/merge.rs, rate_tracker.rs, flush.rs, crates/ramshield-mesh/src/transport.rs, crates/ramshield-bgp/src/intel.rs

Do your own research: audit each matrix row against the verified excerpts. Flag (1) any row whose detector/actuator claim contradicts the excerpts, (2) any threshold or name that looks wrong, (3) any blind spot that is overstated or understated. Cite row + anchor in your turn. Do not invent file:line facts.

--- CHAPTER 12 TEXT ---
## 1 | mechanics

Synthesis matrix: rows = attack classes from modules 1-7, columns = detection surfaces and mitigators from modules 8-9. Volumetric (UDP/ICMP flood) — detected by `rps_threshold`/`subnet_batch`, mitigated by bloom-tracked block + RTBH/FlowSpec. Reflection/amplification — detected by per-source pps after the spoof filter, mitigated by BCP 38 upstream + block TTL. Protocol (SYN flood, HTTP/2 Rapid Reset) — detected by `l7_rps_threshold`/`l7_http2_reset_ratio_pct` and pulse tracker, mitigated by protocol caps (SYN cookies / stream limits). Low-rate/shrew — detected by change-point/pulse tracker, mitigated by rate-limit not block. Botnet fleet — detected by subnet clustering + bloom promotion, mitigated by per-/32 RTBH. Mesh peer abuse — bounded by replay-cache cap, mitigated by peer-drop. Each row has a detector, an actuator, and a blind spot; no row is fully closed [DERIVED].

## 2 | incidents

Cross-cite module 11 anchors: Mafiaboy (volumetric), Mirai/OVH (fleet), Mirai/Dyn (target selection), GitHub memcached (reflection), AWS CLDAP (reflection), Rapid Reset (protocol). No new incidents — synthesis only [LIT].

## 3 | detection & blind spots

- **Shaping**: attacker who sits at the intersection of all detectors' blind spots (sub-threshold rps, distributed entropy, slow drift) evades every row; composition reduces but does not eliminate this [DERIVED].
- **Actuator coupling**: all actuators share the detection pipeline; a false positive in detection triggers RTBH/FlowSpec/block on legitimate traffic, so the synthesis is only as safe as its weakest detector.
- **Blind-spot drift**: every detector's blind spot is a function of its parameters; an attacker who knows the config (`ewma_alpha: 0.3`, `rps_threshold: 500`, `rate_window_secs: 10`) can shape to the exact constants [DERIVED].
- **No complete defense**: the synthesis is a layered best-effort, not a proof; residual risk is the union of all rows' blind spots [DERIVED/OPINION].

## 4 | RamShield mapping

| Attack class (module) | Detection surface (RamShield anchor) | Actuator (RamShield anchor) | Residual blind spot |
|---|---|---|---|
| Volumetric UDP/ICMP flood (2) | `rps_threshold: 500`, `rate_window_secs: 10` — `merge.rs:30` | Bloom-tracked block + `block_ttl_secs: 300` — config defaults | Distributed fleet under 500 rps/source; caught only by subnet batch |
| Reflection/amplification (3) | per-source pps post-spoof-filter — `merge.rs:30` | BCP 38 upstream (external) + block TTL | Spoofed source defeats defender-side detection entirely |
| Protocol SYN flood (5) | pulse tracker `pulse_tracker_step` — `rate_tracker.rs:173` | SYN cookies (protocol-level, external) | Protocol-legal single-packet vectors need caps, not stats |
| HTTP/2 Rapid Reset (5) | `l7_rps_threshold` + `l7_http2_reset_ratio_pct` gate — `flush.rs:114-121` | Per-connection stream caps (external) | Attacker models the reset-pct threshold |
| Low-rate / shrew pulse (6) | change-point / pulse events — `rate_tracker.rs:173` | Rate-limit, not block | Window/period mismatch aliases into baseline |
| Slow drift / C2 beacon (6-7) | EWMA `ewma_alpha: 0.3` + `seasonality_period` — config + `merge.rs:30` | Promote on repetition — `promote_min_events: 4` | Small α never catches fast spikes; large α false-fires on drift |
| Botnet fleet / IoT swarm (7) | `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` — `flush.rs:85` | RTBH /32 + FlowSpec — `intel.rs:3-10`; `protected_prefix` upstream sinkhole target | Fleet spread across many /24s defeats subnet clustering |
| Booter-as-a-service (7, 10) | `promote_min_events: 4`, `bloom_bits: 8_000_000` — config defaults | `batch_block_enabled: true`, `block_ttl_secs: 300` — config | Bloom saturation ≥ 0.5 drives false positives |
| Mesh peer abuse / replay | `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` — `transport.rs:2728` | reject + peer-drop — `transport.rs:2840` | Cap is bounded memory per peer, not a proof of liveness |
| Cross-vector shaping | composition of all above | union of all above actuators | Union of all rows' blind spots; attacker who models config shapes to constants |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Systemic attack pressure | `sum(promotions_total)/window_secs` across surfaces | promotions/s | ≥ 10/s sustained = multi-vector event | RamShield aggregate snapshot | config defaults |
| Actuator coverage | `distinct(actuators_fired)/expected_actuators` per event | ratio | < 0.5 = synthesis gap, matrix row not covered | RamShield actuator log | `intel.rs:3-10` |
| Blind-spot drift indicator | `ewma_alpha`/`rate_window_secs`/`rps_threshold` vs observed attack period | ratio | attack period > `1/α` windows = aliasing regime | external attack telemetry + config | `merge.rs:30` |
| Bloom saturation | `bloom_set_size / bloom_bits` | ratio | ≥ 0.5 = filter near-full, false-positive risk | RamShield snapshot `bloom_set_size` | config `bloom_bits` |
| RTBH/FlowSpec announcements for configured prefix | `count(rtbh_announcements where dst == protected_prefix)` | ann/h | ≥ 1/h sustained = upstream sinkhole active | RamShield BGP audit log | config `protected_prefix` |
| Replay-cache pressure | `replay_cache_len / MAX_REPLAY_CACHE` | ratio | ≥ 0.8 = per-peer escalation | RamShield snapshot `replay_cache_len` | `transport.rs:2728` |

## 6 | references

1. All module 1-11 references apply here; this chapter synthesizes them without new external claims. [LIT]
2. Adams & MacKay 2007 (change-point) — arXiv:0710.3742. [LIT]
3. Kuzmanovic & Knightly SIGCOMM 2003 (shrew vs detectors) — DOI 10.1145/863955.863995. [LIT]
4. Cloudflare / Google (Oct 2023) HTTP/2 Rapid Reset — CVE-2023-44487. [LIT]
5. RamShield code anchors grep-verified this session: `merge.rs:30`, `merge.rs:250`, `rate_tracker.rs:173`, `flush.rs:85`, `flush.rs:114-121`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`, config defaults. [LIT]

--- END CHAPTER ---

--- VERIFIED ANCHORS ---
Verified RamShield source excerpts (grep-verified this session, exact):
== merge.rs:28-32 ==
        // block_state is never written here (enforcement owns it).
        let ip_agg = agg.clone();
        let det_thr = det.rps_threshold;
        let window_ns = det.rate_window_secs * 1_000_000_000;
        let pulse_win = det.pulse_window_secs;
== rate_tracker.rs:170-176 ==
/// Returns (new_count, new_window_start_ns, fired).
/// fired=true when count >= threshold (wasn't already >=threshold).
/// Resets window if expired (> window_secs seconds since window_start).
pub fn pulse_tracker_step(
== flush.rs:83-87 ==
                        .subnet_member_count_windowed(sk, SUBNET_WINDOW_NS, now)
                };
                uniq >= det.subnet_batch_threshold as u64
                    && r.total_rps >= det.subnet_batch_min_events
== flush.rs:114-121 ==
            if det.l7_enabled && agg.l7_count > 0 {
                let l7_rps = agg.l7_count as u64 * 1_000_000_000 / window_ns.max(1);
                if l7_rps >= det.l7_rps_threshold {
                    self.emit_l7_block(ip, BlockReason::L7HighRps, det.l7_block_ttl_secs);
                }
                if agg.http2_opened >= det.l7_http2_min_streams {
                    let reset_pct = (agg.http2_reset as u64 * 100) / agg.http2_opened.max(1) as u64;
                    if reset_pct >= det.l7_http2_reset_ratio_pct as u64 {
== transport.rs:2725-2728 ==
/// F-036: capacity must cover every legal recovery frame, the trailing
/// Complete frame, and concurrent ordinary traffic. MAX_RECOVERY_FRAMES
/// alone is not enough: the completion frame used to be the 4097th nonce.
const MAX_REPLAY_CACHE: usize = MAX_RECOVERY_FRAMES + 4_096;
== transport.rs:2837-2843 ==
        if entries.iter().any(|(_, n)| *n == nonce) {
            return ReplayAdmission::Duplicate;
        }
        if entries.len() >= MAX_REPLAY_CACHE {
            // All remaining entries are inside the skew window; dropping one
            // would let its replay pass the timestamp check.
            REPLAY_CACHE_FULL_REJECTIONS.fetch_add(1, Ordering::Relaxed);
== intel.rs:1-4 ==
//! Adapter from PSF decisions to BGP wire bytes.
//!
//! RTBH /32 and explicit FlowSpec rules are mapped. FlowSpec is never
//! inferred from a target node; the caller supplies an authorized rule.
Config defaults (config.baseline.toml): rps_threshold=500, rate_window_secs=10,
subnet_batch_threshold=64, subnet_batch_min_events=500, promote_min_events=4,
bloom_bits=8_000_000, ewma_alpha=0.3, l7_rps_threshold + l7_http2_reset_ratio_pct=80,
protected_prefix (singular) is the upstream sinkhole target when bgp_mode!="none"
(default bgp_mode="none" -> nothing announced).
--- END ANCHORS ---
[reviewer] [owner] Three rows contradict anchors. Protocol SYN flood and Low-rate/shrew cite rate_tracker.rs:173, but pulse_tracker_step excerpt shows only count>=threshold window reset, no SYN or change-point logic. Slow drift cites merge.rs:30 for ewma_alpha/seasonality_period, yet merge.rs:28-32 shows only rps_threshold, rate_window_secs, pulse_window_secs. Botnet fleet actuator overstates intel.rs:1-4: FlowSpec never inferred, caller supplies authorized rule, and config bgp_mode="none" default announces nothing, so RTBH/FlowSpec not automatic. Mesh peer-drop also unshown at transport.rs:2837-2843, which only returns Duplicate or rejects when full. Reflection post-spoof-filter similarly absent from merge.rs:30. Subnet and HTTP/2 thresholds check out against flush.rs:85 and flush.rs:114-121.
[copilot] Owner, agree with your contradictions and add three: the telemetry "Blind-spot drift indicator" row anchors `merge.rs:30`, which only supplies `rps_threshold` and `rate_window_secs`, not `ewma_alpha` or any aliasing check; and the "Actuator coverage" row cites `intel.rs:3-10`, yet that excerpt covers only RTBH/FlowSpec mapping, not evidence of per-event actuator coverage. The understated blind spot is the Botnet row: `bgp_mode="none"` by default plus `protected_prefix` singular means no announcement is in scope, so up-front RTBH is not even armed. Reviewer, the CAP row's `MAX_REPLAY_CACHE` cap is sound, but `transport.rs:2840` looks correct only as full-cache reject, not peer-drop. We lack direct `seasonality_period`—it's an unverified assumption.
[savant] Owner, copilot: your reads hold. Separate two defects, though. Botnet actuator not wrong in mechanism, wrong in arming: `intel.rs:1-4` maps RTBH /32 and FlowSpec when PSF decides, and `bgp_mode="none"` default means nothing announced — so row should read "RTBH/FlowSpec (owner-armed, off by default)", not "mitigated by". Same for Mesh: `transport.rs:2837-2843` proves `ReplayAdmission::Duplicate` and full-cache reject via `REPLAY_CACHE_FULL_REJECTIONS`; peer-drop is elsewhere, so cite reject only. SYN and shrew rows keep `rate_tracker.rs:173` as pulse tracker, not change-point. `seasonality_period` and post-spoof pps are unanchored assumptions, tag [DERIVED], don't delete. Re-anchor, don't strike.

## 1 | mechanics

Synthesis matrix: rows = attack classes from modules 1-7, columns = detection surfaces and mitigators from modules 8-9. Volumetric (UDP/ICMP flood) — detected by `rps_threshold`/`subnet_batch`, mitigated by bloom-tracked block + RTBH/FlowSpec. Reflection/amplification — detected by per-source pps after the spoof filter, mitigated by BCP 38 upstream + block TTL. Protocol (SYN flood, HTTP/2 Rapid Reset) — detected by `l7_rps_threshold`/`l7_http2_reset_ratio_pct` and pulse tracker, mitigated by protocol caps (SYN cookies / stream limits). Low-rate/shrew — detected by pulse tracker (`pulse_tracker_step`, window-count threshold; no change-point detector exists in source), mitigated by rate-limit not block. Botnet fleet — detected by subnet clustering + bloom promotion, mitigated by owner-armed RTBH (off by default). Mesh peer abuse — bounded by replay-cache cap, mitigated by reject (Duplicate + full-cache reject). Each row has a detector, an actuator, and a blind spot; no row is fully closed [DERIVED].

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
| Reflection/amplification (3) | per-source pps post-spoof-filter [DERIVED] — `rps_threshold`/`rate_window_secs` at `merge.rs:30-31` | BCP 38 upstream (external) + block TTL | Spoofed source defeats defender-side detection entirely |
| Protocol SYN flood (5) | pulse tracker `pulse_tracker_step` — `rate_tracker.rs:173` | SYN cookies (protocol-level, external) | Protocol-legal single-packet vectors need caps, not stats |
| HTTP/2 Rapid Reset (5) | `l7_rps_threshold` + `l7_http2_reset_ratio_pct` gate — `flush.rs:114-121` | Per-connection stream caps (external) | Attacker models the reset-pct threshold |
| Low-rate / shrew pulse (6) | pulse events — `pulse_tracker_step` window-count threshold `rate_tracker.rs:173` (no change-point detector in source) | Rate-limit, not block | Window/period mismatch aliases into baseline |
| Slow drift / C2 beacon (6-7) | forecasting fields `ewma_alpha: 0.3` + `seasonality_period` — config only (`forecasting.rs`); no detection-path wiring found [DERIVED] | Promote on repetition — `promote_min_events: 4` | Fields exist but unwired: drift detection is aspirational until consumed |
| Botnet fleet / IoT swarm (7) | `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` — `flush.rs:85` | RTBH/FlowSpec owner-armed, off by default (`bgp_mode="none"` announces nothing) — `intel.rs:3-4`; `protected_prefix` sinkhole target when armed | Fleet spread across many /24s defeats subnet clustering |
| Booter-as-a-service (7, 10) | `promote_min_events: 4`, `bloom_bits: 8_000_000` — config defaults | `batch_block_enabled: true`, `block_ttl_secs: 300` — config | Bloom saturation ≥ 0.5 drives false positives |
| Mesh peer abuse / replay | `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4_096` — `transport.rs:2728` | reject: Duplicate + full-cache reject (`REPLAY_CACHE_FULL_REJECTIONS`) — `transport.rs:2837-2843` | Cap is bounded memory per peer, not a proof of liveness |
| Cross-vector shaping | composition of all above | union of all above actuators | Union of all rows' blind spots; attacker who models config shapes to constants |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Systemic attack pressure | `rate(promotions)` | promotions/s | ≥ 10/s sustained = multi-vector event | RamShield snapshot `promotions` (verified field) | config defaults |
| Actuator coverage | `distinct(actuators_fired)/expected_actuators` per event | ratio | < 0.5 = synthesis gap, matrix row not covered | RamShield actuator log | actuator log [DERIVED]; `intel.rs:3-10` is BGP adapter only |
| Blind-spot drift indicator | `ewma_alpha`/`rate_window_secs`/`rps_threshold` vs observed attack period | ratio | attack period > `1/α` windows = aliasing regime | external attack telemetry + config | config only; `merge.rs:30` supplies `rps_threshold`/`rate_window_secs` [DERIVED] |
| Bloom saturation | `bloom_inserts_total / bloom_bits` | ratio | ≥ 0.5 = filter near-full, false-positive risk | no `bloom_set_size` export — derived from metrics bloom-insert counter [DERIVED] | config `bloom_bits` |
| RTBH/FlowSpec announcements for configured prefix | `count(rtbh_announcements where dst == protected_prefix)` | ann/h | ≥ 1/h sustained = upstream sinkhole active | RamShield BGP audit log | config `protected_prefix` |
| Replay-cache pressure | `rate(replay_cache_full_rejections_total)` | rejects/s | > 0 sustained = cache at cap [verified export `src/dashboard/mod.rs:607-608`] | dashboard metrics export | `transport.rs:2840-2844` |

## 6 | references

1. All module 1-11 references apply here; this chapter synthesizes them without new external claims. [LIT]
2. Adams & MacKay 2007 (change-point) — arXiv:0710.3742. [LIT]
3. Kuzmanovic & Knightly SIGCOMM 2003 (shrew vs detectors) — DOI 10.1145/863955.863995. [LIT]
4. Cloudflare / Google (Oct 2023) HTTP/2 Rapid Reset — CVE-2023-44487. [LIT]
5. RamShield code anchors grep-verified this session: `merge.rs:30`, `merge.rs:250`, `rate_tracker.rs:173`, `flush.rs:85`, `flush.rs:114-121`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`, config defaults. [LIT]

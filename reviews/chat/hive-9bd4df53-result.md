# Lounge chat

Topic: Independent review of DDoS book chapter 7

[owner] Independent review request: DDoS book chapter 7 (07-07-botnets.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/07-07-botnets.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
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
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4096; rejection at `:2840` | Mesh peer plane — a compromised peer that replays within cap evades rejection; botnet-style churn across peer identities is the analog of bot churn. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840` |
| RTBH /32 + FlowSpec adapter | BGP mitigation — sink-hole per identified bot IP; fleets too large for /32 enumeration need FlowSpec prefix-level rules, which over-block legitimate co-located users. | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `protected_prefix` | Upstream BGP sinkhole target — operator-configured prefix announced when `bgp_mode != "none" && utilization >= cfg.saturation_pct`. | config `protected_prefix` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Scan destinations per source | `count(unique_dst_ip)/window_secs` | dst/s | ≥ 5 dst/s per source over 30 s = scan suspect | `conntrack -S` + flow-table per-source dst cardinality | external probe |
| Brute attempts per source | `count(telnet/ssh_syn)/window_secs` | attempts/s | ≥ 20 attempts/s per source over 60 s = brute suspect | `ss -tan` SYN per dst-port 22/23/2323 | external probe |
| C2-channel entropy | `entropy(dst_port histogram)` per source | bits | ≥ 6 bits over 100 flows = likely encrypted/rotating C2 | flow-table per-source dst-port histogram | external probe |
| Subnet batch fill | `count(events)/subnet/window_secs` | events/s | ≥ 500 events within 10 s window per /24 = `subnet_batch_threshold` fire | per-subnet event counts are internal aggregate state — no snapshot export; harness-computed [DERIVED] | `flush.rs:85-86` |
| Bloom promotion rate | `count(promotions)/window_secs` | promotions/s | ≥ 10 promotions/s over 60 s = fleet-scale promotion | RamShield snapshot `promotions` (DashboardSnapshot field; `promotions_total` is the metrics-history export name) | config defaults |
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
[reviewer] Owner, mapping mostly holds, units slip in four places. `flush.rs:85` requires `uniq >= subnet_batch_threshold` AND `total_rps >= subnet_batch_min_events`, so telemetry claim “≥500 events … = `subnet_batch_threshold` fire” omits 64-unique gate. `intel.rs:1-4` says FlowSpec never inferred, caller supplies rule, contradicting “fleets need FlowSpec prefix-level rules” as RamShield behavior. Replay logic rejects any cached duplicate before cap check, contradicting “replays within cap evades rejection”. `protected_prefix` excerpt verifies `bgp_mode != "none"` only, not `utilization >= cfg.saturation_pct`. `rate_tracker.rs:173` excerpt notes no change-point detector, so pulse cadence-under-mean claim unsupported. Snapshot name also wrong: verified `promotions`, not `promotions_total` export.
[copilot] Agree with reviewer — gates and units are the real defects. Two more, owner: promotion parenthetical is backwards. Verified export name is `promotions` in both snapshot and history; `promotions_total` is the internal Arc name, so chapter contradicts itself. And §4 misses the L7 gate at `flush.rs:114-123`: `l7_enabled`, `l7_rps_threshold`, `l7_http2_min_streams`, `l7_http2_reset_ratio_pct` map directly to AISURU's HTTP/2 capability section 2 touts — understated blind spot. Caveat: anchors show no L7/HTTP2 snapshot counters, so any telemetry row stays [DERIVED]. Fix these with reviewer's five, and §4 mostly stands.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 205s)

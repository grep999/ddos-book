# Lounge chat

Topic: Independent review of DDoS book chapter 4

[owner] Independent review request: DDoS book chapter 4 (04-04-protocol.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/04-04-protocol.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

**1.1 State is the resource.** Protocol state exhaustion denies *allocation*, not bandwidth: the target's memory, connection tables, or worker pool fills while links stay idle [DERIVED]. Three species in scope: SYN floods (half-open table pressure), TCP middlebox abuse (state laundered through intermediaries), and Slowloris/RUDY (long-held, byte-starved connections) [LIT — RFC 4987 classifies the SYN species; Slowloris per §3]. The class is cheaper than volumetric by orders of magnitude — a single low-rate socket set beats a cluster [DERIVED].

**1.2 Attack-side arithmetic.** A half-open entry lives until the SYN-ACK retransmit ladder exhausts (Linux: `tcp_synack_retries` = 5, ladder ≈ 63 s) [LIT — kernel `tcp(7)`]. Attacker cost per held socket ≈ one spoofed SYN + retransmit trickle; defender cost ≈ backlog slot, timer, and — for middlebox paths — per-connection tracking on the box itself [DERIVED]. Worker-capped servers fall to Slowloris at ~1 socket/5 s per server socket: `Σ(bytes i send) < header_read_timeout` [DERIVED — geometry, unmeasured].

## 2 | incidents

| Date | Incident | Vector | What died | What held | Source |
|---|---|---|---|---|---|
| 2011-01 | WEF site | SYN flood | live summit site, first widely-reported SYN flood of its era | — | Fortinet DDoS handbook [LIT, verify] |
| 2016-10 | Mirai-era firewall collapse | NAT state-sync (pfsync) backplane saturation | **firewalls, not endpoints** — NAT state-sync saturated, box froze, servers idle | — | [LIT, verify] |
| 2009-06 | Slowloris announcement | header-stalled connections | worker pools | — | [SLOWLORIS] |

The pfsync case is the spine in one incident: state is the resource, and the state lived on the *middlebox* — the defense layer itself was the attack surface [DERIVED]. Countermeasures held the line on magnitude, not cleverness: SYN cookies, state-table rate caps, admission control [LIT — RFC 4987 §mitigations].

## 3 | detection & blind spots

**3.1 SYN half-open counting.** Signal: SYNs with no matching ACK inside a window [DERIVED]. The count lapses precisely when the attacker launders through a middlebox — the laundering path completes or truncates what the detector counts — and SYN floods are indistinguishable from legitimate retransmit bursts at any single window [DERIVED].

**3.2 Per-source keying fails in both directions.** Middlebox laundering drops the per-source signal; distributed low-rate keeps every socket under the per-source floor while the aggregate wins [DERIVED]. Aggregate triggers are the honest response — but they carry their own trap, the **CGNAT blind spot**: carrier-grade NAT pools multiplex thousands of legit subscribers per address, so legit aggregate bursts *are* per-address bursts and trip the same trigger [DERIVED]. Exclusion story: carve CGNAT pools (RFC 6598 shared space, ISP-published pool ranges) into a per-pool baseline lane — never exempt the pool, just re-key the baseline per pool prefix, so a real attack inside a CGNAT pool still deviates from *its own* quiet window [DERIVED].

**3.3 Slowloris/RUDY.** Signal: bytes-per-connection under threshold over a long hold window [LIT — SLOWLORIS]. The attacker's whole budget is a header every few seconds; the server's cost is a worker per connection. Rate-only filtering cannot see it — per-connection *hold time* and *bytes-in vs bytes-out* are the discriminating axes [DERIVED].

**3.4 Window geometry constraint.** SYN retransmit cadence is seconds; an aggregate trigger must be faster than the retransmit cadence or it counts the attacker's own retransmits as a second wave [DERIVED]. Window shorter than first retransmit (default 1 s) or explicitly retransmit-aware — §5's 10 s/30 s rows take the second branch: they outlive several ladder intervals, so retransmit dedup per flow is REQUIRED before those rows can arm, else each retransmit wave re-fires the count [DERIVED].

## 4 | RamShield mapping

| Surface | Anchor | status |
|---|---|---|
| Coarse rate gate (burst floor) | `det.rps_threshold` — `crates/ramshield-detection/src/merge.rs:30` | `[verified: grep at HEAD]` |
| Per-subnet pulse accumulation (window-count threshold; no estimator family in source) | `merge.rs:250` call / `rate_tracker.rs:173` `pulse_tracker_step` | `[verified: grep at HEAD]` |
| Subnet-batch window (distributed sweep) | `subnet_batch_threshold` AND `subnet_batch_min_events` (default 500) — `crates/ramshield-detection/src/flush.rs:85-86` | `[verified: grep at HEAD]` |
| L7 gate | `l7_enabled` + two independent emissions: `l7_rps >= l7_rps_threshold`, `reset_pct >= l7_http2_reset_ratio_pct` — `flush.rs:114-123` — engages for Slowloris-class only if the detector escalates to L7 classification | `[verified: grep at HEAD]` |
| RTBH / FlowSpec | never infers ports — `crates/ramshield-bgp/src/intel.rs:3-10` | `[verified: grep at HEAD]` |
| XDP drop (SYN path) | `crates/ramshield-xdp/ramshield-xdp-bpf/src/main.rs:416` (`XDP_DROP`), classifier `:94` | `[verified: grep at HEAD]` |
| Protected-prefix floor | `crates/ramshield-enforcement/src/service/enforce.rs:331`, setter `crates/ramshield-detection/src/lib.rs:16` | `[verified: grep at HEAD]` |

**4.1 Classification before mitigation.** `intel.rs:3-10` never infers ports — a SYN-flood verdict must come from the detector (§3.1 signature + pulse path), then FlowSpec carries proto + dst-prefix. SYN cookies live in the kernel/XDP layer, below RTBH/FlowSpec; RTBH is for exhausted /32s, not per-socket [DERIVED].

**4.2 Replay cap: answered — out of plane.** The mapping table has no replay row, and that is the answer: `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4_096` (`crates/ramshield-mesh/src/transport.rs:2728`, rejection `:2840-2844` returning `ReplayAdmission::CacheFull` + `REPLAY_CACHE_FULL_REJECTIONS` counter) is a mesh control-channel recovery-latency budget `[verified: grep at HEAD]`. A SYN flood terminates at the edge data path and never reaches the mesh control channel — the cache is unreachable from this class [DERIVED]. Same verdict as module 3 §4.2; the cap stays a module-2 concern.

## 5 | telemetry signature

Module-2 schema carrier (§5.1). Rows below; all `T` are `[DERIVED-FLOOR, unmeasured]` — re-baseline before trust. Source names verbatim; counters monotonic, `Δc < 0` → drop sample.

| ID | Signal | Form | Unit | Source | Fire |
|---|---|---|---|---|---|
| M4-R1 | listen overflow rate | `rate(TcpExtListenOverflows)` | /s | `nstat -az TcpExtListenOverflows` (kernel per-CPU aggregated; `netstat -s` prints the same counter as "SYNs to LISTEN sockets dropped", just not the symbolic name) | `> 0` sustained 3 windows of 10 s |
| M4-R2 | SYN-RCVD socket count | gauge of sockets in `SYN-RECV` state | count | `ss -tan state syn-recv \| wc -l` | `> backlog_est` where `backlog_est` = per-listener backlog from the service config [DERIVED, config-dependent — no repo anchor; e.g. nginx 511 + somaxconn floor is a fixed floor in disguise, re-baseline per deployment] |
| M4-R3 | conntrack insert-fail rate | `Σ_cpu insert_failed` summed across per-CPU counters (counters carry **no direction** — do not encode direction claims) | /s | `conntrack -S`, field `insert_failed` | `> 0` sustained 30 s |
| M4-R4 | established-churn | `rate(promotions)` with `rate(blocked_total)/rate(promotions)` ratio | /s | RamShield snapshot `report_connections` [candidate field names — VERIFY before encoding, module-1 §5 rule] | module-1 R1/R2 semantics (R1 min-accept guard, R2 fail-closed until baseline) |
| M4-R5 | bytes-per-connection drain | per-conn `bytes_in/hold_time` p50 | B/s | L7 tap (only where a session layer exists) [unanchored — tap is architecture, not cited code] | `< 3 × size_base` over 60 s with hold `> 30 s` (Slowloris shape) |

`30 s` basis: five intervals of the Linux SYN-ACK retransmit ladder (1, 2, 4, 8, 16 s — sum ≈ 31 s), i.e. the window outlives the first five retransmit waves [DERIVED-FLOOR, unmeasured]. Harness obligations: module-2 §5.4 carried; thresholds keyed by row ID, re-baselined per §3.2 CGNAT carve-out before arming.

## 6 | references

Tags: **[LIT]** stated in cited source · **[DERIVED]** inference from cited sources · **[OPINION]** author judgment.

**[RFC4987]** W. Eddy, "TCP SYN Flooding Attacks and Common Mitigations," RFC 4987, Aug 2007. https://www.rfc-editor.org/rfc/rfc4987 — SYN flood classification, backlog semantics, SYN cookies and their limits. `[LIT]`

**[KUZMANOVIC03]** A. Kuzmanovic, E. Knightly, "Low-Rate TCP-Targeted Denial of Service Attacks (The Shrew vs. the Mice and Elephants)," SIGCOMM 2003. https://dl.acm.org/doi/10.1145/863955.863978 — sub-RTO pulsing; anchors the low-rate-pulse claim across modules 1 and 4. `[LIT]`

**[SLOWLORIS]** R. Hansen, "Slowloris HTTP DoS," June 2009. https://web.archive.org/web/2015/http://ha.ckers.org/slowloris/ `[verify]` — header-stall geometry; bytes-per-connection floor. `[LIT]`

**[CROSBY03]** S. Crosby, D. Wallach, "Denial of Service via Algorithmic Complexity Attacks," USENIX Security 2003. https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks — hash-collision arm; the state-cost analogue at the compute layer. `[LIT]`

**[RFC6598]** IJ. Weil et al., "IETF-Reserved IPv4 Prefix for Shared Address Space," RFC 6598, Apr 2012. https://www.rfc-editor.org/rfc/rfc6598 — CGNAT pool identification for the §3.2 carve-out. `[LIT]`

**[KERNEL7]** Linux `tcp(7)` man page — `tcp_synack_retries` default 5, retransmit ladder; basis for M4-R3 window arithmetic. `[LIT]`

**[CF-SLOW]** Cloudflare, "What is a Slowloris DDoS attack?" https://www.cloudflare.com/learning/ddos/ddos-attacks/slowloris/ — second independent source for §3.3 geometry. `[LIT]`

**[RFC4732]** Handley/Rescorla, RFC 4732 — taxonomy baseline (shared with modules 1/3). `[LIT]`

Module 4 set: 8 sources — 3 RFCs (4987, 6598, 4732), 2 papers (SIGCOMM, USENIX), 2 vendor/kernel (Cloudflare, tcp(7)), 1 primary advisory (Slowloris). ≥3 independent met; every numeric claim tagged; two `[verify]` items (WEF/Fortinet, pfsync incident) carry no load-bearing numbers — they are case anchors only, re-verify before print.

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
[reviewer] Owner, several §4 anchors fail against your excerpts. L7 claim at flush.rs:114-123 omits the agg.http2_opened >= l7_http2_min_streams guard before reset_pct fires, and neither l7_rps nor HTTP2-reset is the Slowloris bytes-per-hold signal in §3.3, so that mapping overstates coverage. Protected-prefix floor at enforce.rs:331 and XDP drop at main.rs:416 have no supplied excerpt, while config says protected_prefix is the sinkhole target only when bgp_mode is not none, default none announces nothing. M4-R4 RamShield snapshot report_connections is absent from verified DashboardSnapshot fields; promotions and blocked_total exist. §1.2 ladder about 63s also contradicts §5 sum 1,2,4,8,16 about 31s.
[copilot] Agree with reviewer, plus two more misses. §5's "30 s basis" calls the SYN-ACK ladder "basis for M4-R3 window arithmetic," but M4-R3 is conntrack insert-fail, not SYN-RCVD — wrong row; R1's 3×10 s is the SYN-side window. And M4-R5's fire rule uses `size_base` with no config or source anchor, so it can't be encoded yet. Also the replay excerpt shows the length check at 2837-2843, not a `CacheFull` return or a `REPLAY_CACHE_FULL_REJECTIONS` symbol; dashboard JSON uses `replay_cache_full_rejections_total`. Owner, fix the R3 basis and gate M4-R5 on a real anchor before arming.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 129s)

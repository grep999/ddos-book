# Lounge chat

Topic: Independent review of DDoS book chapter 9

[owner] Independent review request: DDoS book chapter 9 (09-09-mitigation.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/09-09-mitigation.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

Mitigation is a layered pipeline: source-side, network-side, edge-side, protocol-side. BCP 38 (RFC 2827) — ingress filtering at the edge: ISP drops packets whose source is not from its customer prefix, killing spoofed-source reflection at the origin. Network-side: RTBH (RFC 5635) — victim ISP announces a /32 to a black-hole community; upstreams discard; crude but total. FlowSpec (RFC 5575/8955) — BGP-announced flow rules discard or rate-limit a specific prefix/port set; surgical, but rule count grows with the attack. Scrubbing centers — traffic steered through a cleaning farm (DPI + rate shaping), clean traffic tunneled back; cost is latency and capacity. Anycast diffusion — same address announced from many POPs; volumetric flood splits across POPs, per-POP load drops. CDN absorption — CDN edge absorbs volumetric floods upstream of origin. Protocol-side: SYN cookies, RST/ICMP rate limiting, HTTP/2 stream caps — cheap per-connection defenses that remove the cheap-packet advantage.

## 2 | incidents

- **Spamhaus vs Cyberbunker (2013)** — 300 Gbps, CDN/Akamai-absorbed after upstream filtering; largest then-record; drove industry anti-spoofing commitments [LIT].
- **Mirai vs OVH/Dyn (2016)** — OVH absorbed 1.1 Tbps on its own anycast edge; Dyn showed mitigation must target the *service*, not just the pipe [LIT].
- **GitHub 2018 memcached amplification** — 1.35 Tbps peak absorbed by Akamai Prolexic within ~8 minutes; scrubbing speed matters as much as capacity [LIT].
- **AWS Shield 2020** — 2.3 Tbps CLDAP reflection absorbed by AWS edge [LIT].
- **HTTP/2 Rapid Reset (Oct 2023)** — Cloudflare/AWS mitigated within hours via per-connection stream caps; protocol-level attack needed protocol-level fix [LIT].

## 3 | detection & blind spots

- **BCP 38**: only effective where deployed; CAIDA Spoofer Project still measures persistent spoofing capability on significant parts of the Internet [LIT].
- **RTBH**: /32 black-hole drops the victim IP entirely; no partial service. RamShield's upstream mitigation (`bgp_mode != "none"`) sinks the operator-configured `protected_prefix` when uplink saturation is detected; default `bgp_mode = "none"`, `protected_prefix = ""`, so nothing is announced by default [DERIVED].
- **FlowSpec**: rule generation rate during attack can exceed BGP convergence; hundreds of rules/min is normal, stale rules accumulate [DERIVED].
- **Scrubbing**: adds tens of ms and per-GB cost; not viable for latency-critical or always-on services [DERIVED].
- **Anycast**: spreads the flood but cannot help when the attack targets a single-POP origin or a specific anycast node's uplink [DERIVED].
- **CDN**: absorption only applies to traffic that transits the CDN; direct-to-origin floods (DNS, game servers, custom protocols) bypass it [DERIVED].
- **Protocol-side**: SYN cookies work because SYN flood is cheap to defend per-connection; HTTP/2 Rapid Reset showed cheap *client* operations can still be expensive for the server, requiring protocol-level caps [DERIVED].

## 4 | RamShield mapping

| Surface | Mitigation role | Anchor |
|---|---|---|
| RTBH /32 + FlowSpec adapter | BGP mitigation layer — sink-hole per identified source; FlowSpec for prefix/port surgical rules; never infers ports (only uses what detection promoted). | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `protected_prefix` | Upstream BGP sinkhole target — announced when `bgp_mode != "none" && utilization >= cfg.saturation_pct`; default `bgp_mode = "none"` and `protected_prefix = ""`, nothing announced unless explicitly configured [DERIVED/OPINION]. | config `protected_prefix` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — the input that decides whether a /24 is FlowSpec-worth or needs per-/32 RTBH. | `crates/ramshield-detection/src/flush.rs:85` |
| `block_ttl_secs: 300`, `batch_block_enabled: true` | Batch block actuator — temporary block of repeating patterns; the XDP-drop path for in-line per-source enforcement. | config defaults |
| `promote_min_events: 4`, `bloom_bits: 8_000_000` | Promotion into bloom-tracked block set — the fast-path filter that runs before the full detection pipeline; the XDP/ebpf layer uses it. | config defaults |
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4096; rejection at `:2840` | Mesh peer-plane cap — per-peer replay rejection is the mesh analog of a per-source rate limit; a peer that exceeds the cap is dropped, not black-holed. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2840` |
| `rps_threshold: 500`, `rate_window_secs: 10` | Detection feed — the signal that decides *when* to invoke RTBH/FlowSpec; a shaped attack under this gate never triggers network-side mitigation. | `crates/ramshield-detection/src/merge.rs:30` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| RTBH announcements | `count(rtbh_announcements)/hour` | ann/h | ≥ 5/h sustained = attack pressure | no BGP metric export exists in the metrics crate — harness-computed from BGP audit log [DERIVED] | `intel.rs:3-10` |
| FlowSpec rule count | `count(flowspec_rules)` | rules | ≥ 100 rules = sustained mitigation load | no `flowspec_rule_count` export found in crates — harness-computed from BGP session state [DERIVED] | `intel.rs:3-10` |
| BGP convergence lag | `max(rule_add → upstream_ack latency)` | ms | ≥ 30 s = FlowSpec slower than attack | BGP session log timestamps | external probe |
| Blocked total | `rate(blocked_total)` | blocks/s | ≥ 10 blocks/s over 60 s = fleet-scale attack | RamShield snapshot `blocked_total` + `promotions` (both verified DashboardSnapshot fields) | config defaults |
| Bloom filter fill | `bloom_inserts_total / bloom_bits` | ratio | ≥ 0.5 = filter saturation, false-positive risk rises | no `bloom_set_size` export; metrics crate exports bloom-insert counter (`record_bloom_inserts`) + `bloom_bits` gauge — saturation is derived, not measured [DERIVED] | config `bloom_bits`; `crates/ramshield-metrics/src/counters.rs` bloom fns |
| Per-POP load (anycast) | `per_pop_bps / pop_capacity` | ratio | ≥ 0.8 on any POP = diffusion limit reached | external anycast POP telemetry | external probe |
| Scrubbing latency added | `p99(rtt) - p50(rtt)` through scrub path | ms | ≥ 50 ms added = latency budget breach | external scrubbing-center SLA telemetry | external probe |

## 6 | references

1. RFC 2827 (BCP 38) — Network Ingress Filtering: Defeating Denial of Service Attacks which employ IP Source Address Spoofing. [LIT] https://www.rfc-editor.org/rfc/rfc2827
2. RFC 5635 — Remote-Triggered Black Hole Filtering with Unicast BGP. [LIT] https://www.rfc-editor.org/rfc/rfc5635
3. RFC 5575 / RFC 8955 — Dissemination of Flow Specification Rules. [LIT] https://www.rfc-editor.org/rfc/rfc8955
4. Cloudflare, "Understanding Mirai" / OVH and Dyn post-mortems (cross-cite module 7) — anycast absorption at OVH. [LIT] https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis/
5. GitHub Engineering, "DDoS incident report" (2018) — 1.35 Tbps memcached event absorbed by Akamai Prolexic. [LIT] https://github.blog/2018-03-01-ddos-incident-report/
6. AWS, "AWS Shield Threat Landscape Report" — 2.3 Tbps CLDAP reflection absorption. [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
7. Cloudflare, "The DDoS that almost broke the internet" (2023) — HTTP/2 Rapid Reset protocol-level mitigation. [LIT] https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/
8. CAIDA Spoofer Project — persistent spoofing capability measurement. [LIT] https://www.caida.org/projects/spoofer/
9. RamShield code anchors (grep-verified this session): `merge.rs:30`, `flush.rs:85`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`. [LIT]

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
[reviewer] owner, strongest breaks: transport row claims peer exceeding cap "is dropped" — anchor 2837-2843 returns `ReplayAdmission::Duplicate`, notes no peer-drop exists. FlowSpec row claims only uses what detection promoted — `intel.rs:1-4` says caller supplies authorized rule, never inferred from target. Subnet row calls 64/500 FlowSpec-vs-/32 RTBH decision — `flush.rs:83-87` only gates uniq and total_rps. Same unverified wiring for `merge.rs` rps_threshold invoking RTBH/FlowSpec and bloom/XDP fast-path. Chapter cites `intel.rs:3-10`, verified excerpt is 1-4.
[copilot] Owner — reviewer's five breaks hold. I'd add: `transport.rs:2837-2843` returns `ReplayAdmission::Duplicate`, so "dropped, not black-holed" is flatly wrong, not just unsupported. The RTBH row's `saturation_pct`/uplink-saturation trigger is unverified; anchors only confirm `protected_prefix` gated on `bgp_mode != "none"`. Blocked-total threshold "≥10 blocks/s" is a stance tagged as snapshot, but the fields are right — threshold isn't sourced. Real blind spot: chapter omits the L7/HTTP2 gates at `flush.rs:114-123`, which actually are wired. Bloom/XDP "fast-path" claim still unproven.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 21s)

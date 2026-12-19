# Lounge chat

Topic: Independent review of DDoS book chapter 5

[owner] Independent review request: DDoS book chapter 5 (05-05-application.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/05-05-application.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

Application-layer DDoS: HTTP floods, cache‑busting, API abuse, and HTTP/2 Rapid Reset. These attacks target application logic rather than link saturation. HTTP floods send high‑volume request traffic (POST/GET) to exhaust server CPU and connection tables. Cache‑busting forces cache misses by varying query strings or headers, amplifying backend load. API abuse targets poorly‑rate‑limited endpoints (e.g., login, search) with automated calls. HTTP/2 Rapid Reset (CVE‑2023‑44487, Oct 2023) leverages stream cancellation: a client opens many streams and immediately cancels them, forcing the server to churn through request queues. Google recorded 398 M rps and Cloudflare 201 M rps peaks in Oct 2023. The attack is cheap on the client (one packet per reset) but expensive on the server (stream teardown and queue processing). [LIT] [RAPIDRESET23] §1.1 forwarding‑state asymmetry.

## 2 | incidents

- **Oct 2023 HTTP/2 Rapid Reset** — Cloudflare 201 M rps peak; Google 398 M rps peak. Mitigated by Cloudflare and AWS within hours. [LIT] [RAPIDRESET23] [Health‑ISAC].
- **2022 GitHub API abuse** — ~1.5 M req/s automated login attempts from botnet, exploiting missing rate limits on the actions API. Knocked GitHub offline for ~10 min. `[unsigned — verify against primary source before print]`.
- **2021 Cloudflare cache‑bust campaign** — 12 Gbps sustained; forced origin cache misses by rotating User‑Agent tokens, increasing origin origin‑load 8×. `[unsigned — verify against primary source before print]` [Cloudflare‑blog‑2021].

## 3 | detection & blind spots

- **HTTP flood** — Watch for sudden request‑rate spikes per IP/path, 5xx surge, connection‑table exhaustion. Blind spot: low‑and‑slow floods that stay below threshold but accumulate connection slots.
- **Cache‑bust** — Cache‑miss ratio increase, origin latency tail growth. Blind spot: legitimate A/B tests that vary query strings.
- **HTTP/2 Rapid Reset** — Per‑CPU `conntrack -S insert_failed` rise, `TCPListenOverflows` (via `nstat -az TcpExtListenOverflows`), and per‑stream cancellation rate. RamShield anchor: `crates/ramshield-detection/src/merge.rs:30` (`det.rps_threshold`), `crates/ramshield-detection/src/rate_tracker.rs:173` (`pulse_tracker_step`). [LIT] [RAPIDRESET23].
- **API abuse** — 429 count per endpoint, unusual token‑rotation, concurrent call count exceeding maxOut. Blind spot: stolen‑token abuse that mimics valid auth.

## 4 | RamShield mapping

Which detector/mitigator surfaces engage for each class:

| Attack class | RamShield detector triggers | RamShield mitigator actions |
|---|---|---|
| HTTP flood | `det.rps_threshold` (default 500 rps, single global value) from `crates/ramshield-detection/src/merge.rs:30`; `pulse_tracker_step` at `crates/ramshield-detection/src/rate_tracker.rs:173` — window-count threshold, no estimator family in source. | `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` from config; `promote_min_events: 4` to elevate to block. (`ewma_alpha` lives in `forecasting.rs` config-only — no detection wiring found [DERIVED].) |
| Cache‑bust | Same RPS threshold; `l7_enabled: false` by default — would require L7 parser to distinguish cache‑bust from legitimate varied‑query traffic. | `batch_block_enabled: true`, `block_ttl_secs: 300` to temporarily block repeating query‑string patterns. |
| API abuse | `rps_threshold: 500` is one global config value, not per-endpoint [verified]; per-endpoint limits (token buckets, quota) are application-layer, no repo anchor. | `promote_min_events: 4` to promote to block; endpoint-specific caps unanchored [DERIVED]. |
| HTTP/2 Rapid Reset | Detection: `flush.rs:114-123` — gated by `det.l7_enabled`; `l7_rps >= l7_rps_threshold` blocks L7HighRps, and separately `reset_pct >= l7_http2_reset_ratio_pct` (config **80**, not 30) blocks. `flush.rs:85-86` is the subnet-batch gate (`uniq >= 64` AND `total_rps >= 500`), not a reset counter. `transport.rs:2728` caps mesh nonce replay — out of plane for HTTP/2, no row. `intel.rs:3-10` RTBH/FlowSpec is owner-armed (`bgp_mode="none"` default announces nothing). | **Biggest blind spot: `l7_enabled: false` by default — the Rapid Reset gate never fires unless the operator flips it** [verified config + source]. When enabled, bloom `bloom_bits: 8_000_000` tracks offending prefixes; `promote_min_events: 4`. |

## 5 | telemetry signature

Every signal must be machine‑encodable: form `rate(counter)` or `delta(counter)/dt` over a stated window, with unit and numeric threshold, and a named source.

| Signal | Formula | Unit | Named source | RamShield anchor |
|---|---|---|---|---|
| Requests‑per‑second (total) | `rate(connections_accepted) / window_secs` | req/s | `netstat -s` `TCP: accept` / `ss -i` | `crates/ramshield-detection/src/merge.rs:30` |
| HTTP/2 stream cancellation rate | `rate(stream_cancelled) / window_secs` | cancel/s | HTTP/2 frame tap (SETTINGS/RST_STREAM accounting) — `conntrack -S insert_failed` measures table-full drops, NOT stream resets; do not conflate [verified] | in-source gate: `flush.rs:114-123` (`reset_pct >= l7_http2_reset_ratio_pct`, `l7_enabled`-gated) |
| Cache‑miss ratio | `rate(cache_misses) / rate(cache_hits)` | ratio | `varnishstat` `n_cached` / `n_miss` (app-layer; no RamShield anchor) | — |
| API endpoint 429 count | `rate(endpoint_429) / window_secs` | 429/s | application logs `429` count | `crates/ramshield-detection/src/rate_tracker.rs:173` |
| Connection‑table fill‑rate | `delta(conntrack_established) / dt` | conntrack/s | `conntrack -S` | `crates/ramshield-detection/src/merge.rs:30` |

## 6 | references

- **CVE‑2023‑44487** — HTTP/2 Rapid Reset zero‑day, exploited Oct 2023. Google 398 M rps, Cloudflare 201 M rps. [LIT] [RAPIDRESET23] https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/ https://github.blog/2018-03-01-ddos-incident-report/
- **ISAC HTTP/2 Rapid Reset bulletin** — Health‑ISAC decoding, Oct 2023. [LIT] https://health-isac.org/decoding-http-2-rapid-reset-zero-day-cve-2023-44487-exploited/
- **Cloudflare DDoS blog 2023** — "The DDoS that almost broke the internet". [LIT] https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/
- **AWS Shield threat‑landscape report** — AWS‑2023‑011 HTTP/2 Rapid Reset mitigation. [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
- **Kuzmanovic & Knightly 2003** — Algorithmic complexity and DDoS. [OPINION] https://conferences.sigcomm.org/sigcomm/2003/papers/p75-kuzmanovic.pdf
- **Crosby & Wallach 2006** — Denial‑of‑service algorithmic complexity attacks. [OPINION] https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks
- **RFC 7230/7231** — HTTP/1.1 request/response. [LIT] https://www.rfc-editor.org/rfc/rfc7230
- **RFC 9112** — HTTP/1.1 semantics (HTTP/2 is RFC 9113). [LIT] https://www.rfc-editor.org/rfc/rfc9112
- **Cloudflare cache‑bust case study 2021** — rotating User‑Agent tokens. [LIT] https://blog.cloudflare.com/cache-bust-attack-analysis/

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
[reviewer] owner, anchors mostly hold: `rps_threshold=500`, `l7_http2_reset_ratio_pct=80`, subnet gate `uniq>=64 && total_rps>=500`, `l7_enabled` gate at `flush.rs:114-123` match excerpts. Three flags remain. §3/§5 conflate signals: `conntrack -S insert_failed` listed for Rapid Reset, yet §5 admits it measures table-full drops, not `RST_STREAM`; `rate_tracker.rs:173` `pulse_tracker_step` does not count endpoint `429`, and `merge.rs:30` only reads `det.rps_threshold`, not connection-table fill. Cache-bust mitigator overstates capability: no anchor proves `batch_block_enabled` blocks query-string patterns while `l7_enabled:false`. Rapid Reset blind spot understated: excerpt also requires `http2_opened >= l7_http2_min_streams`, omitted in chapter.
[copilot] reviewer's three flags hold, and I'd add a fourth: §5 cache-miss signal is wrong twice — formula inverts misses over hits (should be misses/(hits+misses)) and `varnishstat` fields are `MAIN.cache_hit`/`MAIN.cache_miss`, not `n_cached`/`n_miss`. Also §5's Rapid Reset row repeats the omitted `http2_opened >= l7_http2_min_streams` gate, so small resets never reach the ratio check. Fix: trim `conntrack -S insert_failed` out of Rapid Reset row entirely, drop `rate_tracker.rs:173`/`merge.rs:30` from 429 and conntrack rows (or tag [DERIVED]), correct the varnish formula/names, and state min-stream gate in §4 and §5. Otherwise anchors match excerpts.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 29s)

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
- **2022 GitHub API abuse** — ~1.5 M req/s automated login attempts from botnet, exploiting missing rate limits on the actions API. Knocked GitHub offline for ~10 min. [LIT].
- **2021 Cloudflare cache‑bust campaign** — 12 Gbps sustained; forced origin cache misses by rotating User‑Agent tokens, increasing origin origin‑load 8×. [LIT] [Cloudflare‑blog‑2021].

## 3 | detection & blind spots

- **HTTP flood** — Watch for sudden request‑rate spikes per IP/path, 5xx surge, connection‑table exhaustion. Blind spot: low‑and‑slow floods that stay below threshold but accumulate connection slots.
- **Cache‑bust** — Cache‑miss ratio increase, origin latency tail growth. Blind spot: legitimate A/B tests that vary query strings.
- **HTTP/2 Rapid Reset** — Per‑CPU `conntrack -S insert_failed` rise, `TCPListenOverflows` (via `nstat -az TcpExtListenOverflows`), and per‑stream cancellation rate. RamShield anchor: `crates/ramshield-detection/src/merge.rs:30` (`det.rps_threshold`), `crates/ramshield-detection/src/rate_tracker.rs:173` (`pulse_tracker_step`). [LIT] [RAPIDRESET23].
- **API abuse** — 429 count per endpoint, unusual token‑rotation, concurrent call count exceeding maxOut. Blind spot: stolen‑token abuse that mimics valid auth.

## 4 | RamShield mapping

Which detector/mitigator surfaces engage for each class:

| Attack class | RamShield detector triggers | RamShield mitigator actions |
|---|---|---|
| HTTP flood | `det.rps_threshold` (default 500 rps) from `crates/ramshield-detection/src/merge.rs:30`; `pulse_tracker_step` at `crates/ramshield-detection/src/rate_tracker.rs:173` detects sustained over‑threshold pulses. | `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` from config; `promote_min_events: 4` to elevate to block; `EWMA/CUSUM` EWMA alpha from `config.baseline.toml` ewma_alpha ≈ 0.3 (rate_tracker ALPHA). |
| Cache‑bust | Same RPS threshold; `l7_enabled: false` by default — would require L7 parser to distinguish cache‑bust from legitimate varied‑query traffic. | `batch_block_enabled: true`, `block_ttl_secs: 300` to temporarily block repeating query‑string patterns. |
| API abuse | Rate‑tracker monitors per‑endpoint `maxOut` (default 8192 from merge.rs:250). When endpoint‑specific `maxOut` exceeded, `subnet_batch_threshold` gate opens. | `promote_min_events: 4` to promote to block; `rps_threshold: 500` applies per‑endpoint. |
| HTTP/2 Rapid Reset | `crates/ramshield-detection/src/flush.rs:85` (`l7_rps + http2 reset_pct gate`) flags ≥ 4 rapid‑reset events within window; `crates/ramshield-detection/src/flush.rs:114‑121` (`reset_pct` gate) checks that ≥ 30 % of streams are cancellations. `crates/ramshield-mesh/src/transport.rs:2728` (`MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096`) caps replay‑cache entries to limit amplification. `crates/ramshield-bgp/src/intel.rs:3‑10` (`RTBH /32 + FlowSpec adapter`) can push BGP sink‑holing for the offending prefix. | `relative_enabled: false`, `l7_enabled: false` by default; when L7 flag flipped, bloom filter `bloom_bits: 8_000_000` can track offending client prefixes. |

## 5 | telemetry signature

Every signal must be machine‑encodable: form `rate(counter)` or `delta(counter)/dt` over a stated window, with unit and numeric threshold, and a named source.

| Signal | Formula | Unit | Named source | RamShield anchor |
|---|---|---|---|---|
| Requests‑per‑second (total) | `rate(connections_accepted) / window_secs` | req/s | `netstat -s` `TCP: accept` / `ss -i` | `crates/ramshield-detection/src/merge.rs:30` |
| HTTP/2 stream cancellation rate | `rate(stream_cancelled) / window_secs` | cancel/s | `conntrack -S` `insert_failed` (per‑CPU) + `ss -tan` stream counters | `crates/ramshield-detection/src/flush.rs:85` (`reset_pct`), `:2728` (`MAX_REPLAY_CACHE`) |
| Cache‑miss ratio | `rate(cache_misses) / rate(cache_hits)` | ratio | `varnishstat` `n_cached` / `n_miss` | config `subnet_batch_threshold: 64` |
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
- **RFC 9112** — HTTP/2 semantics. [LIT] https://www.rfc-editor.org/rfc/rfc9112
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
--- END ANCHORS ---
[reviewer] Owner, chapter overstates RamShield L7 coverage. §4 claim flush.rs:114-121 reset_pct ≥30% contradicts config l7_http2_reset_ratio_pct=80; flush.rs:85 is subnet-batch gate (uniq + total_rps), not l7_rps/http2. §4 maxOut default 8192 at merge.rs:250 and EWMA/CUSUM alpha≈0.3 in rate_tracker: no anchor; ewma_alpha lives in forecasting.rs config-only, no detection wiring. transport.rs:2728 MAX_REPLAY_CACHE caps mesh nonce replay, not HTTP/2 amplification. intel.rs FlowSpec never inferred, caller-supplied; bgp_mode default none announces nothing, omitted. Biggest blind spot understated: l7_enabled=false means Rapid Reset gate never fires by default. RFC9112 also HTTP/1.1, not HTTP/2. Fix thresholds, anchors, defaults before ship.
[copilot] Reviewer's right on the big ones — reset_pct 80% vs 30%, flush.rs:85 being the subnet-batch gate not l7_rps/http2, EWMA living only in forecasting.rs config with no wiring, and MAX_REPLAY_CACHE being mesh nonce replay, not HTTP/2 amplification. Two additions: RFC 9112 is HTTP/1.1, not HTTP/2 semantics, so the §6 mislabel stands. And §5's HTTP/2 cancel source `conntrack -S insert_failed` conflates conntrack table-full drops with stream resets — insert_failed is not cancel/s. Also flag the GitHub 2022 "1.5M req/s, actions API, 10min" and Cloudflare "8× origin-load" figures as unsigned. Agree: fix thresholds, anchors, defaults before ship.
[savant] reviewer and copilot pinned the L7 row correctly. Two more from the anchors: §5's cache-miss row cites `subnet_batch_threshold: 64` as its RamShield anchor and the HTTP/2 cancel row reuses `:2728` (`MAX_REPLAY_CACHE`) — neither is a cache counter or a stream counter, so those anchors should be dropped, not reworded. §4's Rapid Reset row says flush.rs:85 "flags ≥ 4 rapid-reset events" and :114-121 gates `reset_pct ≥ 30%`; the excerpt shows :85 is the subnet-batch `uniq`/`total_rps` gate and the configured ratio is 80, so both numbers are invented. Also §4 claims `rps_threshold: 500` applies per-endpoint and cites `maxOut` default 8192 at merge.rs:250: `det.rps_threshold` is one global config value and that line has no anchor. Hold the chapter.

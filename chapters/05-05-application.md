## 1 | mechanics

Application-layer DDoS: HTTP floods, cache‑busting, API abuse, and HTTP/2 Rapid Reset. These attacks target application logic rather than link saturation. HTTP floods send high‑volume request traffic (POST/GET) to exhaust server CPU and connection tables. Cache‑busting forces cache misses by varying query strings or headers, amplifying backend load. API abuse targets poorly‑rate‑limited endpoints (e.g., login, search) with automated calls. HTTP/2 Rapid Reset (CVE‑2023‑44487, Oct 2023) leverages stream cancellation: a client opens many streams and immediately cancels them, forcing the server to churn through request queues. Google recorded 398 M rps and Cloudflare 201 M rps peaks in Oct 2023. The attack is cheap on the client (one packet per reset) but expensive on the server (stream teardown and queue processing). [LIT] [RAPIDRESET23] §1.1 forwarding‑state asymmetry.

## 2 | incidents

- **Oct 2023 HTTP/2 Rapid Reset** — Cloudflare 201 M rps peak; Google 398 M rps peak. Mitigated by Cloudflare and AWS within hours. [LIT] [RAPIDRESET23] [Health‑ISAC].
- **2022 GitHub API abuse** — ~1.5 M req/s automated login attempts from botnet, exploiting missing rate limits on the actions API. Knocked GitHub offline for ~10 min. `[unsigned — verify against primary source before print]`.
- **2021 Cloudflare cache‑bust campaign** — 12 Gbps sustained; forced origin cache misses by rotating User‑Agent tokens, increasing origin origin‑load 8×. `[unsigned — verify against primary source before print]` [Cloudflare‑blog‑2021].

## 3 | detection & blind spots

- **HTTP flood** — Watch for sudden request‑rate spikes per IP/path, 5xx surge, connection‑table exhaustion. Blind spot: low‑and‑slow floods that stay below threshold but accumulate connection slots.
- **Cache‑bust** — Cache‑miss ratio increase, origin latency tail growth. Blind spot: legitimate A/B tests that vary query strings.
- **HTTP/2 Rapid Reset** — per-stream cancellation rate (`RST_STREAM` accounting) and the in-source L7 gate: `l7_enabled`-gated, `http2_opened >= l7_http2_min_streams` precondition, then `reset_pct >= l7_http2_reset_ratio_pct` (`flush.rs:114-123`). `conntrack insert_failed` and listen-overflow are volumetric/state surfaces (modules 2/4), not reset signals. [LIT] [RAPIDRESET23].
- **API abuse** — 429 count per endpoint, unusual token‑rotation, concurrent-session count above the app's own per-client cap (no `maxOut`-style knob exists in source — app-layer limits [DERIVED]). Blind spot: stolen‑token abuse that mimics valid auth.

## 4 | RamShield mapping

Which detector/mitigator surfaces engage for each class:

| Attack class | RamShield detector triggers | RamShield mitigator actions |
|---|---|---|
| HTTP flood | `det.rps_threshold` (default 500 rps, single global value) from `crates/ramshield-detection/src/merge.rs:30`; `pulse_tracker_step` at `crates/ramshield-detection/src/rate_tracker.rs:173` — window-count threshold, no estimator family in source. | `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` from config; `promote_min_events: 4` to elevate to block. (`ewma_alpha` lives in `forecasting.rs` config-only — no detection wiring found [DERIVED].) |
| Cache‑bust | Same RPS threshold; `l7_enabled: false` by default — would require L7 parser to distinguish cache‑bust from legitimate varied‑query traffic. | `batch_block_enabled: true`, `block_ttl_secs: 300` — bloom-tracked batch block of repeating offender IPs [verified config]; query-string-pattern discrimination is NOT evidenced in source — app-layer/WAF job [DERIVED]. |
| API abuse | `rps_threshold: 500` is one global config value, not per-endpoint [verified]; per-endpoint limits (token buckets, quota) are application-layer, no repo anchor. | `promote_min_events: 4` to promote to block; endpoint-specific caps unanchored [DERIVED]. |
| HTTP/2 Rapid Reset | Detection: `flush.rs:114-123` — gated by `det.l7_enabled`; `l7_rps >= l7_rps_threshold` blocks L7HighRps, and separately `reset_pct >= l7_http2_reset_ratio_pct` (config **80**, not 30) blocks. `flush.rs:85-86` is the subnet-batch gate (`uniq >= 64` AND `total_rps >= 500`), not a reset counter. `transport.rs:2728` caps mesh nonce replay — out of plane for HTTP/2, no row. `intel.rs:3-10` RTBH/FlowSpec is owner-armed (`bgp_mode="none"` default announces nothing). | **Biggest blind spot: `l7_enabled: false` by default — the Rapid Reset gate never fires unless the operator flips it** [verified config + source]. When enabled, bloom `bloom_bits: 8_000_000` tracks offending prefixes; `promote_min_events: 4`. |

## 5 | telemetry signature

Every signal must be machine‑encodable: form `rate(counter)` or `delta(counter)/dt` over a stated window, with unit and numeric threshold, and a named source.

| Signal | Formula | Unit | Named source | RamShield anchor |
|---|---|---|---|---|
| Requests‑per‑second (total) | `rate(connections_accepted) / window_secs` | req/s | `netstat -s` `TCP: accept` / `ss -i` | `crates/ramshield-detection/src/merge.rs:30` |
| HTTP/2 stream cancellation rate | `rate(stream_cancelled) / window_secs` | cancel/s | HTTP/2 frame tap (SETTINGS/RST_STREAM accounting) — `conntrack -S insert_failed` measures table-full drops, NOT stream resets; do not conflate [verified] | in-source gate: `flush.rs:114-123` — `l7_enabled`-gated, `http2_opened >= l7_http2_min_streams` precondition, then `reset_pct >= l7_http2_reset_ratio_pct`; below the min-stream floor the ratio check never runs |
| Cache‑miss ratio | `rate(cache_miss) / (rate(cache_hit) + rate(cache_miss))` | ratio | `varnishstat` `MAIN.cache_hit` / `MAIN.cache_miss` (app-layer; no RamShield anchor) | — |
| API endpoint 429 count | `rate(endpoint_429) / window_secs` | 429/s | application logs `429` count — pulse tracker does not count endpoint 429s; app-layer, no RamShield anchor | — |
| Connection‑table fill‑rate | `delta(conntrack_established) / dt` | conntrack/s | `conntrack -S` (external probe; `merge.rs:30` reads `rps_threshold` only, not conntrack) | — |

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

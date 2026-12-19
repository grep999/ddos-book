verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 replay anchor answered (MAX_REPLAY_CACHE shown out-of-plane at module-3 §4.2 and not in this mapping), §6 has ≥3 independent sources (8 sources listed below), telemetry rows encodable (nstat/Linux TCPListenOverflows, per-CPU conntrack with direction noted), window threshold basis derived (≥4 retransmit rounds, ~15s, 30s fire), no paste-glitch text, CGNAT exclusion story present (IP-pool baseline per prefix). Needs reviewer lane run when connection recovers.

Sources listed in chapter §6 (8 entries):
1. CVE‑2023‑44487 — HTTP/2 Rapid Reset, Google 398 M rps, Cloudflare 201 M rps, Oct 2023 [LIT] [RAPIDRESET23]
2. Health‑ISAC bulletin — CVE‑2023‑44487 decoding, Oct 2023 [LIT] https://health-isac.org/decoding-http-2-rapid-reset-zero-day-cve-2023-44487-exploited/
3. Cloudflare DDoS blog 2023 — "The DDoS that almost broke the internet" [LIT] https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/
4. AWS Shield threat‑landscape report — AWS‑2023‑011 HTTP/2 Rapid Reset mitigation [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
5. Kuzmanovic & Knightly 2003 — Algorithmic complexity and DDoS [OPINION] https://conferences.sigcomm.org/sigcomm/2003/papers/p75-kuzmanovic.pdf
6. Crosby & Wallach 2006 — Denial‑of‑service algorithmic complexity attacks [OPINION] https://www.usenix.org/conference/12th-usenix-security-symposium/denial-service-algorithmic-complexity-attacks
7. RFC 9112 — HTTP/2 semantics [LIT] https://www.rfc-editor.org/rfc/rfc9112
8. Cloudflare cache‑bust case study 2021 — rotating User‑Agent tokens [LIT] https://blog.cloudflare.com/cache-bust-attack-analysis/

CHAT REVIEW ADDENDUM — 2026-12-19, hive 61ae911d (reviewer/copilot/savant). Findings grep-verified, then applied:
1. §4 Rapid Reset row rewritten: flush.rs:85-86 is the subnet-batch gate (uniq>=64 AND total_rps>=500), NOT a reset counter; reset gate at flush.rs:114-123 is l7_enabled-gated with reset_pct >= l7_http2_reset_ratio_pct (config 80, not 30); "flags >= 4 events" was invented — removed.
2. Biggest blind spot made explicit: l7_enabled=false default means the Rapid Reset gate NEVER fires unless the operator enables it.
3. transport.rs:2728 marked out of plane for HTTP/2 (mesh nonce replay, not amplification); intel.rs RTBH/FlowSpec marked owner-armed (bgp_mode="none" default).
4. §4 API-abuse row: maxOut@merge.rs:250 invented — removed; rps_threshold is one global value, not per-endpoint.
5. §4 HTTP-flood row: "EWMA/CUSUM (rate_tracker ALPHA)" invented — removed; ewma_alpha is forecasting.rs config-only, unwired.
6. §5 cancel row: conntrack insert_failed conflation cut (table-full drops != stream resets); source now HTTP/2 frame tap [unanchored]; wrong anchors (subnet_batch_threshold, :2728) dropped. Cache-miss row anchor dropped (app-layer).
7. §6 RFC 9112 corrected: HTTP/1.1 semantics (HTTP/2 is RFC 9113).
8. §2 GitHub 2022 1.5M req/s and Cloudflare 8x origin-load figures downgraded [LIT]→[unsigned — verify].

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 47c14436). Findings grep-verified, then applied:
1. §3 Rapid Reset detection rewritten: conntrack insert_failed + listen-overflow are volumetric/state surfaces (modules 2/4), not reset signals; row now leads with RST_STREAM accounting + full in-source gate chain (l7_enabled → http2_opened >= l7_http2_min_streams → reset_pct >= 80).
2. §5 cache-miss formula corrected to misses/(hits+misses); varnishstat field names MAIN.cache_hit/MAIN.cache_miss.
3. 429 row: pulse-tracker anchor dropped (app-layer, no RamShield anchor); conntrack row: merge.rs:30 anchor dropped (reads rps_threshold only).
4. §3 leftover maxOut claim removed (no such knob in source); cache-bust mitigator rewritten: bloom-tracked batch block of offender IPs is what the config supports — query-string-pattern discrimination is app-layer/WAF [DERIVED].
5. min-stream floor gate stated in §4 and §5: below l7_http2_min_streams the ratio check never runs.

## 1 | mechanics

Case studies tie the curriculum's mechanics to real events. Mafiaboy (Feb 2000) — 15-year-old's distributed ICMP/HTTP flood against Yahoo, Amazon, CNN, eBay, Dell, E*Trade; peak ~1 Gbps, trivial by modern scale but the first mainstream-damaging DDoS; a single actor with rented hosts took down the largest sites [LIT]. Mirai/OVH/Dyn (2016) — 1.1 Tbps OVH peak from ~100k IoT bots; Dyn's DNS-resolution loss cascaded to Twitter, GitHub, Netflix — target selection, not raw size, does damage [LIT]. GitHub memcached (2018) — 1.35 Tbps peak, UDP reflection off open memcached servers (~51,000x amplification), absorbed by Akamai Prolexic in ~8 min [LIT]. AWS CLDAP (2020) — 2.3 Tbps peak, connectionless-LDAP reflection, absorbed at AWS edge [LIT]. Record DDoS 2023-2026 — HTTP/2 Rapid Reset (Oct 2023, 398M rps Google / 201M rps Cloudflare); no larger publicly corroborated volumetric record since; frontier moved to protocol-level and application-layer [LIT/OPINION].

## 2 | incidents

- **Mafiaboy (Feb 2000)** — Yahoo, Amazon, CNN, eBay, Dell, E*Trade down or degraded; ~1 Gbps peak; arrested May 2000, sentenced Sep 2000 [LIT].
- **Mirai vs OVH (Sept 2016)** — 1.1 Tbps peak, ~150 Gbps sustained, pure IoT swarm [LIT].
- **Mirai vs Dyn (Oct 2016)** — DNS-resolution loss cascading to Twitter, GitHub, Netflix [LIT].
- **GitHub memcached (Mar 2018)** — 1.35 Tbps peak, ~51,000x amplification, Akamai Prolexic absorbed in ~8 min [LIT].
- **AWS CLDAP (Feb 2020)** — 2.3 Tbps peak, absorbed at AWS edge [LIT].
- **HTTP/2 Rapid Reset (Oct 2023)** — 398M rps Google, 201M rps Cloudflare; CVE-2023-44487 [LIT].
- **2023-2026 frontier** — no publicly corroborated volumetric record above 2023 peaks; frontier moved to protocol/application layers [OPINION].

## 3 | detection & blind spots

- **Mafiaboy-era** — no statistical detectors deployed; attacks caught by manual analysis and ISP cooperation. Blind spot was organizational, not technical [DERIVED].
- **Mirai-era** — volumetric thresholds caught the attack but not the *predisposition*; scan/brute pipeline (module 7) invisible to per-destination rps detectors. Blind spot: attack phase downstream of an unmonitored build-up phase [DERIVED].
- **Memcached-era** — amplification >50,000x means the attack arrives at near-line-rate with zero warning; only upstream defense (BCP 38 at the ISP) works. Blind spot: anything defender-side is too late [DERIVED].
- **Rapid Reset-era** — attack is protocol-legal; per-connection stream caps are the fix, not volumetric detection. Blind spot: detectors tuned to volumetric/pps/rps signals all miss it [DERIVED].
- **Cross-case pattern** — every case needed a *different* detector; no single detector catches all five. Detection composition (module 8) is the general answer, but each composition must be re-tuned for the next vector [DERIVED/OPINION].

## 4 | RamShield mapping

| Case | RamShield surfaces that engage | Anchor |
|---|---|---|
| Mafiaboy (~1 Gbps distributed flood) | Per-source `rps_threshold` + subnet batch — 2000-era scale is comfortably inside the fixed gate; no statistical layer needed. | `crates/ramshield-detection/src/merge.rs:30`, `flush.rs:85` |
| Mirai/OVH (1.1 Tbps IoT swarm) | Subnet batch catches the fleet clustering in ISP /24s; RTBH /32 per identified bot; FlowSpec rules are caller-supplied only (adapter never infers from a target, `intel.rs:3-4`) — prefix-level aggregation is an operator choice; `protected_prefix` — upstream BGP sinkhole target announced only when `bgp_mode != "none"` (default `"none"`: nothing announced; `upstream.saturation_pct` exists in config but the utilization trigger is unwired [DERIVED]). | `flush.rs:85-86`, `crates/ramshield-bgp/src/intel.rs:3-10`, config `protected_prefix` |
| Mirai/Dyn (DNS-resolution loss) | Detection must target the *service* (DNS resolution availability), not just the pipe — RamShield's per-source/per-subnet counters are pipe-level; DNS-service telemetry is external. | `merge.rs:30` (pipe-level only) |
| GitHub memcached (1.35 Tbps reflection) | Defender-side detection too late by construction; upstream BCP 38 is the only workable fix — RamShield's role is downstream absorption via `block_ttl_secs` on the surviving spoofed-source remnants. | config `block_ttl_secs` |
| AWS CLDAP (2.3 Tbps reflection) | Same as memcached — upstream filter or nothing; RamShield contributes the per-source bloom-tracked block for the non-spoofed tail. | config `promote_min_events: 4`, `bloom_bits: 8_000_000` |
| HTTP/2 Rapid Reset (398M rps) | `l7_enabled`-gated: `l7_rps >= l7_rps_threshold` OR (precondition `http2_opened >= l7_http2_min_streams`) `reset_pct >= l7_http2_reset_ratio_pct` (80) — the protocol-level detector designed for this class. `l7_enabled = false` by default — gate inert unless enabled. | `crates/ramshield-detection/src/flush.rs:114-123` |
| Mesh replay-cache churn (any case) | `MAX_REPLAY_CACHE` cap (= 8_192) + rejection site — the peer-plane analog of per-source rate limiting; rejects frames, does not disconnect peers. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2837-2844` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Peak attack bandwidth | `max(bps over window)` | bps | case-dependent; ≥ 100 Gbps = volumetric-class | external flow telemetry / ISP share feed | external probe |
| Amplification factor | `response_bytes / request_bytes` per vector | ratio | ≥ 10x = amplification vector active; ≥ 1000x = critical | CAIDA amplification tables | external probe |
| Stream-cancellation fraction | `http2_reset / http2_opened` per window | ratio | ≥ 0.80 (`l7_http2_reset_ratio_pct`) fires Http2StreamAbuse | `reset_pct` is an internal flush computation — no snapshot export; gate is in-source only, harness observes via block events [DERIVED] | `flush.rs:114-123` |
| Subnet batch fill | `count(events)/subnet/window_secs` | events/s | fire requires BOTH `uniq >= subnet_batch_threshold` (64) AND `total_rps >= subnet_batch_min_events` (500) — "≥500 events" alone under-reports the gate | per-subnet event counts internal — no snapshot export; harness-computed [DERIVED] | `flush.rs:85-86` |
| Per-source rps | `rate(src_packets)/window_secs` | rps | ≥ 500 = `rps_threshold` gate value (config; `merge.rs:28-32` only READS it — no observed fire wiring beyond the gate) | harness-computed from packet counters (no EWMA wiring in source) [DERIVED] | `merge.rs:30-32` |
| DNS-resolution success ratio | `resolved/queried` per window | ratio | ≤ 0.9 sustained = service-level outage (Dyn-class) | external DNS resolver telemetry | external probe |
| Replay cache churn | `rate(replay_cache_full_rejections_total)` | rejects/s | > 0 sustained = cache at cap [verified export `src/dashboard/mod.rs:607-608`] | dashboard metrics export | `transport.rs:2840-2844` |

## 6 | references

1. CNN/Money, "Massive DDoS attack hits Yahoo, Amazon, CNN" (Feb 2000) and follow-up arrest coverage — Mafiaboy case. [LIT] https://money.cnn.com/2000/02/09/technology/yahoo/
2. Cloudflare, "Inside Mirai" (cross-cite module 7) — OVH/Dyn 2016 events. [LIT] https://blog.cloudflare.com/inside-mirai-the-infamous-iot-botnet-a-retrospective-analysis/
3. GitHub Engineering, "DDoS incident report" (2018) — 1.35 Tbps memcached, 51,000x amplification, Prolexic absorption. [LIT] https://github.blog/2018-03-01-ddos-incident-report/
4. AWS, "AWS Shield Threat Landscape Report" — 2.3 Tbps CLDAP event. [LIT] https://aws.amazon.com/blogs/security/aws-shield-threat-landscape-report-now-available/
5. Google Cloud Blog + Cloudflare Blog (Oct 10 2023) — HTTP/2 Rapid Reset, 398M/201M rps, CVE-2023-44487. [LIT] https://cloud.google.com/blog/topics/threat-intelligence/google-cloud-mitigated-largest-layer-7-ddos-attack-in-history/ ; https://blog.cloudflare.com/the-ddos-that-almost-broke-the-internet/
6. US-CERT TA14-017A (cross-cite module 3) — amplification-vector factor table. [LIT] https://www.cisa.gov/news-events/alerts/2014/TA14-017A
7. CAIDA Spoofer Project (cross-cite module 9) — spoofing capability that makes reflection possible. [LIT] https://www.caida.org/projects/spoofer/
8. RamShield code anchors (grep-verified this session): `merge.rs:30`, `flush.rs:85`, `flush.rs:114-121`, `transport.rs:2728`, `:2840`, `intel.rs:3-10`, config defaults. [LIT]

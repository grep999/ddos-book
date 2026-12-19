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
| RTBH /32 + FlowSpec adapter | BGP mitigation layer — sink-hole per identified source; the adapter carries ONLY caller-supplied rules (`intel.rs:3-4` — FlowSpec/RTBH never inferred from a target); which detection outputs feed rule generation is unwired [DERIVED]. | `crates/ramshield-bgp/src/intel.rs:3-10` |
| `protected_prefix` | Upstream BGP sinkhole target — announced only when `bgp_mode != "none"` (default `"none"` and `protected_prefix = ""`: nothing announced). `upstream.saturation_pct` exists in config (default 90) but the uplink-saturation trigger wiring is not traced [DERIVED]. | config `protected_prefix` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — a DETECTION gate (`uniq >= 64` AND `total_rps >= 500`, `flush.rs:85-86`); whether a /24 gets FlowSpec vs per-/32 RTBH is an upstream/operator decision, not this gate's output [DERIVED]. | `crates/ramshield-detection/src/flush.rs:85-86` |
| `block_ttl_secs: 300`, `batch_block_enabled: true` | Batch block actuator — bloom-tracked temporary block of repeating offender IPs [verified config]; pattern-level discrimination is not evidenced in source. | config defaults |
| `promote_min_events: 4`, `bloom_bits: 8_000_000` | Promotion into bloom-tracked block set — a filter in the detection pipeline; the claim that the XDP/eBPF layer consumes it is not traced [DERIVED]. | config defaults |
| L7 gate | `flush.rs:114-123` — `l7_enabled`-gated; `l7_rps >= l7_rps_threshold` and (precondition `http2_opened >= l7_http2_min_streams`) `reset_pct >= l7_http2_reset_ratio_pct` — the wired application-layer mitigation surface this chapter otherwise omits. | `crates/ramshield-detection/src/flush.rs:114-123` |
| `MAX_REPLAY_CACHE` = MAX_RECOVERY_FRAMES + 4_096 (= 8_192 entries); rejection at `:2837-2844` | Mesh peer-plane cap — duplicate-nonce check runs BEFORE the cap check; over-cap arrivals get `ReplayAdmission::CacheFull` (reject + `REPLAY_CACHE_FULL_REJECTIONS` counter). NO peer-drop exists in transport.rs — "peer dropped" was wrong; the cap rejects frames, it does not disconnect peers [verified]. | `crates/ramshield-mesh/src/transport.rs:2728`, `:2837-2844` |
| `rps_threshold: 500`, `rate_window_secs: 10` | Detection feed — `merge.rs:30-31` reads these into the merge path; the claim that this gate decides *when* to invoke RTBH/FlowSpec is unwired [DERIVED]. | `crates/ramshield-detection/src/merge.rs:30-31` |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| RTBH announcements | `count(rtbh_announcements)/hour` | ann/h | ≥ 5/h sustained = attack pressure | no BGP metric export exists in the metrics crate — harness-computed from BGP audit log [DERIVED] | `intel.rs:3-10` |
| FlowSpec rule count | `count(flowspec_rules)` | rules | ≥ 100 rules = sustained mitigation load | no `flowspec_rule_count` export found in crates — harness-computed from BGP session state [DERIVED] | `intel.rs:3-10` |
| BGP convergence lag | `max(rule_add → upstream_ack latency)` | ms | ≥ 30 s = FlowSpec slower than attack | BGP session log timestamps | external probe |
| Blocked total | `rate(blocked_total)` | blocks/s | ≥ 10 blocks/s over 60 s = fleet-scale attack — the THRESHOLD is an unsourced stance [DERIVED]; the fields are verified exports | RamShield snapshot `blocked_total` + `promotions` (both verified DashboardSnapshot fields) | threshold: stance [DERIVED] |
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

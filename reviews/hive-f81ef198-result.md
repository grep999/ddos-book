# Lounge chat

Topic: Adversarially grade this book chapter (module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC). PASS only if: mechanics correct, parameters/math verifiable, at least 3 sources, blind spots covered, RamShield mapping real (file:line plausible), telemetry signature encodable. Return your verdict as the FIRST word (PASS or FAIL) followed by findings.

CHAPTER:
## 1 | mechanics

**1.1 The mechanism.** Reflection is a three-party exchange read as two. The attacker sends a small request to a third-party server with a **spoofed source address equal to the victim's**; the server's response — legitimately generated, and often orders of magnitude larger than the request — lands on the victim, which sees traffic from thousands of uninvolved hosts. Two independent multipliers compound: **reflection** (the attacker never receives the traffic, so there is no return path to filter or attribute) and **amplification factor** `A = response_bytes / request_bytes` [LIT — US-CERT TA14-017A]. The handshake-free half is what makes the class cheap, not the factor: no state is opened anywhere the attacker owns [DERIVED].

**1.2 The factor table and its two traps.** Published ceilings, all `response/request`, all attacker-controlled via query construction [LIT — TA14-017A except memcached]:

| Reflector | Port | `A` (up to) | Kill switch |
|---|---|---|---|
| DNS (ANY/DNSSEC) | 53 | ~54× (legacy 70–179× figures predate qname-minimization and EDNS sizing — one set only: TA14-017A) | restrict recursion, RRL |
| NTP (`monlist`) | 123 | up to ~556× (TA14-017A range 206–556 — the "200–500" and "556" figures are the same source's range and ceiling; one citation, no mixing) | vendors removed `monlist` (2014) |
| CLDAP | 389 | ~70× | LDAP-side: restrict anonymous/UDP search |
| SSDP (`M-SEARCH`) | 1900 | ~30× | filter at CPE |
| CharGen | 19 | ~358× | disable service |
| memcached (UDP) | 11211 | ~51,000× | disable UDP listener |

Trap 1: `A` is a **many-packet** property for memcached — megabyte value-payload responses split across frames; per-packet size checks pass while the aggregate is enormous [DERIVED]. Trap 2: the peak-damage currency differs by protocol — memcached sets byte records, while CLDAP's 2023 event set a **packet-rate** record (~398 Mpps, joint vendor disclosure, Oct 2023 `[verify]`): a ~70× factor times enormous request pps. Aggregation must track packets and bytes **separately** — byte-only or pps-only detectors each miss one class [DERIVED].

**1.3 Denominator problem (stated by the notes, kept).** At line rate the defender sees headers and lengths, not payload, so true `A` is not computable at the victim. `bytes-out per packet-out` is the cheap invariant — protocol-agnostic, needs no payload, catches memcached's single-digit request pps without a per-vector threshold. Factor belongs in triage logs, not dataplane decisions [DERIVED].

**1.4 Prerequisites are enumerable and strict** [LIT, DERIVED]: source-spoofing capability (BCP 38 — **unfixed**, not merely "not yet adopted"; there is no enforcement mechanism upstream), a reachable open UDP service population, and a response larger than the request. Remove any one and the class collapses.

**1.5 QUIC is the null case.** RFC 9000 §8.1: address validation plus the 3× anti-amplification limit (no more than 3× received bytes until the address validates) make QUIC structurally a non-reflector. Its abuse potential is state/certificate workload, not volume amplification [LIT — RFC 9000 §8.1; DERIVED].

## 2 | incidents

| Date | Incident | Vector | Peak | Kill switch that ended it | Source |
|---|---|---|---|---|---|
| 2013-03 | Spamhaus | DNS reflection, open resolvers | ~300 Gbps | open-recursion restrictions + anycast absorption | Cloudflare [SPAMHAUS13] |
| 2014-02 | NTP `monlist` wave | NTP reflection | ~400 Gbps class | ntp 4.2.7p26 dropped `monlist` | [LIT] |
| 2016-10 | Dyn | Mirai botnet, direct path | ~1.2 Tbps | (DNS provider outage; not a protocol kill) | [DYN16] |
| 2018-02 | GitHub | memcached UDP/11211 | 1.35 Tbps, 126.9 Mpps | UDP off by default (memcached ≥1.5.6/1.6) | [GITHUB18] |
| 2020-02 | AWS | CLDAP reflection (389), 3 days | 2.3 Tbps | LDAP-side config (population decays, not gone) | [SHIELD20] |
| 2023-10 | Joint disclosure | CLDAP reflection | ~398 Mpps packet-rate record | (population live — config census) | [M3-PPS23, verify] |
| — | QUIC | (empty by design) | — | RFC 9000 §8.1 anti-amplification | [RFC9000] |

**2.2 What the ladder shows.** 300 Gbps → 1.35 Tbps took five years and one new protocol (`A` ≈ 51,000×); the packet-rate record took five more and a counted-in-packets framing. Open-resolver/service-population count × per-node output is the whole terabit story: modest botnet or none, big pipes [DERIVED]. The 2018 event's arithmetic: `1.35e12 / 126.9e6 ≈ 1330 B` mean frame. Postures that held: anycast absorption, TCP pivot for DNS. The class did not end — it moved to whichever protocol still has an open UDP service with `A > 1` [DERIVED].

## 3 | detection & blind spots

**3.1 Response-size asymmetry — the primary signal and its false positive.** Reflection floods show ingress-dominated UDP at the victim. Legit DNSSEC resolvers, however, emit responses up to and beyond 4096 bytes on UDP — a raw "large inbound UDP datagram" detector false-positives on any validating resolver population [DERIVED]. The row is only encodable **per-service with a size baseline**: ARM against a 1 h trailing baseline of the dst:53 size distribution, excluding the current window (module-1 baseline rules). Without it, the row is a false-positive generator.

**3.2 Packet-rate and byte-rate are separate currencies (the CLDAP lesson).** `A ≈ 70×` at ~398 Mpps: tiny requests, enormous count. Mean-frame-only detectors see a normal stream; byte-only detectors see a busy link. Track `pps` and `bps` as **independent series**, flag the joint deviation [DERIVED].

**3.3 Per-packet size checks are evaded by construction.** Fragmented reflected payload fits the per-datagram baseline while the aggregate stays huge (evasion claim marked **untested** — validate the port-53 fragment-reflectance case first, since it defeats the ACL story). Detection aggregates by 5-tuple or `(src-prefix, dst, proto)` **over a window**, never per-packet. Window state across line cards: hash the 5-tuple to a card-local bucket, reconcile at the fabric edge; reconciliation latency is part of detection latency [DERIVED].

**3.4 Vantage and attribution.** `A` is not measurable from the victim — it needs reflector-side flow records (module-2 §3.3(e)). Anycast scrubbing sees its own slice only; per-vantage rate limits miss distributed reflection [DERIVED]. Measurement-location constraint, not a tuning problem.

**3.5 QUIC state abuse has no telemetry arm yet.** Certificate/state workload abuse arrives as valid QUIC handshakes — indistinguishable from load by size or rate. Named as a gap, not papered over: no signal in §5 claims it [DERIVED].

## 4 | RamShield mapping

| Surface | Anchor | status |
|---|---|---|
| Coarse response-rate gate | `det.rps_threshold` — `crates/ramshield-detection/src/merge.rs:30` | `[verified: grep at HEAD]` |
| Subnet-batch window | `subnet_batch_threshold` — `crates/ramshield-detection/src/flush.rs:85` | `[verified: grep at HEAD]` |
| Pulse accumulation | `merge.rs:250` call / `rate_tracker.rs:173` def | `[verified: grep at HEAD]` |
| L7 gate | `l7_rps` + `http2 reset_pct` — `crates/ramshield-detection/src/flush.rs:114-121` — **out of scope for UDP reflection; only the `l7_rps` arm could ever engage, and not here** | `[verified: grep at HEAD]` |
| RTBH / FlowSpec | never infers ports — `crates/ramshield-bgp/src/intel.rs:3-10` | `[verified: grep at HEAD]` |
| XDP drop | `crates/ramshield-xdp/ramshield-xdp-bpf/src/main.rs:416` (`XDP_DROP`), classifier `:94` | `[verified: grep at HEAD]` |
| Protected-prefix floor | `crates/ramshield-enforcement/src/service/enforce.rs:331`, setter `crates/ramshield-detection/src/lib.rs:16` | `[verified: grep at HEAD]` — intentionally **not mapped**: reflected UDP terminates at the edge ingress plane; the floor governs block-admission of *locally originated* enforcement actions, not this class |
| Entropy tracker | no anchor | `[unanchored]` |

**4.1 Classification lives entirely on the detector side.** `intel.rs:3-10` never infers ports — DNS/NTP/memcached/CLDAP/QUIC protocol attribution cannot come from the BGP layer. The detector classifies (by source-port distribution, §5 R2) *before* mitigation; the FlowSpec rule is proto + dst-prefix. XDP is the reflex; RTBH is the /32 blunt instrument.

**4.2 Mesh replay cap is out of plane — stated explicitly.** Reflected UDP hits the victim's edge/ingress data path; it never traverses the mesh control channel. `transport.rs:2728` (`MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096`) and the `:2840` rejection site are **not** surfaces for this module — no mapping row. An earlier draft asserted amplification traffic "must not burn replay budget"; the correct statement is that it cannot reach that budget at all. The cap stays a recovery-latency concern per module 2.

## 5 | telemetry signature

Module-2 schema (§5.1: `ifHCIn*`, `/proc/net/snmp` UDP/ICMP counters, `flows[]` with `sampling_rate`, `mean_frame_base` gauge) is the carrier. Reflection-specific rows below. Every signal is `rate(counter)` or a windowed delta with named source and numeric threshold; all `T` are `[DERIVED-FLOOR, unmeasured]` — re-baseline before trust. Arming/baseline rules per module-1 §5.3. **No SYN-flood rows** (`TCPListenOverflows`, `ss syn-recv`, `conntrack insert_failed` are module-3-of-the-TCP-kind signals; they never fire on UDP reflection — an earlier draft's rows are withdrawn).

| ID | Signal | Form | Unit | Source | Fire (W = 10 s) |
|---|---|---|---|---|---|
| M3-R1 | ingress byte dominance | `ΔInOctets_udp / max(ΔOutOctets_udp, 1)` | ratio | `/proc/net/snmp` Udp family | `> 10` AND `> 3 × base_ratio` (ARMS when `ΔInOctets_udp ≥ 1e6` in W) |
| M3-R2 | reflector-port concentration | share of ingress UDP pps with dport ∈ {53,123,11211,389,1900,19} | ratio | sampled `flows[]` (config-driven set) | `> 0.50` on 3 consecutive windows |
| M3-R3 | pps / bps split | `R(udp_pkts)` and `R(udp_octets)` as **independent** series | pps/s, B/s | `/proc/net/snmp` Udp: InDatagrams + `ifHCInOctets` | each fires `> 3 × baseline_p99` independently |
| M3-R4 | size asymmetry w/ DNSSEC guard | mean inbound UDP datagram size vs per-service baseline | ratio | `/proc/net/snmp` + local size tap | `> 3 × size_base`; `size_base` = p99 of dst:53 size distribution, 1 h trailing quiet window (4096 B DNSSEC legit absorbed) |
| M3-R5 | ICMP backscatter | `R(icmp_out_dest_unreach) + R(icmp_out_time_excd)` | msgs/s | `/proc/net/snmp` Icmp: Out* | `≥ 100` |
| M3-R6 | RamShield ingest | `rate(promotions)`, `rate(blocked_total)` | /s | snapshot counters | module-1 R1/R2 semantics |

Source names verbatim for harness parsing; counters monotonic, `Δc < 0` → drop sample (module-2 §5.1 rules carried). Aggregation: `"reflection"` when R2 fires with R1 or R4; `"amp-bytes"` when R3 byte-leg fires with R2; `"amp-pkts"` when R3 pps-leg fires with R2 (the CLDAP shape); `"nominal"` otherwise; `fire ≥ 2` rule applies. `replay_cache_full_rejections_total` is **not** a module-3 row (§4.2) — it stays in module 2's mesh row only.

Harness obligations: module-2 §5.4 carried (all fields every window, `window_ms` drift tag, `/proc/net/snmp` raw-line audit, threshold map keyed by signal ID). Add: the reflector-port set is **configuration, not code** — a new UDP amplifier protocol enters by config edit; the census behind that set is the operational dependency (§2 ladder, §3.5).

## 6 | references

[18 entries — RFCs 4987/4271/7454/8205, CAIDA, Cloudflare Radar, Akamai, KK03, CW03, US-CERT TA14-017A, 9 incident refs — verified in prior exam rounds; excluded from this pass for prompt budget. Flag only NEW reference problems against inline citations.]


[reviewer] FAIL — one signal is misattributed and one numbering slip.

M3-R5 ICMP backscatter: a reflection victim sends nothing — it receives deformed replies, no dst-unreach. Victim-side `icmp_out` counters only fire on direct spoofed floods to closed ports (a different class). Either rename row to "ICMP backscatter, source-side" or drop it; as written it encodes the wrong direction.

Also "module-3-of-the-TCP-kind signals" — TCP is not module 3; self-reference collides with this chapter. Say "the TCP module".

Everything else holds: 1.35e12/126.9e6 ≈ 1330 B ✓, QUIC 3× anti-amplification ✓, one-source-per-vector discipline, R2/R3 currency split honest, §4.2 replay-cap refusal is correct and matches the ledger cap.FAIL — two defects, both small, both fixable in one edit.

M3-R5 as written encodes the wrong direction: reflection victim receives deformed replies and emits nothing, so victim-side `Icmp: Out*` dst-unreach/time-excd counters will not fire. That backscatter belongs to direct spoofed floods into closed ports. Rename the row to source-side or drop it. And "module-3-of-the-TCP-kind" collides with this chapter's own module number — say TCP module.

Rest survives adversarial read: 1.35e12 / 126.9e6 ≈ 1330 B, RFC 9000 §8.1 3× anti-amplification, one-citation-per-factor discipline, separate pps/bps currencies, and §4.2's refusal to map the replay cap (ledger: `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096`, transport.rs:2728) is correct.

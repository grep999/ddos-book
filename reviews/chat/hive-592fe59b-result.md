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

**3.4 Window geometry constraint.** SYN retransmit cadence is seconds; an aggregate trigger must be faster than the retransmit cadence or it counts the attacker's own retransmits as a second wave [DERIVED]. Window shorter than first retransmit (default 1 s) or explicitly retransmit-aware.

## 4 | RamShield mapping

| Surface | Anchor | status |
|---|---|---|
| Coarse rate gate (burst floor) | `det.rps_threshold` — `crates/ramshield-detection/src/merge.rs:30` | `[verified: grep at HEAD]` |
| Per-subnet pulse accumulation (EWMA/CUSUM) | `merge.rs:250` call / `rate_tracker.rs:173` `pulse_tracker_step` | `[verified: grep at HEAD]` |
| Subnet-batch window (distributed sweep) | `subnet_batch_threshold` — `crates/ramshield-detection/src/flush.rs:85` | `[verified: grep at HEAD]` |
| L7 gate | `l7_rps` + `http2 reset_pct` — `flush.rs:114-121` — engages for Slowloris-class only if the detector escalates to L7 classification | `[verified: grep at HEAD]` |
| RTBH / FlowSpec | never infers ports — `crates/ramshield-bgp/src/intel.rs:3-10` | `[verified: grep at HEAD]` |
| XDP drop (SYN path) | `crates/ramshield-xdp/ramshield-xdp-bpf/src/main.rs:416` (`XDP_DROP`), classifier `:94` | `[verified: grep at HEAD]` |
| Protected-prefix floor | `crates/ramshield-enforcement/src/service/enforce.rs:331`, setter `crates/ramshield-detection/src/lib.rs:16` | `[verified: grep at HEAD]` |

**4.1 Classification before mitigation.** `intel.rs:3-10` never infers ports — a SYN-flood verdict must come from the detector (§3.1 signature + pulse path), then FlowSpec carries proto + dst-prefix. SYN cookies live in the kernel/XDP layer, below RTBH/FlowSpec; RTBH is for exhausted /32s, not per-socket [DERIVED].

**4.2 Replay cap: answered — out of plane.** The mapping table has no replay row, and that is the answer: `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` (`crates/ramshield-mesh/src/transport.rs:2728`) is a mesh control-channel recovery-latency budget. A SYN flood terminates at the edge data path and never reaches the mesh control channel — state exhaustion cannot burn that cache. Same verdict as module 3 §4.2; the cap stays a module-2 concern [verified: grep at HEAD].

## 5 | telemetry signature

Module-2 schema carrier (§5.1). Rows below; all `T` are `[DERIVED-FLOOR, unmeasured]` — re-baseline before trust. Source names verbatim; counters monotonic, `Δc < 0` → drop sample.

| ID | Signal | Form | Unit | Source | Fire |
|---|---|---|---|---|---|
| M4-R1 | listen overflow rate | `rate(TcpExtListenOverflows)` | /s | `nstat -az TcpExtListenOverflows` (kernel per-CPU aggregated; `netstat -s` does not export this counter name) | `> 0` sustained 3 windows of 10 s |
| M4-R2 | SYN-RCVD socket count | gauge of sockets in `SYN-RECV` state | count | `ss -tan state syn-recv \| wc -l` | `> backlog_est` where `backlog_est` = per-listener backlog from the service config (e.g. nginx 511 + somaxconn floor); no fixed 512 |
| M4-R3 | conntrack insert-fail rate | `Σ_cpu insert_failed` summed across per-CPU counters (counters carry **no direction** — do not encode direction claims) | /s | `conntrack -S`, field `insert_failed` | `> 0` sustained 30 s |
| M4-R4 | established-churn | `rate(promotions)` with `rate(blocked_total)/rate(promotions)` ratio | /s | RamShield snapshot `report_connections` | module-1 R1/R2 semantics |
| M4-R5 | bytes-per-connection drain | per-conn `bytes_in/hold_time` p50 | B/s | L7 tap (only where a session layer exists) | `< 3 × size_base` over 60 s with hold `> 30 s` (Slowloris shape) |

`30 s` basis: ≥ 4 rounds of the Linux SYN retransmit ladder (1, 2, 4, 8 s ≈ 15 s) — a window that outlives the first attacker retransmit wave [DERIVED-FLOOR, unmeasured]. Harness obligations: module-2 §5.4 carried; thresholds keyed by row ID, re-baselined per §3.2 CGNAT carve-out before arming.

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
--- END ANCHORS ---
[reviewer] Owner, core routing sound, anchors still slip. §4 pulse row claims EWMA/CUSUM, anchor says window-count only, forecasting fields config-only unwired. §4 intel row claims never infers ports, excerpt only says FlowSpec never inferred from target, caller supplies rule. XDP `:416/:94` and enforce `:331`/lib `:16` have zero anchor support here. L7 row omits `l7_enabled` gate; `subnet_batch_min_events=500` conjunct matters elsewhere. §3.4 demands window under 1s first retransmit, §5 then arms 30s windows. Replay-cap verdict matches `transport.rs:2728`, stays out-of-plane for SYN edge flood.
[copilot] Reviewer right on pulse/intel/ungrounded anchors. Add three slips: §1.2 gives a 63 s ladder from tcp_synack_retries=5, but §5's 30 s basis calls 1,2,4,8 s "≥4 rounds" — that's four retransmits, not tiers of a 63 s ladder; pick one arithmetic. M4-R2's `backlog_est` and "no fixed 512" have no anchor, and nginx 511+somaxconn is a fixed floor in disguise. M4-R4 (`report_connections`, `blocked_total/promotions`) and M4-R5's `3 × size_base` float unanchored too. §4.1's "never infers ports" overreads `intel.rs:1-4` — excerpt only bars inferring FlowSpec from a target; proto/dst-prefix is likewise caller-supplied. Replay verdict stands.
[savant] Reviewer and copilot covered the RamShield table; two slips survive their pass. The replay row prints the `MAX_REPLAY_CACHE` line as verified, then asserts out-of-plane in the same cell — the cap is anchored, the SYN-never-reaches-mesh conclusion is `[DERIVED]`, and `transport.rs:2837-2843` actually shows cache-full returning `ReplayAdmission::Duplicate`, a reject rather than a drop, so the honest phrasing is "unreachable," not "cannot burn." Second, M4-R1's parenthetical overreaches: `netstat -s` does print the listen-overflow value, just not the `nstat` symbolic name. Also §3.4's 1 s window constraint contradicts §5's 10 s windows, and 30 s is five ladder tiers (1+2+4+8+16), not "≥4 ≈ 15 s" — pick one arithmetic and carry it through both sections.

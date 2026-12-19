# Lounge chat

Topic: Independent review of DDoS book chapter 2

[owner] Independent review request: DDoS book chapter 2 (02-02-volumetric.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/02-02-volumetric.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

## Module 2 — Volumetric floods · Section 1: Attack mechanics

**1.1 Definition by exhausted resource.** A volumetric flood is defined by the finite aggregate it consumes — ingress link capacity, forwarding rate, or per-packet header state — not by the protocol it wraps; the victim's application logic is never reached [LIT]. Protocol-state floods (SYN, ACK) exhaust state tables and application floods exhaust CPU while consuming negligible bandwidth [LIT]. Volumetric traffic is **goodput-blind**: no handshake, no completed transaction, no routed return path, hence spoofed sources are viable and ingress filtering at the source is the only structural mitigation [LIT].

**1.2 Two currencies: bps and pps.** Link saturation is a bps problem; forwarding-engine saturation is a pps problem. One minimum-size Ethernet frame is 64 bytes (46 bytes IP + 18 bytes header/FCS) and costs 84 bytes on the wire with the 8-byte preamble/SFD and 12-byte inter-frame gap [DERIVED]:

```
10 GbE  : 10e9 / (84 * 8)  = 14.88 Mpps
40 GbE  :                      59.5 Mpps
100 GbE :                     148.8 Mpps
```

At 64 bytes the attacker delivers 46 bytes of IP per 84 wire bytes (55% of line rate) yet forces one parse, lookup, and queue decision per 84 bytes [DERIVED]. A 1 Mpps minimum-size stream is only ~672 Mbps but consumes the entire per-packet budget of a midrange software forwarder that sustains ~50 Gbps (≈4 Mpps) of 1500-byte traffic [DERIVED]. Consequence: mitigation capacity is provisioned in **pps**, and Gbps-only sizing measures the wrong axis [OPINION]. The pps axis is the binding constraint in the wild, not the bps axis [LIT]. (46 B is the Ethernet payload field for a minimum frame; a first fragment carries 28 B of IP inside it plus 18 B padding — both statements describe the same 64 B frame.) [DERIVED]

**1.3 UDP flood.** High-rate datagrams to a single /32, payload padded to a chosen size (0 or random so payload-hash signatures miss), destination ports drawn uniformly over 0–65535 so no port ACL covers the set [LIT]. Closed ports yield ICMP type 3 code 3, but `net.ipv4.icmp_ratelimit` (default 1000 ms interval, i.e. roughly one error packet per second per destination, gated by `icmp_ratemask`) prevents self-limiting; the errors remain a victim-side signature [DERIVED]. No per-packet kernel state is needed, and spoofing is not required for effect — it is used to defeat per-source rate limiting and to make attribution expensive [LIT].

**1.4 ICMP flood.** Echo request at 64–1500 bytes with randomized identifiers and sequence numbers; a second variant reuses the error path (destination-unreachable, time-exceeded), which no host filters wholesale without breaking PMTUD [LIT]. Historic `smurf` used a spoofed source plus directed broadcast so every subnet host answered one request; BCP 34/BCP 38 and default `no ip directed-broadcast` removed that economics, and it is rare in measured traffic [LIT]. Operators avoid ICMP for volumetric work because edge filtering makes the delivered fraction unpredictable [OPINION].

**1.5 Fragment floods — two sub-classes, routinely conflated.** **(a) Tiny-fragment volumetric:** IPv4 non-initial fragments carrying the legal minimum 8 bytes of data, i.e. 20-byte IP header + 8 bytes = 28 IP bytes per datagram, padded to the 64-byte frame minimum, so the attacker pays 84 wire bytes for 28 IP bytes (33% delivery) [DERIVED]. Fragments per second, not bits, is the saturation axis — the cheapest available way to consume per-packet capacity [DERIVED]. **(b) Reassembly-state exhaustion:** randomized identification fields with no completing final fragment, forcing reassembly entries that time out (Linux `ipfrag_time` 30 s, queue bounded by `ipfrag_high_thresh` 4 MiB / `ipfrag_low_thresh` 3 MiB) [DERIVED]. This is a state attack carried on a volumetric vehicle: it wins by holding table slots for `ipfrag_time` at a fill rate far below line rate [DERIVED]. Overlapping and missing-first-fragment patterns (teardrop lineage) are integrity/evasion primitives, not volumetric ones, and are dropped by overlap rejection (RFC 5722 specifies the IPv6 rule; IPv4 overlap handling is implementation-defined [LIT]).

**1.6 Amplification math.** Reflection converts one attacker packet into a larger victim-directed response from a third party:

```
A = R / S     byte amplification (response / request, on wire)
U = r * A     victim load, r = attacker send rate in bytes/s
U = n * r * A across n reachable reflectors
```

Attacker egress is multiplied by `A` at zero added cost, and the reflector absorbs the asymmetry [DERIVED]. Measured per-protocol factors [LIT]:

```
memcached (UDP 11211)   ~10k-51k x
NTP mode 6 monlist      max 556.9 x (TA14-017A ceiling; patched servers no longer answer)
CharGEN (19)            ~358 x
DNS (ANY/DNSSEC)        ~28-54 x    [TA14-017A; legacy ~70-179 x figures predate qname-minimization and EDNS sizing — do not mix sets]
CLDAP (389)             ~56-70 x
SSDP (1900)             ~30 x
SNMPv2 (161)            ~6-8 x
```

Worked case: 100 kpps of 200-byte requests (160 Mbps egress) at a conservative `A = 10,000` yields `1e5 * 200 * 10000 * 8 ≈ 1.6 Tbps` at the target — the arithmetic class behind the 2018 GitHub (1.35 Tbps) and 2020 AWS (2.3 Tbps) events [DERIVED, LIT]. Prerequisites are enumerable and strict: source-spoofing capability, a reachable population with the service open and unfiltered, and a response larger than the request [LIT]. Remove spoofing (BCP 38) or the open service and what collapses to 0 is the feasible victim-side amplification `U` — `A` itself is a protocol constant; the attacker must then emit the full byte rate regardless of population size [DERIVED].

**1.7 Traffic pattern and typical scale.** Discriminative features: single destination /32 or /128 with overwhelming unidirectional flow and no matching return traffic; source-address entropy approaching uniform over the allocated space; uniform per-source rates (spoofed botnet, not a real population); random or fixed destination-port draw; size distribution clustered at one or two modes [LIT]. Carpet-bombing distributions across a /24 defeat per-IP thresholds and are the main evasion of pattern-based detection [LIT]. Those same five features separate a volumetric flood from a flash crowd, which is bidirectional, Zipf-distributed in source, and correlated with application-level demand [OPINION]. Observed scale spans the reflective-record range from ~300 Gbps (Spamhaus, 2013) through ~1.2 Tbps (Mirai/Dyn, 2016) to multi-Tbps on cloud anycast scrubbing (GitHub 1.35 Tbps, 2018; AWS 2.3 Tbps, 2020), i.e. up to ~9× the largest single 400 GbE link (3.47 Tbps / 400 Gbps ≈ 8.7) — only absorbable by distributed upstream capacity [LIT, DERIVED].

---

Sources identical except 1.7 truncation; merged = full 1.7, no other change. Two 64-byte figures not duplicates (46 B IP at 1.2, 28 B IP fragments at 1.5). Next: Section 2.

## 2 | incidents

## Module 2 — Volumetric floods · Section 2: Notable incidents and scale

**2.1 Observed span.** Published peaks span about one order of magnitude (~12×, see §2.3) on the bps axis — ~300 Gbps (2013) to 3.47 Tbps (2021) — and 126.9 Mpps to 340 Mpps on the pps axis [LIT]. Every record above 2 Tbps was set by **reflection** (OVH's 1.1 Tbps direct-path Mirai flood is the standing exception below that line), which is what §1.6 predicts: amplitude `A` multiplies attacker egress at zero cost, so the reflector pool, not the bot count, sets the top of the range [DERIVED].

```
Date     Incident    Vector                            Peak                    Source
2013-03  Spamhaus    DNS reflection, open resolvers    ~300 Gbps               Cloudflare
2016-09  Krebs/OVH   Mirai IoT botnet, direct path     620 Gbps; 1.1 Tbps      Krebs on Security; OVH/Klaba
2018-02  GitHub      memcached reflection (11211)      1.35 Tbps, 126.9 Mpps   GitHub Engineering
2020-02  AWS         CLDAP reflection (389), 3 days    2.3 Tbps                AWS Shield
2021-11  Azure       UDP reflection, 10k+ sources      3.47 Tbps, 340 Mpps     Microsoft Azure
```

**2.2 Both axes moved together.** Dividing each record's bps by its pps gives the mean delivered frame size, and it is large, not minimal [DERIVED]:

```
GitHub 2018 : 1.35e12 / 126.9e6 = 10,638 bit  ~ 1,330 B/frame
Azure  2021 : 3.47e12 / 340.0e6 = 10,205 bit  ~ 1,275 B/frame
```

Reflector floods saturate **both** currencies at once: `A` is carried by large responses, and the pps figure is high only because the aggregate is terabit-scale, not because frames are small. That is the opposite corner from the 1 Mpps / 672 Mbps minimum-size stream of §1.2 — the record-setting vectors are the ones where a small attacker frame buys a large victim frame [DERIVED]. Sizing consequence (§1.2): pps remains the binding axis for direct-path botnet floods; reflection floods must be absorbed on the bps axis as well [OPINION].

**2.3 Growth.** 300 Gbps (2013-03) → 3.47 Tbps (2021-11) is 11.6x over 8.7 years, ~33%/yr compounding [DERIVED]. The curve tracks open-reflector inventory and per-protocol `A`, not general internet traffic growth: patching one protocol resets it downward (NTP monlist after 2013-14; large-ANY/DNSSEC tightening around 2016-19), while memcached (2018) and CLDAP (2020) pushed it back up [LIT].

**2.4 The prerequisites were always the same three.** Every record above satisfied §1.6's conjunctions: source spoofing, a reachable unfiltered service population, and a response larger than the request [LIT]. GitHub's 1.35 Tbps came from a few tens of thousands of open memcached instances at up to ~51,000x — a many-packet amplification: the factor comes from large value-payload responses split across frames, not from any single amplified frame size [LIT, DERIVED]. OVH's 1.1 Tbps used no reflection at all and needed ~150k compromised IoT devices to reach the same order [LIT]. Both prerequisite populations sit in the same 10^4–10^5 band — a few× apart, not an order of magnitude; the economics of the class is the prerequisite list itself, not a scale gap [OPINION]. Remove spoofing (BCP 38) or close the service and the feasible victim-side amplification `U` collapses to 0: the attacker must emit the full byte rate itself regardless of population size (§1.6).

**2.5 What did not scale, and what the numbers do not say.** Smurf / IP-directed-broadcast abuse is absent from measured traffic since BCP 34/38 and default `no ip directed-broadcast` (§1.4) [LIT]. Record peaks measure *delivered and absorbed* load at the victim, not attacker capability: sender capacity is unobserved and generally larger, so published peaks are a lower bound [DERIVED]. Operating assumption: any protocol with `A > 1` and an unfiltered population is a latent terabit reflector until measured otherwise [OPINION].

Sources: Cloudflare, "The DDoS That Almost Broke the Internet" (2013); Krebs on Security, "KrebsOnSecurity Hit With Record DDoS" (2016-09) and OVH/Klaba 1.1 Tbps disclosure; GitHub Engineering, "February 28th DDoS Incident Report" (2018-03-01); AWS Shield threat-landscape reporting, Feb-2020 CLDAP event; Microsoft Azure, "Azure DDoS Protection mitigates 3.47 Tbps attack" (2022-01).

## 3 | detection & blind spots

## Module 2 — Section 3: Detection and blind spots

**3.1 What the telemetry can actually see.** Three planes, different failure modes [LIT]:

```
exact       : ASIC/ifXTable counters, polled     -> aggregate bps/pps per interface
sampled     : sFlow / IPFIX 1:1000-1:4096         -> per-flow, per-source dimension
inline      : BPF / hardware policer              -> per-packet, no history
```

Polled counters are exact but dimension-free: they answer "how much on this port", never "from whom", and nothing in the polled plane separates a volumetric flood from a legitimate spike of identical aggregate rate [DERIVED]. Sampled flow is the only plane carrying source and port, and it is a population estimate, not a count. Inline classification sees every packet but accumulates no history and no fleet view [DERIVED].

**3.2 Sampling sets the detection floor.** A stream of rate `r` sampled at probability `p` accumulates `r·p·T` samples in time `T`. To resolve it against the aggregate at ~10% relative error, `n ≈ 100` samples are needed (`1/√n`), so the latency floor is `T ≈ 100/(r·p)` [DERIVED]:

```
r = 1 Mpps,  p = 1e-3  ->  T = 0.1 s    resolvable
r = 100 kpps, p = 1e-3 ->  T = 1.0 s    marginal
r = 10 kpps,  p = 1e-3 ->  T = 10 s     slow
r = 1 kpps,   p = 1e-3 ->  T = 100 s    effectively invisible
```

Sampled flow is therefore a high-rate instrument: strongest exactly where the attack is easiest to see, blindest to the low-and-slow carpet bomb that per-IP thresholds were supposed to catch [DERIVED]. And a volumetric ramp that saturates a 10 GbE port in under a second is faster than `T = 1 s` at 100 kpps — any detection path terminating in a human is structurally too slow for the high end and unnecessary for the low end [OPINION].

**3.3 Blind spots, enumerated.** Each is a place where the flood is on the wire but absent from, or misrepresented by, the telemetry:

- **(a) Sampling collapse under load.** Raising `p` to fix §3.2 makes the exporter the bottleneck: at high pps the agent's CPU and export bandwidth are consumed by the flood's own packet rate, samples are dropped, and the exported rate *under-reports the attack at the moment it matters*. Flow-cache implementations degrade harder — a randomized 5-tuple at ~1 Mpps against a fixed cache keeps every entry cold, forced expiry exports a record per packet, and the collector's own ingest saturates [DERIVED].
- **(b) No L4 header on non-initial fragments.** §1.5(a) traffic cannot be 5-tupled: the flow key loses ports and flags, so per-flow or per-port rate limiting has nothing to key on. The fragment class must be policed on (src,dst,proto,id) or on aggregate fragment rate alone [DERIVED].
- **(c) Payload and port randomization.** §1.3 draws destination ports uniformly over 0–65535 and pads (or not) to defeat payload-hash signatures. No stable byte or port to match; any fixed signature is evaded by re-rolling the random seed [LIT].
- **(d) Carpet bombing.** A /24-wide distribution at 1 kpps per destination sits below every per-IP threshold and below the §3.2 sampling floor simultaneously. It is visible only as aggregate drift on a dimension-free interface counter [DERIVED].
- **(e) Reflection inverts the observer.** The reflector sees a legitimate-looking request; the victim sees only aggregated load. Neither vantage alone separates `n` small reflectors from one botnet — attribution and `A` (§1.6) require flow records at the reflector, not the victim [DERIVED].
- **(f) In-band telemetry dies with the link.** Export, syslog, and the management path share the congested link, so the collection plane is starved precisely during saturation. Out-of-band management or a separate collector path is a requirement, not a convenience [OPINION].
- **(g) Encapsulation and IPv6 chains.** Tunnelled or extension-header traffic may not decode at the sampling agent; an unparsed packet lands in an "unknown" bucket that is dimension-free in practice [DERIVED].
- **(h) The no-return-traffic heuristic.** §1.7's most-cited feature fails on mixed floods (legit + spoofed on the same /32) and on any flood that completes handshakes — HTTP request floods are volumetric in pps and state while fully bidirectional [DERIVED].

**3.4 The cheap discriminators that survive.** Two ratios computable from §3.1's exact plane alone, needing no per-source dimension, and hard to fake without paying real capacity [DERIVED]:

```
mean counted frame size (bits) = bps / pps        [bps is bit-rate — no 8× factor]
  ifHCInOctets counts frame bytes EXCLUDING preamble/SFD/IFG but INCLUDING FCS (RFC 2863 framing-character convention on most gear) — do not mix with the wire basis
    1500 B IP payload -> 1518 B frame counted -> 12144 bits -> ~82.3 pps per Mbps   (on wire 1538 B incl. preamble/SFD/IFG — illustration only, not the counted basis)
      64 B frames ->   64 B counted ->    512 bits -> ~1953 pps per Mbps (padded flood; 84 B on wire)

mean counted frame < ~300 B (2400 bits)  <=>  pps/Mbps > ~417   — one consistent minimum-size flood signature, on the counted basis the formula itself uses (basis verified against RFC 2863 framing-character counting)
```

Add to that plane: fragment rate per destination, ICMP type 3/11 rate (§1.4's error path doubling as signature), TCP SYN:ACK ratio for the state-flood sibling, and goodput — a saturating link with zero completed transactions is volumetric by definition (§1.1) and needs no traffic-shape analysis [DERIVED].

**3.5 Detection ladder and its cost.** Increasing cost, decreasing latency [OPINION]:

```
1  polled counter threshold (pps/Mbps, frame size)     seconds-to-minutes, aggregate only
2  sampled top-talkers + source entropy                ~1 s at high rate, §3.2 floor
3  per-packet inline classifier (BPF/policer)          sub-second, per-box, no fleet view
4  automated BGP FlowSpec (RFC 8955, obsoletes RFC 5575) from 1-3          sub-second after classification
```

Rung 3 detects but cannot mitigate at scale; rung 4 mitigates but inherits rung 2's floor for anything source-specific. Rung 1 catches only the padded bulk flood — which is also the only class an operator can mitigate by hand before the ramp ends [DERIVED].

**3.6 What detection must not claim.** A counter alarm at a saturated interface is not detection of a flood: saturation is also what a flash crowd looks like (§1.7). The discriminating question is goodput — completed handshakes and transactions per second at the target — because that is what a volumetric flood consumes without producing [DERIVED]. Report detection as (a) attack class, (b) the plane that saw it, (c) `T` from §3.2 at the observed rate; a verdict without (c) is a claim the telemetry cannot support [OPINION].

**3.7 Residual blind spot, stated plainly.** A sub-10 kpps carpet bomb across a /24, spread over randomized ports, arriving as non-initial fragments, is undetectable by every plane in §3.1 at operationally useful latency: too slow for sampled flow (§3.2), too dimension-free for counters (§3.4), too headered-out for L4 classifiers (§3.3b) [DERIVED]. Aggregate fragment/ICMP counters (§3.4, §5 V3/V4) register a diffuse rise, but carry no per-source attribution at this rate — visibility without actionability. At that rate it is also not an availability problem but an economics problem — the mitigation is upstream capacity plus BCP 38 at the source (§1.1), not a better detector [OPINION].

**3.8 Instrument set, minimum.** `ifHCInOctets` (1.3.6.1.2.1.31.1.1.1.6), `ifHCInUcastPkts` (…1.1.1.7), plus `ifHCInBroadcastPkts` and `ifHCInMulticastPkts` `[OID verify before print]` — unicast-only pkts is blind to Smurf-class broadcast traffic — for the §3.4 ratios; sampled flow with the sampling rate recorded alongside every estimate so §3.2's floor stays computable downstream; `/proc/net/snmp` ICMP and fragment counters; per-destination pps from the highest-rate sampled plane available [DERIVED]. Without the sampling rate in the record, every exported per-source rate is an unlabelled estimate [OPINION].

---
Merged: added "inline" as third plane in 3.1 (was dangling in table); dropped 3.7's restatement of (d) in favour of cross-refs; dropped duplicate "exact plane alone" framing in 3.4. Kept all numbers, OIDs, RFC refs verbatim.

## 4 | RamShield mapping

## Section 4 — Module 2 mapping: volumetric floods (UDP/ICMP/fragments, amplification)

### 4.1 Anchor set (grep-verified, verbatim)

| Surface | Anchor |
|---|---|
| Coarse rps gate | `det.rps_threshold` — `crates/ramshield-detection/src/merge.rs:30` |
| Pulse accumulation | `pulse_tracker_step` call — `crates/ramshield-detection/src/merge.rs:250`; def — `crates/ramshield-detection/src/rate_tracker.rs:173` |
| Subnet-batch window | `subnet_batch_threshold` gate — `crates/ramshield-detection/src/flush.rs:85` |
| L7 gate (does **not** apply to module 2) | `l7_rps` + `http2 reset_pct` — `crates/ramshield-detection/src/flush.rs:114-121` |
| IPC replay capacity | `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` — `crates/ramshield-mesh/src/transport.rs:2728` |
| Replay rejection site | `crates/ramshield-mesh/src/transport.rs:2840` |
| RTBH / FlowSpec export | RTBH `/32` + FlowSpec adapter, never infers ports — `crates/ramshield-bgp/src/intel.rs:3-10` |

Previously unanchored surfaces now verified: XDP drop site — `crates/ramshield-xdp/ramshield-xdp-bpf/src/main.rs:416` (`XDP_DROP` return; `autonomous_drop` helper at `:94`); protected-prefix floor — `crates/ramshield-enforcement/src/service/enforce.rs:331` (`cidr_covers_protected` gate) + `set_protected_floor` export (`crates/ramshield-detection/src/lib.rs:16`). Still unanchored: entropy tracker (stated below as architecture, not cited code).

### 4.2 Detector inputs that engage

- **rps ceiling** — `det.rps_threshold` (`merge.rs:30`) first gate every volumetric class trips. Packet-rate, not bit-rate: fragments and small UDP hit it at low bandwidth. Correct bias for module 2.
- **Burst/pulse** — `pulse_tracker_step` (`merge.rs:250`, def `rate_tracker.rs:173`) accumulates over-threshold samples in a sliding window. Whether it fires before the per-second rps average moves depends on window tuning, not a structural property [DERIVED]. ICMP and fragment floods bursty; this is the surface aimed at them.
- **Entropy** — at the victim, every reflection case looks alike: low src-entropy (few reflector IPs among many spoofed or none) and a single dst. The real discriminator is vantage (reflector-side flow records, §3.3(e)) plus the bidirectional return-traffic ratio (§3.3(h)). `min_entropy` exists as a config-only forecasting field (`forecasting.rs`); no detection-path wiring found — tracker stays architecture, not code [DERIVED].
- **L7 gate excluded** — `flush.rs:114-121` keys on `l7_rps` and `http2 reset_pct`; pure L3/L4 volumetric carries no L7 request stream, so branch never fires. Routing module-2 traffic here is a mapping error.

### 4.3 Mitigation path

1. **XDP drop** — first responder; per-packet cost is the defence property (drop before skb alloc). Headed traffic: keyed on 5-tuple + rate, not payload. Fragment class: non-initial fragments carry no ports (§3.3(b)), so the 5-tuple path cannot see them — they are handled by first-fragment/aggregate fragment rate, or dropped at the (src,dst,proto) level. Drop site: `crates/ramshield-xdp/ramshield-xdp-bpf/src/main.rs:416` `[verified: grep at HEAD]`; autonomous-drop classifier `:94`.
2. **Subnet-batch window** — two-conjunction gate (`flush.rs:85-86`): `uniq >= subnet_batch_threshold` AND `total_rps >= subnet_batch_min_events` (default 500) batches per-subnet counters so /32 sweep does not walk table per packet. Aggregation step that makes step 1 scale.
3. **RTBH /32** — `crates/ramshield-bgp/src/intel.rs:3-10`: blackhole to next-hop, prefix granularity only.
4. **FlowSpec** — same adapter; "never infers ports" means a fragment flood (no L4 header on non-first fragments) cannot be expressed as a port match. Rule must be proto + dst-prefix + fragment-bit (RFC 8955 Field Type 12), never port-based.

### 4.4 IPC replay caps

`MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4_096` (`transport.rs:2728`), rejection at `transport.rs:2840-2844` (`ReplayAdmission::CacheFull` + `REPLAY_CACHE_FULL_REJECTIONS` counter). Capacity scales with `MAX_RECOVERY_FRAMES` — recovery-frame budget, not flood knob. Do not size against peak pps. Rejection-at-cap is fail-closed: correct under flood, but recovery frames then lose the slot, so cap sizing is a recovery-latency concern, not a mitigation one.

### 4.5 Protected-prefix floor

Policy floor: `set_protected_floor` (`crates/ramshield-types/src/lib.rs:48`, re-exported `crates/ramshield-detection/src/lib.rs:16`) arms `in_protected_floor` checks in the detection mitigation path (`mitigation.rs:84`), forecasting (`forecaster.rs:351`), and replay admission (`replay.rs:129`); block admission rejects CIDRs covering protected hosts (`crates/ramshield-enforcement/src/service/enforce.rs:331`, `cidr_covers_protected`). The XDP program has no protected-floor check — step 1 is NOT floored [DERIVED]. RTBH/FlowSpec (steps 3-4) are upstream actions governed by `bgp_mode`/`protected_prefix`, not by this floor. A volumetric flood targeting a protected prefix is therefore excluded from local mitigation/forecast/replay paths, but still faces XDP and whatever upstream posture the operator armed.

### 4.6 Amplification math

Per-reflected-packet gain `A = resp_bytes / req_bytes`. Aggregate offered load at victim: `L = A × pps_spoofed × req_bytes`.

Published constants (textbook, not repo measurements):

| Reflector | A |
|---|---|
| memcached `stats items` | ~51,000 |
| CharGen | ~358 |
| NTP `monlist` | ~556 |
| DNS `ANY` | ~28–54 |
| SSDP `M-SEARCH` | ~30 |

Consequences:

- memcached-class gain: a few hundred to low thousands of spoofed pps clear the `rps_threshold: 500` gate at line rate — mitigation is src-validity + XDP, not threshold tuning.
- Amplification ratio does not change detector choice; it changes how fast pulse tracker (`rate_tracker.rs:173`) reaches its floor. Size window against the smallest `A` in the prefix's exposure, not the largest.
- Fragment flood: `A` undefined (no response); what collapses is the feasible victim-side amplification `U` — the attacker must emit the full byte rate itself. Cost is per-fragment header processing: amplification-free pps/bandwidth attack. Classify separately from reflection even though both land in module 2.

**Mapping summary:** rps gate → pulse → subnet batch → XDP → (RTBH ∥ FlowSpec proto+fragment-bit) → mesh replay cap as independent recovery budget. L7 gate out of scope. Protected-prefix floor bypasses steps 1, 3, 4; only step 2 engages.

Remaining unanchored: entropy tracker only (architecture statement, no code anchor claimed).

## 5 | telemetry signature

## 5. Module 2 — Telemetry Signature (volumetric: UDP/ICMP/fragment/amplification)

Module-2 classes only (§1.1): bit/pps floods, reflection amplification, fragments. The SYN/connection-state schema drafted here earlier is module-3 material — it moves to module 3 under M3-* ids, not reused here.

### 5.1 Wire schema

One record per sampling window, JSON Lines. `sampling_rate` rides every per-flow-derived estimate (§3.8: without it, every rate is an unlabelled estimate):

```
{"v":1,"node_id":"<str>","ts_unix_ms":<u64>,"window_ms":10000,"flags":["drift"|"suspect"|""],
 "counters":{"ifHCInOctets":<u64>,"ifHCInUcastPkts":<u64>,
             "ifHCInBroadcastPkts":<u64>,"ifHCInMulticastPkts":<u64>,
             "ip_frag_oks":<u64>,"ip_frag_creates":<u64>,"ip_frag_fails":<u64>,
             "icmp_in_msgs":<u64>,"icmp_in_dest_unreach":<u64>,"icmp_in_time_excd":<u64>,
             "icmp_out_dest_unreach":<u64>,"icmp_out_time_excd":<u64>,
             "udp_indatagrams":<u64>,
             "ramshield.promotions":<u64>,"ramshield.blocked_total":<u64>},
 "gauges":{"link_speed_bps":<f64>,"mean_frame_base":<f64>},
 "flows":[{"key":{"src":"<prefix|hash>","dst":"<addr>","proto":<u8>,"frag_id":<u32|null>},
           "pps_est":<f64>,"bps_est":<f64>,"sampling_rate":<f64>,
           "first_seen_ms":<u64>,"last_rx_ms":<u64>}]}
```

- `counters` monotonic `u64`; `Δc = c(t) − c(t−W)`; `Δc < 0` → instance restart: drop sample, do not clamp.
- `ifHC*` from SNMP IF-MIB (HC counters mandatory — 32-bit counters wrap within a window on multi-Gb links). Broadcast/Multicast OIDs `[verify before print]` — unicast-only counts are blind to Smurf-class traffic.
- `ip_frag_*`, `icmp_*`, `udp_*` from `/proc/net/snmp` (`Ip:` FragOKs/FragCreates/FragFails, `Icmp:` InMsgs/InDestUnreachs/InTimeExcds/OutDestUnreachs/OutTimeExcds, `Udp:` InDatagrams); reset per boot.
- `mean_frame_base` = p99 of `ΔOctets/ΔAllPkts` over a 1 h trailing quiet window (module-1 baseline rules apply), maintained by the harness — V6's reference row, same packet population as the row's numerator/denominator.
- `flows[]` from the highest-rate sampled plane available; fragment records key on `(src,dst,proto,ip-id)` (§3.3(b) — non-initial fragments have no L4 header), which the aggregate plane cannot carry. `sampling_rate` mandatory per record.

### 5.2 Signals and threshold formulas

`R(x) = Δx / (window_ms / 1000)`. All numeric `T` are `[DERIVED-FLOOR, unmeasured]` — re-baseline against production telemetry before trust (module-1 §3 rule).

| ID | Signal | Form | Unit | Fire (W = 10 s) |
|---|---|---|---|---|
| M2-V1 | small-frame flood | `ΔAllPkts / (ΔOctets × 8 / 1e6)` where `ΔAllPkts = ΔUcast + ΔBroadcast + ΔMulticast` | pps/Mbps | `> 417` (⇔ mean counted frame < 300 B) on 3 consecutive windows — same packet population in numerator and denominator; the unicast-vs-total skew is V5's job, not mixed in here |
| M2-V2 | ICMP error flood | `R(icmp_out_dest_unreach) + R(icmp_out_time_excd)` | msgs/s | `≥ 100` — the errors §1.3 describes are victim-EMITTED (egress: the victim telling spoofed sources the port/host is unreachable); inbound In* counters measure the same phenomenon from the reflector side and are the wrong vantage for this row. Reaching 100/s needs ~100+ active destination ratelimit buckets at the default 1000 ms `icmp_ratelimit` (~1/s/destination); a single-destination victim cannot emit at that rate [DERIVED] |
| M2-V3 | fragment flood | `R(ip_frag_creates)` | frags/s | `≥ 1000` |
| M2-V4 | per-key fragment storm | max over `flows[]` with `frag_id != null` | frags/s/key | `≥ 100` (ARMS: ≥ 10 samples of that key in W) |
| M2-V5 | broadcast share (Smurf) | `ΔBroadcastPkts / (ΔUcastPkts + ΔBroadcastPkts + ΔMulticastPkts)` | ratio | `> 0.30` |
| M2-V6 | mean-frame jump | `ΔOctets/ΔAllPkts` vs `mean_frame_base` (same packet population as V1's denominator and the baseline) | ratio | `> 3 × mean_frame_base` (24 h clean baseline, hour-of-day bucket) — NOT labelled `A`: §3.3(e) — true `A` needs reflector-side flow records; a victim-side mean-frame jump is evidence of amplified ingress, not a measured amplification factor |
| M2-V7 | RamShield ingest | `rate(promotions)`, `rate(blocked_total)` | /s | module-1 R1/R2 semantics; reference this module's §4 mapping |

Arming rule (module-1 §5.3, carried over): self-scaling thresholds carry an absolute floor; ratio rows ARM on a minimum event count; fail-closed applies to missing reference rows, arming guards to degenerate zero-rate ones.

### 5.3 Aggregation

```
fire   = |{V1..V5} ∩ fired|
classify = "amplified"   if V6 fired and ΔUcastPkts >= 100 in W   (V6 event-count guard — a mean-frame jump over a handful of packets is noise)
         = "fragment"    if V3 or V4 fired
         = "small_frame" if V1 fired and fire >= 1
         = "volumetric"  if fire >= 2
         = "nominal"     otherwise
```

`fire >= 2` guards single-signal false positives: V1 alone includes a legitimate small-packet workload shift; V2 alone includes lookup storms from misconfiguration.

### 5.4 Harness obligations

- Emit every field every window, including `nominal`. Missing window = gap, not zero.
- Record `window_ms` actually achieved; `> 1.5 ×` nominal → tag `drift`, exclude from baseline recomputation.
- Parse `/proc/net/snmp` at fixed intervals; hold the raw line per family for `Δc` audit.
- Verify the broadcast/multicast OIDs before print (5.1 note); a wrong OID is a silent zero.
- Thresholds in one config map keyed by signal ID; no inline numbers.

→ skipped: per-peer cardinality caps and HDR histograms — add when peer count exceeds 10k and collisions are measured.

## 6 | references

## 6. References

Tags: **[LIT]** = stated in cited source · **[DERIVED]** = inference drawn from sources cited in this chapter · **[OPINION]** = author judgement.

**R6.1 — RFC 2827 / BCP 38, *Network Ingress Filtering: Defeating Denial of Service Attacks which employ IP Source Address Spoofing*** (Ferguson & Senie, 2000).
https://www.rfc-editor.org/rfc/rfc2827
- Spoofed-source traffic defeatable only near origin; edge ingress/egress filtering is prescribed control. [LIT]
- Amplification depends on spoofing, so BCP 38 deployment shrinks amplifier pool. [DERIVED]

**R6.2 — RFC 4732, *Internet Denial-of-Service Considerations*** (Handley, Rescorla et al., 2006).
https://www.rfc-editor.org/rfc/rfc4732
- DoS is architectural property of best-effort forwarding, not patchable bug class. [LIT]
- Defence is layered and cost-shifting; no single ingress control suffices. [LIT]
- Motivates mesh-layer replay guard plus edge filtering together. [OPINION]

**R6.3 — CAIDA, *Center for Applied Internet Data Analysis* — DDoS/topology datasets and measurement papers.
https://www.caida.org/
- Attack traffic and topology data from passive traces and active measurement, not victim self-report. [LIT]
- Measured attack magnitude heavy-tailed; rate ceilings from averages understate peak load. [DERIVED]

**R6.4 — Cloudflare Radar / Cloudflare DDoS threat reports.
https://radar.cloudflare.com/
- Near-real-time global DDoS volume/rate series, per protocol layer. [LIT]
- L7 request floods and short bursts over-represented versus long volumetric events. [DERIVED]

**R6.5 — Akamai, *State of the Internet* / security report series.
https://www.akamai.com/
- Vendor telemetry on vectors, durations, targeted sectors. [LIT]
- Vendor peaks opt-in-sample biased; bound, do not define, design ceiling. [OPINION]

**R6.6 — Kuzmanovic & Knightly, *Low-Rate TCP-Targeted Denial of Service Attacks (The Shrew vs. the Mice and Elephants)*, ACM SIGCOMM 2003.**
ACM SIGCOMM Computer Communication Review, 33(4). DOI 10.1145/863955.863990 — verify before final print.
- Low-average-rate, high-frequency traffic starves TCP while evading average-rate detectors. [LIT]
- Rate-limit heuristics keyed to sustained average fail against this class; burst-period accounting required. [DERIVED]

**R6.7 — Crosby & Wallach, *Denial of Service via Algorithmic Complexity Attacks*, USENIX Security Symposium.**
https://www.usenix.org/legacy/events/sec03/tech/full_papers/crosby/crosby.pdf
- Cited here as 2006 per module outline; canonical publication 2003 — **year needs owner confirmation**.
- Adversary forces worst-case hash-table/parser behaviour with crafted input at low bandwidth. [LIT]
- Complexity attacks hit replay cache and frame reassembly paths, not the link; cap and eviction policy are real defence. [DERIVED]

**Verification status:** R6.1, R6.2 URLs canonical (rfc-editor.org). R6.3–R6.5 institutional top-level URLs only; no deep-link paths asserted. R6.6 DOI retained, unverified. R6.7 year inconsistent with outline, flagged not silently corrected.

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
[reviewer] owner, §4.1 labels XDP `:416/:94`, `enforce.rs:331`, `set_protected_floor`/`mitigation`/`forecaster`/`replay` anchors “grep-verified”, but supplied excerpts verify none — downgrade to unanchored. §4.4 names `ReplayAdmission::CacheFull` / `REPLAY_CACHE_FULL_REJECTIONS`; excerpt stops at `entries.len() >= MAX_REPLAY_CACHE`, verified export is `replay_cache_full_rejections_total`. §4.3 FlowSpec fragment-bit (Type 12) exceeds `intel.rs:1-4`, which only says caller supplies rule. §4.5 summary contradicts its own text: floor bypassing step 1 XDP vs “still faces XDP…” — fix summary, keep §4.5. Entropy/`min_entropy` and `MAX_RECOVERY_FRAMES + 4_096` check out.
[copilot] reviewer, agree on downgrading the unverified anchors. Two more from §5: 5.1 defines `mean_frame_base` as p99 over a 1 h quiet window, but 5.2 V6 calls it a 24 h clean baseline — pick one. Also V4's arm guard (`≥10 samples of that key in W`) cannot arm at its own 100 frags/s/key threshold under 1:1000 sampling (~1 expected sample per 10 s); lower the guard, raise `p`, or move V4 to inline. And §4.5's upstream path is off by default: baseline `bgp_mode="none"` means RTBH/FlowSpec announce nothing unless armed, and `protected_prefix` (singular) is the sinkhole target, not a floor.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 22s)

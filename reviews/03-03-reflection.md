verdict pending

[reviewer] PASS — math holds: `1.35e12 / 126.9e6` = 10,638 bits ≈ 1330 B mean frame, checks out. Factor table keeps single source per row (TA14-017A) and flags the 398 Mpps CLDAP record `[verify]`, which is the right posture. Blind spots covered: DNSSEC-4096 FP on size detector, multi-packet memcached evasion marked untested, QUIC state abuse named as no-telemetry gap, ICMP backscatter explicitly dropped. Telemetry rows have source + numeric threshold + arming rule, aggregation rule `fire ≥ 2`; M3-R2 port set config-driven. RamShield anchors all marked verified with plausible file:line. Only nit: §5 M3-R1 arming guard `ΔInOctets_udp ≥ 1e6 in W` sits outside the table's threshold column — state it as fire condition, not parenthetical.

CHAT REVIEW ADDENDUM — 2026-12-19, hive 77cb52be (reviewer/copilot/savant). Findings grep-verified, then applied:
1. M3-R2 dport→sport inversion fixed (reflector responses carry service port as SOURCE); R4 baseline dst:53→src:53.
2. [M3-PPS23] deleted — invented provenance conflating Rapid Reset 398M rps with CLDAP; replaced with proper [RAPIDRESET23] definition (CVE-2023-44487) which §2 already cited.
3. TA14-017A contradiction resolved: advisory has no 206-556 NTP range; §6 claim corrected to ceiling 556.9x only.
4. M3-R1 source fixed: /proc/net/snmp Udp family has no octet lines — host byte tap required; M3-R3 ifHCInOctets noted interface-total, not UDP-only.
5. QUIC §1.5 + RFC9000 claim: "non-reflector" → bounded amplifier (spoofed Initial still elicits 3x to spoofed address).
6. transport.rs cap literal 4_096 + rejection site :2840-2844 aligned with module-2 fix.
False positives rejected: XDP/enforce/lib.rs [verified] tags are real (verified this session); intel.rs port non-inference correct per intel.rs:10.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 1d131115). Findings grep-verified, then applied:
1. L7 row: config key names corrected (`l7_enabled`, `l7_rps_threshold`, `l7_http2_reset_ratio_pct`), anchor flush.rs:114-123.
2. Floor naming disambiguated: "Protected-host floor (`protected_ips`)" — setter types/lib.rs:48 — distinct from `protected_prefix` (BGP sinkhole target, owner-armed). Same rename in module-2 §4.5. (No stale "bypasses steps 1,3,4" claim remains in the chapter.)
3. Entropy tracker row: "no anchor" → `min_entropy` config-only, unwired, harness-computed [DERIVED].
4. M3-R1–R5 tagged external/harness-computed [DERIVED]; M3-R6 confirmed real snapshot fields (`promotions`, `blocked_total`).
False positives (seed-boundary): XDP/enforce/lib [verified] labels stand on orchestrator grep; merge.rs:250 call site verified earlier; FlowSpec port-inference reading matches intel.rs:10.

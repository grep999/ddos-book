# DDoS Scholar Curriculum — 12 modules

Progress: [1 launched] [2..12 pending]. PASS unlocks the next.

| # | module | slug | status |
|---|--------|------|--------|
| 1 | Attack taxonomy & the DDoS kill chain | 01-taxonomy | pass |
| 2 | Volumetric floods: UDP/ICMP/fragments, amplification math | 02-volumetric | pass |
| 3 | Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC | 03-reflection | pass |
| 4 | Protocol state exhaustion: SYN, TCP middlebox abuse, Slowloris/RUDY | 04-protocol | pass |
| 5 | Application layer: HTTP floods, cache-bust, API abuse, HTTP/2 Rapid Reset | 05-application | pass |
| 6 | Adversarial evasion: LoDoS/Denial-of-Pleasure, shrew, pulse tuning vs statistical detectors | 06-evasion | pass |
| 7 | Botnet architecture: Mirai lineage, C2, booters/stressers-as-a-service, IoT swarms | 07-botnets | pass |
| 8 | Detection theory: EWMA, CUSUM, change-point, entropy, PCA/substrate methods, their blind spots | 08-detection | pass |
| 9 | Mitigation: BCP38, RTBH, flowspec, scrubbing centers, Anycast diffusion, CDN absorption | 09-mitigation | pass |
| 10 | Economics: booter pricing, defense cost curves, insurance, the arms race | 10-economics | pass |
| 11 | Case studies: Mafiaboy 2000, Mirai/OVH/Dyn 2016, GitHub memcached 2018, AWS CLDAP 2020, record DDoS 2023-2026 | 11-cases | pass |
| 12 | RamShield synthesis: full attack-to-defense matrix mapped to detector/mitigator surfaces | 12-synthesis | pass |

## Per-module requirements

Every module defines: study scope (what particle must read/derive), 3 quiz
questions reviewer grades, chapter outline, and the telemetry signature the
chapter must produce for the load harness.

Sources baseline (any module): CAIDA, Cloudflare Radar + Learning Center,
Akamai state-of-the-internet reports, Q1 2026 threat reports, RFCs (BCP38,
RFC 5635, RFC 7999, RFC 4732), academic: Kuzmanovic & Knightly 2003,
Crosby & Wallach 2006 (资源 exhaustion), APWG/MAWG reports. Peer-reviewed
preferred over blogs; every claim in a chapter carries a source tag:
[LIT] published, [DERIVED] computed, [OPINION] flagged.

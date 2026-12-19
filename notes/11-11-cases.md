### 1 | mechanics

Case studies tie the curriculum's mechanics to real events. Mafiaboy (Feb 2000) — a 15-year-old's distributed ICMP/HTTP flood against Yahoo, Amazon, CNN, eBay, Dell, E*Trade; peak ~1 Gbps, trivial by modern scale but the first mainstream-damaging DDoS; showed a single actor with rented hosts could take down the largest sites [LIT]. Mirai/OVH/Dyn (2016, cross-cite module 7) — 1.1 Tbps OVH peak from ~100k IoT bots; Dyn's DNS-resolution loss cascaded to Twitter, GitHub, Netflix — target selection, not raw size, is what does damage [LIT]. GitHub memcached (2018) — 1.35 Tbps peak, UDP reflection off open memcached servers (~51,000x amplification factor), absorbed by Akamai Prolexic in ~8 min [LIT]. AWS CLDAP (2020) — 2.3 Tbps peak, reflection off connectionless LDAP, absorbed at AWS edge [LIT]. Record DDoS 2023-2026 — HTTP/2 Rapid Reset (Oct 2023, 398M rps Google / 201M rps Cloudflare, cross-cite module 5); no larger volumetric record since ~2023 that is publicly corroborated; the frontier moved to protocol-level and application-layer [LIT/OPINION].

### 2 | incidents & scale

- **Mafiaboy (Feb 2000)** — Yahoo, Amazon, CNN, eBay, Dell, E*Trade down or degraded; ~1 Gbps peak; arrested May 2000, sentenced Sep 2000 [LIT].
- **Mirai vs OVH (Sept 2016)** — 1.1 Tbps peak, ~150 Gbps sustained, pure IoT swarm [LIT].
- **Mirai vs Dyn (Oct 2016)** — DNS-resolution loss cascading to Twitter, GitHub, Netflix [LIT].
- **GitHub memcached (Mar 2018)** — 1.35 Tbps peak, ~51,000x amplification, absorbed by Akamai Prolexic in ~8 min [LIT].
- **AWS CLDAP (Feb 2020)** — 2.3 Tbps peak, absorbed at AWS edge [LIT].
- **HTTP/2 Rapid Reset (Oct 2023)** — 398M rps Google, 201M rps Cloudflare; CVE-2023-44487 [LIT].
- **2023-2026 frontier** — no publicly corroborated volumetric record above the 2023 peaks; the frontier moved to protocol and application layers [OPINION].

### 3 | detection & blind spots

- **Mafiaboy-era detection** — no statistical detectors deployed; the attacks were caught by manual analysis and ISP cooperation. The blind spot was organizational, not technical [DERIVED].
- **Mirai-era detection** — volumetric thresholds caught the attack but not the *predisposition*; the scan/brute pipeline (module 7) was invisible to per-destination rps detectors. Blind spot: the attack phase is downstream of an unmonitored build-up phase [DERIVED].
- **Memcached-era detection** — amplification factors >50,000x mean the attack arrives at near-line-rate with zero warning; the only defense is upstream (BCP 38 at the ISP, cross-cite module 9). Blind spot: anything defender-side is too late [DERIVED].
- **Rapid Reset-era detection** — the attack is protocol-legal; per-connection stream caps are the fix, not volumetric detection. Blind spot: detectors tuned to volumetric/pps/rps signals all miss it [DERIVED].
- **Blind spot overall: cross-case pattern** — every case study needed a *different* detector; no single detector catches all five. Detection composition (module 8) is the general answer, but each composition must be re-tuned for the next vector [DERIVED/OPINION].

### 1 | mechanics

Botnets: compromised device fleets under C2 coordination. Mirai (2016) — Telnet-brute 60+ default credential pairs against IoT devices (DVRs, cameras, routers), then a binary dropper fetches per-architecture malware over the same channel; the bot scans on two ports and reports to a hard-coded C2 over a binary protocol [LIT: MalwareMustDie, Cloudflare Mirai papers]. Lineage: Mirai → Okiru/Satori (scan-and-infect without brute), Persirai, Mukashi, Mozi (P2P C2 replacing central server), and modern AISURU/BOTNET.XOR with per-variant encryption [LIT]. Booters/stressers-as-a-service rent amplification + reflection capacity to non-technical buyers; pay-per-attack model collapses the skill barrier [LIT: Krebs on Security booter census]. IoT swarms add three operational levers: (a) credential reuse for fleets, (b) perpetual scan bandwidth (a Mirai bot scans on average >1 destination/s), (c) bot churn — infections burn devices fast (bricking, takedowns), so the operator needs a steady scanning pipeline [DERIVED from scan-rate analyses].

### 2 | incidents & scale

- **Mirai vs OVH (Sept 2016)** — peak ~1.1 Tbps, ~150 Gbps sustained on the OVH games estate; largest then-record, pure IoT swarm [LIT].
- **Mirai vs Dyn DNS (Oct 2016)** — 10s of Gbps at Dyn, but the damage was DNS-resolution loss cascading to Twitter, GitHub, Netflix; showed botnet value is target selection, not raw size [LIT].
- **Mozi (2019-2023)** — P2P C2 DDoS botnet; IBM X-Force counted hundreds of thousands of active nodes at peak before the kill-switch (Aug 2023) [LIT].
- **Booter market** — Krebs-on-Security census (2012-2016) counted >500 public booters, median price $20-50/month, ~1,000-10,000 paid attacks/week per large booter [LIT].
- **AISURU/BOTNET.XOR (2024-2025)** — >150,000 IoT nodes reported, HTTP/2-capable, overlapping infrastructure with the "RapperBot" ecosystem [LIT: QiAnXin/Bamboo reports].

### 3 | detection & blind spots

- **Scan-rate anomaly per source** — Mirai-lineage bots scan on 23/2323/8080 continuously; a per-source destination-discovery rate far above background is a leading signal [DERIVED]. Blind spot: botnets that throttle scan rate or piggyback on normal-looking flows.
- **C2 protocol fingerprints** — Mirai binary C2 (stage-1 handshake), Mozi DHT-derived messages, AISURU XORed payloads; DPI signatures work per-lineage but rot with each re-encryption [DERIVED]. Blind spot: fully encrypted or domain-fronted C2.
- **Credential-stuffing bursts** — Telnet/SSH brute attempts per source over a window: Mirai tried 60+ pairs per target; per-source brute rate is high relative to user behavior [DERIVED]. Blind spot: distributed slow-brute.
- **Booter reflection** — inbound amplification with spoofed source IP: anti-spoofing (BCP 38) at the edge kills the inbound spoof, not the botnet [DERIVED].
- **Blind spot overall** — bot count is a lagging metric; scanning-pipeline and C2-channel signals lead. A fleet that never scans (hand-loaded) is invisible to scan-rate detectors entirely [DERIVED].

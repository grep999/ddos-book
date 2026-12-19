### 1 | mechanics

Synthesis matrix: rows = attack classes from modules 1-7, columns = detection surfaces and mitigators from modules 8-9. Volumetric (UDP/ICMP flood) — detected by `rps_threshold`/`subnet_batch`, mitigated by bloom-tracked block + RTBH/FlowSpec. Reflection/amplification — detected by per-source pps (post-spoof filter), mitigated by BCP 38 upstream + block TTL. Protocol (SYN flood, HTTP/2 Rapid Reset) — detected by `l7_rps`/`reset_pct` and pulse tracker, mitigated by protocol caps (SYN cookies/stream limits). Low-rate/shrew — detected by change-point/pulse tracker, mitigated by rate-limit not block. Botnet fleet — detected by subnet clustering + bloom promotion, mitigated by per-/32 RTBH. Mesh peer abuse — bounded by replay cache cap, mitigated by peer-drop. Each row has a detector, an actuator, and a blind spot; no row is fully closed [DERIVED].

### 2 | incidents & scale

Cross-cite the module 11 case studies as anchors: Mafiaboy (volumetric), Mirai/OVH (fleet), Mirai/Dyn (target selection), GitHub memcached (reflection), AWS CLDAP (reflection), Rapid Reset (protocol). No new incidents — synthesis only [LIT].

### 3 | detection & blind spots

- **Matrix blind spot: shaping** — an attacker who shapes traffic to sit at the intersection of all detectors' blind spots (sub-threshold rps, distributed entropy, slow drift) evades every row; composition reduces but does not eliminate this [DERIVED].
- **Matrix blind spot: actuator coupling** — RTBH/FlowSpec are shared with mesh peer management; a bug in one path can disable the other, so the synthesis is only as strong as its weakest actuator [DERIVED].
- **Matrix blind spot: blind-spot drift** — every detector's blind spot is a function of its parameters; attackers who know the config (`ewma_alpha: 0.3`, `rps_threshold: 500`, `rate_window_secs: 10`) can shape to the exact constants [DERIVED].
- **Overall: no complete defense** — the synthesis is a layered best-effort, not a proof; the residual risk is the union of all rows' blind spots [DERIVED/OPINION].

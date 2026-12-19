### 1 | mechanics

The DDoS economy is an arms race between the cost of attack and the cost of defense. Attack side: booters/stressers rent amplification + reflection capacity; the marginal cost of a Gbps-second drops as more amplifiers come online, so pricing per attack falls over time while peak capacity rises. Defense side: anycast + CDN absorb more capacity per dollar than any per-customer scrubbing farm, so the defense cost curve rises sub-linearly relative to attack capacity for the largest operators. This asymmetry is the industry's structural advantage — but only for operators who own the edge. Insurance: cyber policies now routinely cover business interruption from DDoS; premiums price the residual risk after the insured's own mitigation (BCP 38, scrubbing contract). The arms race dynamic: every new amplification vector is met with a new filter, every new filter met with a new evasion — the equilibrium is a moving window, not a stable state.

### 2 | incidents & scale

- **Booter market (Krebs census, cross-cite module 7)** — >500 public booters, median $20-50/month, ~1,000-10,000 paid attacks/week per large booter [LIT].
- **GitHub 2018 memcached** — 1.35 Tbps peak, Akamai Prolexic absorbed within ~8 min; the defense cost was a standing contract, not per-incident [LIT].
- **AWS Shield 2020 2.3 Tbps CLDAP** — absorbed by AWS edge; the defense cost is amortized across all AWS customers [LIT].
- **Cyber insurance market** — no public per-incident DDoS payout data is consistently disclosed; industry reporting (e.g., Marsh, Hiscox) shows DDoS as a named peril in most cyber policies since ~2018 [OPINION/LIT-hedge].
- **Attack cost floor** — the cheapest observable attack is a single booter "stress test" tier, historically $5-20 for a 15-60 s burst; the exact market rates fluctuate and are not consistently public [OPINION/LIT-hedge].

### 3 | detection & blind spots

- **Cost asymmetry blind spot** — the defender pays per POP, the attacker pays per attack; the defender's marginal cost of absorbing a larger attack is amortized, the attacker's is not. The blind spot is the attacker who uses a *free* amplification vector (public memcached, open DNS resolvers), paying zero marginal cost [DERIVED].
- **Insurance moral hazard** — coverage can reduce the incentive to invest in edge defense, raising the residual loss when the insurer's own limits cap out [OPINION].
- **Arms-race blind spot** — defenders who model the attacker's *current* capability, not the *next* capability, are always one vector behind; module 6's pulse tuning is the statistical-detector analog of this lag [DERIVED].
- **Booter pricing blind spot** — public booter prices are a lagging, noisy signal; the actual marginal cost of launching an attack can be far lower when the operator already owns the botnet [DERIVED].
- **Blind spot overall: attribution** — the economic analysis of DDoS is hard because attribution is rare; incident-level cost curves are mostly reconstructed from defender-side telemetry only [DERIVED].

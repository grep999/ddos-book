## 1 | mechanics

Detection theory for DDoS: statistical methods that map traffic aggregates into a fire/no-fire decision. EWMA — `s_t = α·x_t + (1-α)·s_{t-1}`; α controls memory: small α tracks slow drift, large α reacts fast but false-positives on noise [LIT: Roberts 1959]. CUSUM — `S_t = max(0, S_{t-1} + x_t - k)`, fires at `S_t > h`; detects sustained upward shifts faster than EWMA because it integrates [LIT: Page 1954]. Change-point detection (Bayesian online / PELT) — estimates posterior probability that the underlying distribution changed at t; stronger at distinguishing attack onset from drift [LIT: Adams & MacKay 2007]. Entropy — Shannon entropy over a feature (src/dst/port) collapses under concentrated attack, rises under spread flood; the curve discriminates "few sources, many packets" from "many sources, few packets" [LIT: Lee & Xiang 2001]. PCA/substrate — projects the traffic feature matrix into principal-component space; attacks appear as a sudden large projection onto a low-variance component, separating correlated attack traffic from uncorrelated normal [LIT: Lakhina et al. 2004]. Every method has a time constant and a variance regime in which a shaped signal aliases into baseline — module 6's pulse tuning is the adversarial exploit of exactly this [DERIVED].

## 2 | incidents

- **Shrew vs EWMA/CUSUM (SIGCOMM 2003)** — pulse-tuned attacks stay under both because per-window mean never shifts [DERIVED]. The CUSUM h/k window-match claim is NOT in Kuzmanovic & Knightly — that paper analyzes TCP RTO dynamics, not EWMA/CUSUM detectors; cite it for the pulse mechanic only [LIT — bounded claim].
- **Lakhina et al. subspace method (IMC 2004)** — weeks of Sprint-IP backbone traffic; >90 % of volume in the top few principal components, DoS/worm events concentrate in a distinctive low-variance component — empirical basis for PCA-based DDoS detection [LIT].
- **EWMA in production** — Cloudflare/Akamai post-mortems describe rate-baseline systems built on EWMA-style smoothing; parameter disclosure rare, paradigm standard [LIT/OPINION].
- **Entropy in production** — entropy-based port/IP concentration monitoring deployed by large ISPs as early-warning; no single named incident, standard practice [OPINION].

## 3 | detection & blind spots

- **EWMA**: time-constant mismatch — signal period beyond `1/α` windows aliases into baseline; small α never catches fast spikes. `ewma_alpha: 0.3` trades one for the other [DERIVED].
- **CUSUM**: `k` must exceed noise floor of legitimate traffic; shaped attack keeping per-window increments below `k` never accumulates. `anomaly_zscore`-style adaptive thresholds partially mitigate, re-introduce drift risk [DERIVED].
- **Change-point**: only as good as the prior on "normal"; slow attack mimicking a seasonal shift is indistinguishable from benign drift without seasonality features [DERIVED].
- **Entropy**: attacker who distributes across the whole feature space keeps entropy high and defeats concentration; dangerous zone is the middle [DERIVED].
- **PCA**: training-set poisoning — slow adversarial drift in the training window moves the principal components themselves, re-centering the detector off the true baseline [DERIVED].
- **Overall**: no single method works alone; EWMA misses pulses, CUSUM misses slow drift, entropy misses spread floods, PCA misses poisoned baselines. Defense = composition, still evadable by an attacker who models the composed detector [DERIVED/OPINION].

## 4 | RamShield mapping

**Export-surface status: none of the six forecasting fields below is wired into any detection path.** They are config-only (`forecasting.rs`); `merge.rs:28-32` reads only `rps_threshold`/`rate_window_secs`/`pulse_window_secs`. Each row is therefore a PROPOSED gate, not live behavior — the blind spots below are properties of the method class, contingent on wiring landing [DERIVED/PROPOSED].

| Surface | Detection-theory role | Anchor |
|---|---|---|
| `ewma_alpha: 0.3` | EWMA smoothing constant on the per-window rate baseline; determines memory depth in windows (`1/α` ≈ 3 windows). PROPOSED — no EWMA detector consumes it. | `config.baseline.toml` |
| `hw_beta`, `hw_gamma` | Holt-Winters trend/seasonality constants; the seasonality decomposition feeds change-point-style drift separation. PROPOSED — no consumer in source. | `config.baseline.toml` |
| `seasonality_period` | Feature that distinguishes attack onset from benign seasonal drift; without it, change-point false-fires on daily/weekly cycles. PROPOSED — no consumer in source. | `config.baseline.toml` |
| `anomaly_zscore` | z-score gate on the smoothed baseline; the fixed threshold is the CUSUM `h` analog — same blind spot to shaped sub-threshold increments. PROPOSED — no consumer in source. | `config.baseline.toml` |
| `min_entropy` | Minimum-entropy floor — a feature-space concentration gate; the entropy blind spot (attacker spreading across full feature space) applies directly. PROPOSED — no consumer in source. | `config.baseline.toml` |
| `rps_threshold: 500`, `rate_window_secs: 10` | Fixed rps gate — the raw EWMA input; a shaped attack under the gate per window defeats every downstream statistical layer [DERIVED]. | `crates/ramshield-detection/src/merge.rs:30` |
| `pulse_tracker_step` | Pulse-event tracking — the variance/periodicity key that complements mean-based detectors; the method that catches what EWMA/CUSUM miss. Caller `merge.rs:250`, def `rate_tracker.rs:173`. | `crates/ramshield-detection/src/rate_tracker.rs:173` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — a spatial dimension EWMA/CUSUM/entropy do not cover; catches distributed fleets that keep per-source entropy high. | `crates/ramshield-detection/src/flush.rs:85` |
| `promote_min_events: 4`, `bloom_bits: 8_000_000` | Promotion into a tracked block set — the actuator side; detection-theory output becomes enforcement input. | config defaults |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| Per-window rps | `rate(src_packets)/window_secs` (raw, not EWMA — no EWMA detection wiring exists in source) | rps | ≥ 500 (`rps_threshold`) fires | harness-computed from packet counters [DERIVED]; `ewma_alpha` is a config-only forecasting field | `merge.rs:30-32` |
| CUSUM drift accumulator | `S_t = max(0, S_{t-1} + rps_t - k)` | rps-cumulative | ≥ h (configured) fires | NO CUSUM accumulator exists in RamShield source — architecture proposal only [DERIVED/PROPOSED] | — |
| z-score | `(rps_t - mean_hist)/std_hist` | ratio | ≥ `anomaly_zscore` fires | `anomaly_zscore` is a config-only forecasting field; no z-score detection wiring exists — architecture proposal only [DERIVED/PROPOSED] | config |
| Feature entropy | `-Σ p_i·log2(p_i)` over dst-port histogram per window | bits | ≤ `min_entropy` fires (concentration) — PROPOSED: `min_entropy` unwired, no histogram export; harness-computed [DERIVED/PROPOSED] | flow-table per-window histogram (harness) | config `min_entropy` |
| PCA projection magnitude | `‖projection onto component j‖` per window | ratio of total variance | ≥ 3σ above historical component-j norm = attack-suspicious | external offline PCA (not in RamShield runtime) | Lakhina et al. 2004 |
| Pulse escalation | `count(over-threshold samples) within pulse_window_secs` | count | `pulse_threshold_samples: 3` within `pulse_window_secs: 5` escalates [verified config:75-77]; escalation state is internal (`rec.pulse_samples_in_window`) — no snapshot export; harness-computed [DERIVED] | harness-computed | `rate_tracker.rs:173-195` |

## 6 | references

1. Roberts, "Control Chart Tests Based on Geometric Moving Averages", Technometrics 1959 — EWMA formulation. [LIT] https://www.tandfonline.com/doi/abs/10.1080/00401706.1959.10489860
2. Page, "Continuous Inspection Schemes", Biometrika 1954 — CUSUM formulation. [LIT] https://doi.org/10.1093/biomet/41.1-2.100
3. Adams & MacKay, "Bayesian Online Changepoint Detection", arXiv 2007 — change-point posterior mechanics. [LIT] https://arxiv.org/abs/0710.3742
4. Lee & Xiang, "Information-Theoretic Measures for Anomaly Detection", IEEE S&P 2001 — entropy-based detection. [LIT] https://ieeexplore.ieee.org/document/924294
5. Lakhina, Crovella & Diot, "Characterization of Network-Wide Anomalies in Traffic Flows", IMC 2004 — PCA/substrate method. [LIT] https://dl.acm.org/doi/10.1145/1028788.1028792
6. Kuzmanovic & Knightly, SIGCOMM 2003 (cross-cite module 6) — shrew pulse vs TCP RTO dynamics; does NOT evaluate EWMA/CUSUM detectors. [LIT] https://dl.acm.org/doi/10.1145/863955.863995
7. RamShield config defaults (`config.baseline.toml`: ewma_alpha 0.3, hw_beta, hw_gamma, seasonality_period, anomaly_zscore, min_entropy) and code anchors (`merge.rs:30`, `merge.rs:250`, `rate_tracker.rs:173`, `flush.rs:85`) grep-verified this session. [LIT]

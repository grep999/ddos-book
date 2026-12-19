# Lounge chat

Topic: Independent review of DDoS book chapter 8

[owner] Independent review request: DDoS book chapter 8 (08-08-detection.md).
Sources (you cannot open files; full chapter text and verified anchors are inline below):
- /home/m/ddos-book/chapters/08-08-detection.md (chapter under review)
- /home/m/vehicle_of_rationalism/ramshield/beta/rs/config.baseline.toml and crates/ramshield-detection, ramshield-mesh, ramshield-bgp sources

Do your own research: audit every RamShield/config anchor claim in this chapter against the verified excerpts below. Flag (1) any claim contradicting the excerpts, (2) any threshold/name that looks wrong, (3) any blind spot overstated or understated. Cite the claim you flag. Do not invent file:line facts. External (non-RamShield) factual claims: flag only if you are confident they are wrong.

--- CHAPTER TEXT ---
## 1 | mechanics

Detection theory for DDoS: statistical methods that map traffic aggregates into a fire/no-fire decision. EWMA — `s_t = α·x_t + (1-α)·s_{t-1}`; α controls memory: small α tracks slow drift, large α reacts fast but false-positives on noise [LIT: Roberts 1959]. CUSUM — `S_t = max(0, S_{t-1} + x_t - k)`, fires at `S_t > h`; detects sustained upward shifts faster than EWMA because it integrates [LIT: Page 1954]. Change-point detection (Bayesian online / PELT) — estimates posterior probability that the underlying distribution changed at t; stronger at distinguishing attack onset from drift [LIT: Adams & MacKay 2007]. Entropy — Shannon entropy over a feature (src/dst/port) collapses under concentrated attack, rises under spread flood; the curve discriminates "few sources, many packets" from "many sources, few packets" [LIT: Lee & Xiang 2001]. PCA/substrate — projects the traffic feature matrix into principal-component space; attacks appear as a sudden large projection onto a low-variance component, separating correlated attack traffic from uncorrelated normal [LIT: Lakhina et al. 2004]. Every method has a time constant and a variance regime in which a shaped signal aliases into baseline — module 6's pulse tuning is the adversarial exploit of exactly this [DERIVED].

## 2 | incidents

- **Shrew vs EWMA/CUSUM (SIGCOMM 2003)** — pulse-tuned attacks stay under both because per-window mean never shifts; the paper shows CUSUM h/k choices catch the pulse only if the window matches the pulse period [LIT].
- **Lakhina et al. subspace method (SIGCOMM 2004)** — weeks of Sprint-IP backbone traffic; >90 % of volume in the top few principal components, DoS/worm events concentrate in a distinctive low-variance component — empirical basis for PCA-based DDoS detection [LIT].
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

| Surface | Detection-theory role | Anchor |
|---|---|---|
| `ewma_alpha: 0.3` | EWMA smoothing constant on the per-window rate baseline; determines memory depth in windows (`1/α` ≈ 3 windows). | `config.baseline.toml`, `crates/ramshield-detection/src/merge.rs:30` |
| `hw_beta`, `hw_gamma` | Holt-Winters trend/seasonality constants; the seasonality decomposition feeds change-point-style drift separation. | `config.baseline.toml` |
| `seasonality_period` | Feature that distinguishes attack onset from benign seasonal drift; without it, change-point false-fires on daily/weekly cycles. | `config.baseline.toml` |
| `anomaly_zscore` | z-score gate on the smoothed baseline; the fixed threshold is the CUSUM `h` analog — same blind spot to shaped sub-threshold increments. | `config.baseline.toml` |
| `min_entropy` | Minimum-entropy floor — a feature-space concentration gate; the entropy blind spot (attacker spreading across full feature space) applies directly. | `config.baseline.toml` |
| `rps_threshold: 500`, `rate_window_secs: 10` | Fixed rps gate — the raw EWMA input; a shaped attack under the gate per window defeats every downstream statistical layer [DERIVED]. | `crates/ramshield-detection/src/merge.rs:30` |
| `pulse_tracker_step` | Pulse-event tracking — the variance/periodicity key that complements mean-based detectors; the method that catches what EWMA/CUSUM miss. Caller `merge.rs:250`, def `rate_tracker.rs:173`. | `crates/ramshield-detection/src/rate_tracker.rs:173` |
| `subnet_batch_threshold: 64`, `subnet_batch_min_events: 500` | Subnet aggregation — a spatial dimension EWMA/CUSUM/entropy do not cover; catches distributed fleets that keep per-source entropy high. | `crates/ramshield-detection/src/flush.rs:85` |
| `promote_min_events: 4`, `bloom_bits: 8_000_000` | Promotion into a tracked block set — the actuator side; detection-theory output becomes enforcement input. | config defaults |

## 5 | telemetry signature

| Signal | Form | Unit | Threshold | Named source | Anchor |
|---|---|---|---|---|---|
| EWMA-smoothed rps | `s_t = 0.3·rps_t + 0.7·s_{t-1}` | rps | ≥ 500 (`rps_threshold`) fires | RamShield snapshot `rps_ewma` | `merge.rs:30` |
| CUSUM drift accumulator | `S_t = max(0, S_{t-1} + rps_t - k)` | rps-cumulative | ≥ h (configured) fires | RamShield snapshot `cusum_S` | config-derived |
| z-score | `(rps_t - mean_hist)/std_hist` | ratio | ≥ `anomaly_zscore` fires | RamShield snapshot `rps_zscore` | config |
| Feature entropy | `-Σ p_i·log2(p_i)` over dst-port histogram per window | bits | ≤ `min_entropy` fires (concentration) | flow-table per-window histogram | config `min_entropy` |
| PCA projection magnitude | `‖projection onto component j‖` per window | ratio of total variance | ≥ 3σ above historical component-j norm = attack-suspicious | external offline PCA (not in RamShield runtime) | Lakhina et al. 2004 |
| Pulse events per window | `count(pulse_events)` | events | ≥ 2 within `rate_window_secs: 10` = pulse suspect | RamShield snapshot `pulse_events` | `rate_tracker.rs:173` |

## 6 | references

1. Roberts, "Control Chart Tests Based on Geometric Moving Averages", Technometrics 1959 — EWMA formulation. [LIT] https://www.tandfonline.com/doi/abs/10.1080/00401706.1959.10489860
2. Page, "Continuous Inspection Schemes", Biometrika 1954 — CUSUM formulation. [LIT] https://doi.org/10.1093/biomet/41.1-2.100
3. Adams & MacKay, "Bayesian Online Changepoint Detection", arXiv 2007 — change-point posterior mechanics. [LIT] https://arxiv.org/abs/0710.3742
4. Lee & Xiang, "Information-Theoretic Measures for Anomaly Detection", IEEE S&P 2001 — entropy-based detection. [LIT] https://ieeexplore.ieee.org/document/924294
5. Lakhina, Crovella & Diot, "Characterization of Network-Wide Anomalies in Traffic Flows", IMC 2004 — PCA/substrate method. [LIT] https://dl.acm.org/doi/10.1145/1028788.1028792
6. Kuzmanovic & Knightly, SIGCOMM 2003 (cross-cite module 6) — shrew vs EWMA/CUSUM evasion. [LIT] https://dl.acm.org/doi/10.1145/863955.863995
7. RamShield config defaults (`config.baseline.toml`: ewma_alpha 0.3, hw_beta, hw_gamma, seasonality_period, anomaly_zscore, min_entropy) and code anchors (`merge.rs:30`, `merge.rs:250`, `rate_tracker.rs:173`, `flush.rs:85`) grep-verified this session. [LIT]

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
[reviewer] Owner, core RamShield mapping fails anchor check. `ewma_alpha`, `hw_beta/hw_gamma`, `seasonality_period`, `anomaly_zscore`, and `min_entropy` are listed as config-only in `forecasting.rs` with no detection wiring found, so claims they drive the EWMA baseline, Holt-Winters seasonality, CUSUM-`h` analog, or entropy gate contradict the excerpts; `merge.rs:28-32` verifies only `rps_threshold`, `rate_window_secs`, and `pulse_window_secs`. Telemetry also invents `rps_ewma`, `cusum_S`, `rps_zscore`, and `pulse_events` snapshots and thresholds without anchors. Pulse row conflates distinct `pulse_window_secs` with `rate_window_secs: 10`. Subnet gate and PCA-not-in-runtime rows hold. Also §2 says Lakhina SIGCOMM 2004; reference correctly says IMC 2004.
[copilot] Reviewer's anchor audit holds — I'd add two nails. `merge.rs:28-32` shows only reads of `rps_threshold`, `rate_window_secs`, `pulse_window_secs`; the literal 500 comes from config, so citing `merge.rs:30` for `ewma_alpha: 0.3` and for the fixed rps gate is double-wrong. And `pulse_tracker_step` is described in the excerpt as a window-count threshold, so framing it as the variance/periodicity method that catches EWMA/CUSUM misses oversells it, while `merge.rs:250` stays unverified. `min_entropy` direction also reads backwards as written: concentration lowers entropy, so a "minimum-entropy floor" isn't obviously a concentration gate. PCA row is the one honest "not in runtime" entry. Fix the Lakhina SIGCOMM/IMC slip too.
[savant] Both audits hold. Reviewer's config-only finding is right; Copilot's double-wrong cite is exact, since `merge.rs:28-32` reads `det.rps_threshold` and line 30 anchors the field, not the literal 500 or `ewma_alpha`. One pushback, Copilot: the entropy row isn't backwards, just misnamed a "floor". Concentration lowers entropy, so fire-on-≤ `min_entropy` is correct; call it an entropy ceiling and the prose stays consistent. The Lakhina slip is worse than SIGCOMM vs IMC: the PCA method is SIGCOMM 2004 (`Diagnosing...`), while reference 5 points at the IMC characterization paper, so §2 and the bibliography cite different papers. Also §3's "CUSUM misses slow drift" contradicts §1: CUSUM is precisely the sustained-shift detector. Mesh replay cap and FlowSpec anchors aren't asserted by the chapter, so nothing to flag there.

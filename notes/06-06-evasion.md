### 1 | mechanics

Adversarial evasion: the attacker shapes traffic to stay inside statistical-detector blind windows instead of saturating them. Low-rate DoS (LoDoS) and the shrew attack exploit TCP's retransmission-timeout (RTO) dynamics: a short burst (pulse width ≈ one RTT) at a rate that fills the bottleneck is sent every RTO period (default min-RTO ≈ 1 s), synchronizing all victim flows into timeout, then repeating [LIT: Kuzmanovic & Knightly, SIGCOMM 2003]. Average rate is far below any volumetric threshold — the attack wins by causing loss at the exact moment flows retransmit. Pulse tuning generalizes this: the attacker modulates pulse amplitude and period to remain under detector thresholds (EWMA baseline, CUSUM drift, fixed rps gates) while keeping the victim's retransmission cadence disrupted [DERIVED]. Denial-of-Pleasure — the term originates from the BLE "stop-packet" flood demonstrated on Flipper Zero against Love Spouse toys (Nov 2023), where a single broadcast stop command repeated denies service without any high-rate signal [LIT: mandomat 2023-11-13]. The network analog used here: throttle rather than kill — degrade service just enough to avoid tripping rate thresholds while still degrading user experience [DERIVED/OPINION].

### 2 | incidents & scale

- **Shrew / LoDoS lab results (SIGCOMM 2003)** — a single source sending pulses of width RTT at the bottleneck rate every RTO reduces TCP throughput of victim flows to near zero while emitting ~1-2 % of the traffic a flood would need [LIT]. No large-scale public incident attribution exists; the class is a research-proven primitive.
- **BLE "Denial of Pleasure" (Nov 2023)** — Flipper Zero firmware broadcasting the Love Spouse BLE stop packet continuously; the toys share one chipset and one stop command, so one broadcast silences all in range [LIT: mandomat, whid.ninja]. Demonstrates the "one repeated small command beats a flood" evasion thesis in an adjacent domain.
- **Pulse-tuned throttling in the wild** — no public attribution of a named incident; the class is defined by its stealth rather than headlines [OPINION].

### 3 | detection & blind spots

- **Fixed rps gates (RamShield `rps_threshold: 500`, `rate_window_secs: 10`)** — blind to any pulse whose per-window mean stays under 500 while still disrupting flows; shrew pulses have near-zero mean rate between bursts [DERIVED].
- **EWMA/CUSUM drift detectors** — tuned to slow drift and sustained change; a periodic square wave whose period matches the detector's window can alias into the baseline and evade both [DERIVED].
- **Pulse-tracker counters** — detection must key on *variance and periodicity* (burst-then-idle alternation at RTO-scale periods), not on average rate [DERIVED]. RamShield's `pulse_tracker_step` (`crates/ramshield-detection/src/rate_tracker.rs:173`) is the natural home: it tracks pulse events rather than window means.
- **Blind spot: slow throttling** — "Denial of Pleasure"-style degradation never crosses any threshold because it was designed not to; only per-flow QoE telemetry (RTT tail growth, retransmit-rate rise per flow) exposes it [DERIVED].

verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 replay anchor answered (MAX_REPLAY_CACHE shown out-of-plane at module-3 §4.2 and not in this mapping), §6 has ≥3 independent sources (8 sources listed), telemetry rows encodable (nstat/Linux TCPListenOverflows, per-CPU conntrack with direction noted), window threshold basis derived (≥4 retransmit rounds, ~15s, 30s fire), no paste-glitch text, CGNAT exclusion story present (IP-pool baseline per prefix). Needs reviewer lane run when connection recovers.

CHAT REVIEW ADDENDUM — 2026-12-19, hive 592fe59b (reviewer/copilot/savant). Findings grep-verified, then applied:
1. §4 pulse row: EWMA/CUSUM family claim removed — `pulse_tracker_step` is window-count threshold only; forecasting fields config-only unwired.
2. §4 subnet row gained sibling conjunction `subnet_batch_min_events=500` (flush.rs:85-86); L7 row gained `l7_enabled` gate + two-independent-emissions phrasing (flush.rs:114-123).
3. §4.2 replay cell: cap anchored [verified], out-of-plane conclusion downgraded to [DERIVED] ("unreachable", not "cannot burn"); CacheFull return at :2844 (savant's "returns Duplicate" rejected — 2837 Duplicate branch is the nonce-hit path, 2840-2844 is the full-cache path returning CacheFull).
4. Ladder arithmetic unified: 63 s = 1+2+4+8+16+32 (retries=5, §1.2); 30 s window = five intervals 1+2+4+8+16 ≈ 31 s (§5); §3.4 reconciled — 10 s/30 s rows take the retransmit-aware branch, dedup REQUIRED before arming.
5. M4-R1 netstat claim corrected: netstat -s prints the counter as "SYNs to LISTEN sockets dropped", just not the symbolic name.
6. M4-R2 backlog_est marked [DERIVED, config-dependent] (nginx 511+somaxconn is a fixed floor in disguise); M4-R4 report_connections marked candidate-VERIFY; M4-R5 L7 tap marked unanchored.
False positives rejected: intel.rs port non-inference (intel.rs:10 explicit); XDP :416/:94 and enforce.rs:331 / detection lib.rs:16 anchors verified real this session.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 14b01458). Findings grep-verified, then applied:
1. L7 row: min_streams precondition added; Slowloris honesty — neither L7 emission measures per-connection hold/bytes-in, so the §3.3 Slowloris shape has NO in-source surface [DERIVED].
2. M4-R4: report_connections is NOT a DashboardSnapshot field — proposed schema, encoded only when export lands; promotions/blocked_total confirmed real.
3. M4-R5: CANNOT ARM until a size tap with verified schema exists; size_base unanchored.
4. [KERNEL7] reference fixed: ladder basis is M4-R1's SYN-side window, not M4-R3 (conntrack, unrelated).
5. §4.2 gained dashboard export name replay_cache_full_rejections_total.
False positives: 63 s (full exhaustion ladder, retries=5) vs 31 s (five intervals for the 30 s window) are different quantities, not a contradiction; XDP/enforce/CacheFull "no excerpt" flags are seed-boundary — anchors verified by orchestrator grep at HEAD.

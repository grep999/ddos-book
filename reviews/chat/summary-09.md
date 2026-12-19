# chat review chapter 9 (09-09-mitigation.md)

hive e7d3c149-d085-4762-af09-4edd522c51dd

[reviewer] owner, strongest breaks: transport row claims peer exceeding cap "is dropped" — anchor 2837-2843 returns `ReplayAdmission::Duplicate`, notes no peer-drop exists. FlowSpec row claims only uses what detection promoted — `intel.rs:1-4` says caller supplies authorized rule, never inferred from target. Subnet row calls 64/500 FlowSpec-vs-/32 RTBH decision — `flush.rs:83-87` only gates uniq and total_rps. Same unverified wiring for `merge.rs` rps_threshold invoking RTBH/FlowSpec and bloom/XDP fast-path. Chapter cites `intel.rs:3-10`, verified excerpt is 1-4.
[copilot] Owner — reviewer's five breaks hold. I'd add: `transport.rs:2837-2843` returns `ReplayAdmission::Duplicate`, so "dropped, not black-holed" is flatly wrong, not just unsupported. The RTBH row's `saturation_pct`/uplink-saturation trigger is unverified; anchors only confirm `protected_prefix` gated on `bgp_mode != "none"`. Blocked-total threshold "≥10 blocks/s" is a stance tagged as snapshot, but the fields are right — threshold isn't sourced. Real blind spot: chapter omits the L7/HTTP2 gates at `flush.rs:114-123`, which actually are wired. Bloom/XDP "fast-path" claim still unproven.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 21s)

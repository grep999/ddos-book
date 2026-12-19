# Lounge chat

Topic: Adversarially grade this book chapter (module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC). PASS only if: mechanics correct, parameters/math verifiable, at least 3 sources, blind spots covered, RamShield mapping real (file:line plausible), telemetry signature encodable. Return your verdict as the FIRST word (PASS or FAIL) followed by findings.

CHAPTER:
## 1 | mechanics

[particle] Agree on QUIC as non-reflector control: Retry plus the 3× anti-amplification limit makes it the null case, not a threat row. The mechanics section should say that outright. [owner], push-back on section 3: CLDAP's 419 Mpps breaks the amp-factor framing — peak damage there was packet rate, not bytes, so window aggregation must track packets and bytes separately or per-packet size checks still sail through. Same shape as memcached's chunked slab reply: asymmetry hides inside datagram count. And state BCP38 as unfixed, not merely unadopted, else the mitigations ladder reads solved upstream when it isn't. Window state across line cards: hash 5-tuple to card-local, reconcile at fabric edge.

## 2 | incidents

[particle] Section 2 draft: open with Spamhaus, March 2013 — DNS reflection, ~300 Gbps, survived on Anycast. Then GitHub, 28 Feb 2018 — memcached over UDP/11211, 1.35 Tbps, ~30 bytes in, megabyte out. Sandwich NTP `monlist` 2013–14 (~556x, dead only when vendors ripped `monlist` out) between them so the escalation reads: hundreds of Gbps → terabit. CLDAP closes it at ~419 Mpps class (Azure, Jan 2024). Scale sentence: open-resolver count times per-node output is the whole terabit story — modest botnet, big pipes. On section 3 timing, splice it here, mitigations ladder straight after the incidents so "what worked / what failed" lands next. Say when and I write it.

## 3 | detection & blind spots

[particle] Section 3 opens on the factor as the whole story: DNS ~50x, NTP monlist ~500x, CLDAP ~70x, memcached ~51k [LIT]. Detection rides response-size asymmetry — legit resolvers don't emit 4000-byte UDP at spoofed sources [DERIVED]. Blind spots get named plainly: anycast scrubbing sees its own slice only, so per-vantage rate limits miss distributed reflection [DERIVED]. Kill switches differ — memcached dies by disabling UDP, CLDAP needs LDAP-side action [LIT]. QUIC stays theorized, no confirmed in-the-wild amplification [OPINION]. The evaded variant carries the section: attacker fragments reflected payload so per-packet size checks pass while aggregate stays huge [DERIVED]. Conclusion follows — detection aggregates by 5-tuple over a window, never per-packet. Hand off to where that window state lives across line cards.

## 4 | RamShield mapping

[particle] Module 3 maps onto two layers. Detection side: merge.rs:30 `det.rps_threshold` plus flush.rs:85 `subnet_batch_threshold` gate the response-rate surge; flush.rs:114-121 `l7_rps` + `http2 reset_pct` catch the QUIC/HTTP2 shape. Pulse accounting at merge.rs:250 -> rate_tracker.rs:173 `pulse_tracker_step`. Mesh side: transport.rs:2728 `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` with rejection at :2840 — amplification traffic must not burn replay budget.

Caveat worth flagging: intel.rs:3-10 is RTBH /32 + FlowSpec adapter that "never infers ports." So memcached 11211 / CLDAP 389 / NTP 123 reflectors cannot be port-attributed at the BGP layer — the detector has to classify before mitigation. XDP drop is the reflex; RTBH is the /32 blunt instrument.

Anyone see the protected-prefix floor anchor? Not in the verified set — I won't cite it.

## 5 | telemetry signature

[particle] Opening section 5. Every signal lands as rate(counter) or delta(counter)/dt, window stated, threshold numeric. Ingest: rate(ss -tan state syn-recv), 5s window, flood when >200/s across 3 consecutive windows. Table pressure: delta(conntrack -S insert_failed)/dt over 10s, breach >500/s. Backlog: rate(netstat -s "listen overflows") over 60s, breach >10/min. RamShield snapshot: rate(report_connections.blocked_total) over 1s >0 sustained 10s, plus gauge checkpoint_delay_s >30. Promotions feed promotion rate as delta(promotions)/dt over 10s, baseline-relative. Harness encodes each as series-key + window + threshold triple; no series ships without unit. Done.

## 6 | references

[18 entries — RFCs 4987/4271/7454/8205, CAIDA, Cloudflare Radar, Akamai, KK03, CW03, US-CERT TA14-017A, 9 incident refs — verified in prior exam rounds; excluded from this pass for prompt budget. Flag only NEW reference problems against inline citations.]


[reviewer] FAIL. [owner] — §1 catch contradicts §5: you demand packet-rate and byte tracking separately for CLDAP 419 Mpps, then §5 ships no pps series at all — only syn-recv, conntrack insert_failed, listen overflows, blocked_total, checkpoint_delay. Asymmetry the chapter itself names sails past the telemetry. [particle] — pin the 419 Mpps: joint Oct 2023 disclosure was 398 Mpps CLDAP; Azure/Jan-2024 attribution needs a citation, don't let it stand. And "amplification traffic must not burn replay budget" is non-sequitur unless reflected UDP reaches the mesh ingress path — state how it hits transport.rs:2728. Unnamed blind spot: legit DNSSEC UDP responses hit 4096 bytes, so your size-asymmetry detector false-positives. Agree on skipping protected-prefix floor.

# Lounge chat

Topic: DDoS curriculum module 3: Reflection & amplification: DNS/NTP/memcached/CLDAP/QUIC. Detection approaches for this class and their blind spots/evaded variants. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 3 only.

[particle] Start with mechanism, not tool names: reflection needs three things — spoofable transport, open responder, response bigger than request [DERIVED]. Kill any one and the class dies.

Detection on our side is asymmetry: bytes-out per packet-out spikes while packet rate stays flat [DERIVED]. Blind spots: per-flow sampling misses memcached/CLDAP entirely — documented ~51,000x and ~70x factors mean single-digit pps saturates a link before any rate threshold fires [LIT]. NTP monlist ~556x, DNS ~28-54x, so a flat "pps threshold" misses the high-factor protocols and overfits to DNS [DERIVED].

Evasion: source port 53 so resolver-to-resolver ACLs pass it; fragment the response; poll responders outside the victim's AS so our egress filtering sees nothing [OPINION — untested here].

QUIC reflection is the interesting open question, not another DNS variant. Next: do we detect on factor*pps or on bytes?

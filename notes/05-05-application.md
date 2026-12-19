### 1 | mechanics

Application-layer DDoS targets application logic rather than link saturation. HTTP floods send high-volume request traffic (POST/GET) to exhaust server CPU and connection tables. Cache-busting forces cache misses by varying query strings or headers, amplifying backend load. API abuse targets poorly-rate-limited endpoints (login, search) with automated calls. HTTP/2 Rapid Reset (CVE-2023-44487, Oct 2023) leverages stream cancellation: a client opens many streams and immediately cancels them, forcing the server to churn through request queues. Google recorded 398 M rps and Cloudflare 201 M rps peaks in Oct 2023. The attack is cheap on the client (one packet per reset) but expensive on the server (stream teardown and queue processing). [LIT]

### 2 | incidents & scale

- Oct 2023 HTTP/2 Rapid Reset — Cloudflare 201 M rps peak; Google 398 M rps peak. Mitigated by Cloudflare and AWS within hours. [LIT]
- 2022 GitHub API abuse — ~1.5 M req/s automated login attempts from botnet, exploiting missing rate limits on the actions API. Knocked GitHub offline for ~10 min. [LIT]
- 2021 Cloudflare cache-bust campaign — 12 Gbps sustained; forced origin cache misses by rotating User-Agent tokens, increasing origin load 8x. [LIT]

### 3 | detection & blind spots

- HTTP flood — Watch for sudden request-rate spikes per IP/path, 5xx surge, connection-table exhaustion. Blind spot: low-and-slow floods below threshold accumulating connection slots.
- Cache-bust — Cache-miss ratio increase, origin latency tail growth. Blind spot: legitimate A/B tests varying query strings.
- HTTP/2 Rapid Reset — Per-CPU conntrack -S insert_failed rise, TCPListenOverflows (via nstat -az TcpExtListenOverflows), per-stream cancellation rate. RamShield anchor: merge.rs:30 det.rps_threshold, rate_tracker.rs:173 pulse_tracker_step. [LIT]
- API abuse — 429 count per endpoint, unusual token rotation, concurrent call count exceeding maxOut. Blind spot: stolen-token abuse mimicking valid auth.

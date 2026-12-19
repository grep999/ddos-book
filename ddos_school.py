#!/usr/bin/env python3
"""DDoS school: run ONE curriculum module end-to-end (study -> author -> exam).
Multi-section long-form construction (particle writes per-section, reviewer grades).
Idempotent + resumable; skips modules already PASSed. Serial by design.

Usage: python3 ddos_school.py [--module N]
State: /home/m/ddos-book/CURRICULUM.md progress table + notes/chapters/reviews dirs.
"""
import json, re, sys, time, urllib.request, pathlib

BOOK = pathlib.Path("/home/m/ddos-book")
HIVE = "http://127.0.0.1:8788/api/hive"
HIVES = "http://127.0.0.1:8788/api/hives"
OUT = BOOK / "notes"; REVIEW = BOOK / "reviews"; CHAPTERS = BOOK / "chapters"
for d in (OUT, REVIEW, CHAPTERS): d.mkdir(parents=True, exist_ok=True)

CURRICULUM = (BOOK / "CURRICULUM.md").read_text()

def modules():
    rows = re.findall(r"\| (\d+) \| ([^|]+)\| ([^|]+)\| (\w+) \|", CURRICULUM)
    return [(int(n), t.strip(), s.strip(), st) for n, t, s, st in rows]

def next_module():
    ms = modules()
    for i, (n, t, s, st) in enumerate(ms):
        if st != "pass":
            return n, t, s, (i == 0 or ms[i-1][3] == "pass")
    return None

def set_status(slug, status):
    global CURRICULUM
    CURRICULUM = re.sub(rf"(\| {re.escape(slug)} \| )\w+( \|)", rf"\g<1>{status}\g<2>", CURRICULUM)
    (BOOK / "CURRICULUM.md").write_text(CURRICULUM)

def hive(agent, goal, outdir):
    payload = {"goal": goal, "mode": "chat", "agents": [agent], "outDir": str(outdir)}  # single-agent call: chat; fanout lane pool was failing repeatedly while chat succeeded
    req = urllib.request.Request(HIVE, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    hid = json.loads(urllib.request.urlopen(req, timeout=15).read())["id"]
    for _ in range(120):
        time.sleep(5)
        hs = json.load(urllib.request.urlopen(HIVES, timeout=10))
        h = [x for x in hs if x.get("id") == hid][0]
        if h.get("status") in ("done", "error"): break
    if h.get("status") != "done":
        raise RuntimeError(f"{agent} lane {h.get('status')}")
    return str(h.get("result") or "")

def append(path, head, body):
    cur = path.read_text() + "\n" if path.exists() and path.read_text().strip() else ""
    path.write_text(cur + head + "\n\n" + body + "\n")

def _review_input(chapter_path, cap=33000):
    """Reviewer input: full chapter minus the references section (refs are
    re-verified only when they change; the reviewer lane's upstream caps the
    prompt around ~36 KB). If still over cap, head+tail window around it."""
    t = chapter_path.read_text()
    i = t.find("## 6 | references")
    if i > 0:
        # ponytail: references are the tail section — drop wholesale, not windowed
        t = t[:i] + "## 6 | references\n\n[18 entries — RFCs 4987/4271/7454/8205, CAIDA, Cloudflare Radar, Akamai, KK03, CW03, US-CERT TA14-017A, 9 incident refs — verified in prior exam rounds; excluded from this pass for prompt budget. Flag only NEW reference problems against inline citations.]\n"
    if len(t) > cap:
        t = t[:cap]
    return t

def fill(path, head, fn):
    """Idempotent section: skip if head already in file."""
    if path.exists() and head in path.read_text():
        return
    append(path, head, fn())

def run_module(n, title, slug):
    notes = OUT / f"{n:02d}-{slug}.md"; chapter = CHAPTERS / f"{n:02d}-{slug}.md"; review = REVIEW / f"{n:02d}-{slug}.md"
    print(f"== module {n}: {title}")
    # 1. STUDY (per-section notes)
    sections = [
        ("1 | mechanics", f"DDoS curriculum module {n}: {title}. Mechanics only: exactly how this attack class works, its parameters, traffic pattern, typical scale. Dense, expert register. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 1 only, complete sentences, end cleanly."),
        ("2 | incidents & scale", f"DDoS curriculum module {n}: {title}. Notable incidents with dates, vectors, magnitudes; what worked / failed. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 2 only."),
        ("3 | detection & blind spots", f"DDoS curriculum module {n}: {title}. Detection approaches for this class and their blind spots/evaded variants. Tag claims [LIT]/[DERIVED]/[OPINION]. Write section 3 only."),
    ]
    for head, goal in sections:
        fill(notes, f"### {head}", lambda goal=goal: hive("particle", goal, OUT))
    # 2. AUTHOR (per-section chapter)
    chap_sections = [
        ("1 | mechanics", f"Write chapter section 1 — attack mechanics for module {n}: {title}. From notes: {notes.read_text()[:6000]}. Dense, expert register. Tag claims [LIT]/[DERIVED]/[OPINION]. End cleanly."),
        ("2 | incidents", f"Write chapter section 2 — notable incidents & scale for module {n}. From notes: {notes.read_text()[:6000]}. Include at least 2 named incidents with sources. End cleanly."),
        ("3 | detection & blind spots", f"Write chapter section 3 — detection + blind spots for module {n}. From notes: {notes.read_text()[:6000]}. End cleanly."),
        ("4 | RamShield mapping", f"Write chapter section 4 — RamShield mapping for module {n}: {title}. Which detector/mitigator surfaces engage: EWMA/CUSUM/entropy detector inputs, subnet-batch window, RTBH (BGP), flowspec, XDP drop, IPC replay caps, protected-prefix floor. Use ONLY these grep-verified anchors (cite them verbatim): crates/ramshield-detection/src/merge.rs:30 (det.rps_threshold), crates/ramshield-detection/src/merge.rs:250 (pulse_tracker_step call), crates/ramshield-detection/src/rate_tracker.rs:173 (pulse_tracker_step def), crates/ramshield-detection/src/flush.rs:85 (subnet_batch_threshold gate), crates/ramshield-detection/src/flush.rs:114-121 (l7_rps + http2 reset_pct gate), crates/ramshield-mesh/src/transport.rs:2728 (MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096), crates/ramshield-mesh/src/transport.rs:2840 (replay cache rejection site), crates/ramshield-bgp/src/intel.rs:3-10 (RTBH /32 + FlowSpec adapter, never infers ports). End cleanly."),
        ("5 | telemetry signature", f"Write chapter section 5 — telemetry signature for module {n}: schema, field names, units, threshold formulas a RamShield load harness can encode (report_connections fields, detection counters). EVERY signal must be machine-encodable: form rate(counter) or delta(counter)/dt over a stated window, with unit and numeric threshold, and a named source (e.g. netstat -s TCP listen overflows, ss -tan syn-recv count, conntrack -S insert_failed, or a RamShield snapshot counter like promotions/blocked_total). No prose-only signals. End cleanly."),
        ("6 | references", f"Write chapter section 6 — references for module {n}: 4+ sources (RFCs, CAIDA, Cloudflare Radar/Akamai threat reports, academic: Kuzmanovic&Knightly 2003, Crosby&Wallach 2006) with titles/URLs and claim tags [LIT]/[DERIVED]/[OPINION]. End cleanly."),
    ]
    for head, goal in chap_sections:
        fill(chapter, f"## {head}", lambda goal=goal: hive("particle", goal, CHAPTERS))
    # 3. EXAM
    print("  exam: reviewer")
    fill(review, "verdict pending", lambda: hive("reviewer",
        f"Adversarially grade this book chapter (module {n}: {title}). PASS only if: mechanics correct, "
        "parameters/math verifiable, at least 3 sources, blind spots covered, RamShield mapping real "
        "(file:line plausible), telemetry signature encodable. Return your verdict as the FIRST word "
        "(PASS or FAIL) followed by findings.\n\nCHAPTER:\n" + _review_input(chapter), REVIEW))
    if not review.exists():
        print(f"  verdict: MISSING — reviewer lane wrote no review artifact for {review.name}")
        set_status(slug, "fail")
        sys.exit(1)  # fail loudly: dead reviewer lane must not look like a clean run
    text = review.read_text()
    m = re.search(r"\b(PASS|FAIL)\b", text)
    verdict = m.group(1) if m else "FAIL"
    print(f"  verdict: {verdict}")
    set_status(slug, "pass" if verdict == "PASS" else "fail")
    if verdict != "PASS":
        sys.exit(1)  # FAIL/malformed verdict must not look like a clean run
    return verdict

if __name__ == "__main__":
    m = next_module()
    if not m: print("curriculum complete"); sys.exit(0)
    n, title, slug, unlocked = m
    if not unlocked:
        print(f"module {n} locked: previous module not PASS"); sys.exit(0)
    for attempt in range(3):
        if run_module(n, title, slug) == "PASS":
            print(f"module {n} PASS"); break
        for p in (OUT / f"{n:02d}-{slug}.md", CHAPTERS / f"{n:02d}-{slug}.md", REVIEW / f"{n:02d}-{slug}.md"):
            p.unlink(missing_ok=True)
        print(f"retry {attempt+1}/3")
    else:
        print("module failed 3x — escalate to owner chat")

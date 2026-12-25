#!/usr/bin/env python3
"""argza scenario runner (inside the lab VM, as root).

Runs every scenario in /opt/gwlab/scenarios (and scenarios/generated) one after another on one server:
PRE (prepare, not timed) -> SETUP (break something) -> EXPECT window -> FIXCHECK -> CLEANUP -> EXPECT_OFF window
-> wait until the watcher is quiet and back at the baseline. Everything it scores comes from the webhook log
(/run/gwlab/hooks.log) and the journal. Output: /var/lib/gwlab/results/<name>.json, results.tsv, run.log.

Expectation lines (written before the run, in the scenario file):
  <kinds> <ID> [subject=<regex>] [sev=<severity>] within <seconds|fullscan>
        kinds: new|resolved|worse|again|reminder, or several joined by '|'
  none <seconds>          the window lasts at least this long; any message not expected is NOISE
  allow <kinds> <ID> [subject=<regex>]   a message that may come and is not counted as noise
  max <n> <ID|*>          at most n messages for this ID (or in total) in the window, else NOISE (spam)
  tail <seconds>          how long to keep listening after the last expected message (default 20)
"""
import glob, json, os, re, shlex, subprocess, sys, time

LAB = "/opt/gwlab"
OUT = os.environ.get("LAB_OUT", "/var/lib/gwlab")
HOOKLOG = os.environ.get("HOOKLOG", "/run/gwlab/hooks.log")
FILTER = os.environ.get("LAB_FILTER", "")
FAST_IDS = {"NET-0001", "NET-0002", "MEM-0001", "SYS-0001", "DISK-0001", "DISK-0002", "DISK-0003", "SVC-0001", "AUTH-0001", "USR-0003"}
MEDIUM_IDS = {"IOC-0001", "PERF-0001", "NET-0003", "FS-0002", "SVC-0003"}
SCHEDULED = {"digest", "morning"}  # daily messages: logged, never charged to a scenario
FIELDS = ["NAME", "FAMILY", "TIER", "PRE", "SETUP", "EXPECT", "PROBE", "FIXCHECK", "CLEANUP", "EXPECT_OFF", "NOTE", "CANARY", "KIND", "AFTERFIX"]
FULL_EVERY = 600.0

os.makedirs(OUT + "/results", exist_ok=True)
os.makedirs(OUT + "/capture", exist_ok=True)
LOGF = open(OUT + "/run.log", "a", buffering=1)


def log(*a):
    LOGF.write(time.strftime("%H:%M:%S ") + " ".join(str(x) for x in a) + "\n")


def bash(code, timeout=300):
    if not code.strip():
        return 0, ""
    try:
        p = subprocess.run(["bash", "-c", "source %s/vm/lib.sh\n%s" % (LAB, code)], capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout + p.stderr)[-3000:]
    except subprocess.TimeoutExpired as e:
        return 124, "TIMEOUT after %ss" % timeout


def load(path):
    script = 'source "$1"; for v in %s; do printf "%%s\\0" "${!v}"; done' % " ".join(FIELDS)
    p = subprocess.run(["bash", "-c", script, "_", path], capture_output=True, text=True)
    vals = p.stdout.split("\0")
    s = dict(zip(FIELDS, vals))
    s["FILE"] = os.path.relpath(path, LAB + "/scenarios")
    s.setdefault("TIER", "")
    if not s.get("TIER"):
        s["TIER"] = "full" if "fullscan" in s.get("EXPECT", "") + s.get("EXPECT_OFF", "") else "fast"
    return s


# ---------- events ----------

def hook_size():
    try:
        return os.path.getsize(HOOKLOG)
    except OSError:
        return 0


def events_since(off):
    out = []
    try:
        with open(HOOKLOG, "rb") as f:
            f.seek(off)
            data = f.read().decode(errors="replace")
    except OSError:
        return out
    for line in data.splitlines():
        ts, _, body = line.partition(" ")
        try:
            d = json.loads(body)
        except ValueError:
            d = {"event": "unparsed", "text": body}
        fnd = d.get("finding") or {}
        out.append({"ts": float(ts), "event": d.get("event", ""), "id": fnd.get("id", ""), "subject": fnd.get("untrusted_subject", fnd.get("subject", "")),
                    "severity": fnd.get("severity", ""), "status": fnd.get("status", ""), "summary": fnd.get("untrusted_summary", fnd.get("summary", "")),
                    "advice": fnd.get("advice", ""), "text": d.get("text", "")})
    return out


# ---------- expectations ----------

def parse_expect(text):
    exp = {"want": [], "none": 0, "allow": [], "max": [], "tail": 20}
    for raw in text.splitlines():
        l = raw.split("#", 1)[0].strip()
        if not l:
            continue
        t = shlex.split(l)
        if t[0] == "none":
            exp["none"] = float(t[1]) if len(t) > 1 else 30
        elif t[0] == "tail":
            exp["tail"] = float(t[1])
        elif t[0] == "max":
            exp["max"].append((int(t[1]), t[2]))
        elif t[0] == "allow":
            exp["allow"].append(matcher(t[1:], allow=True))
        else:
            exp["want"].append(matcher(t))
    return exp


def matcher(t, allow=False):
    m = {"kinds": set(t[0].split("|")), "id": t[1], "subject": None, "sev": None, "within": None, "line": " ".join(t)}
    i = 2
    while i < len(t):
        if t[i].startswith("subject="):
            m["subject"] = t[i][8:]
        elif t[i].startswith("sev="):
            m["sev"] = set(t[i][4:].split("|"))
        elif t[i] == "within":
            i += 1
            m["within"] = t[i]
        i += 1
    if not allow and m["within"] is None:
        m["within"] = "30"
    return m


def matches(m, e):
    if e["event"] not in m["kinds"] and "any" not in m["kinds"]:
        return False
    if m["id"] != "*" and e["id"] != m["id"]:
        return False
    if m["subject"] and not re.search(m["subject"], e["subject"]):
        return False
    if m["sev"] and e["severity"] not in m["sev"]:
        return False
    return True


# ---------- the 10-minute full scan ----------

def gw_start_mono():
    p = subprocess.run(["systemctl", "show", "argza", "-p", "ExecMainStartTimestampMonotonic", "--value"],
                       capture_output=True, text=True)
    try:
        return int(p.stdout.strip()) / 1e6
    except ValueError:
        return None


def next_tick(after_mono):
    base = gw_start_mono()
    if base is None:
        return after_mono + FULL_EVERY
    k = int((after_mono - base) // FULL_EVERY) + 1
    return base + k * FULL_EVERY


def deadline_for(m, t_ready_wall, t_ready_mono):
    if m["within"] == "fullscan":
        return t_ready_wall + (next_tick(t_ready_mono) - t_ready_mono) + 25
    return t_ready_wall + float(m["within"])


# ---------- one window ----------

def window(code, exp_text, label, s, timeout=300):
    exp = parse_expect(exp_text)
    off = hook_size()
    t_start = time.time()
    rc, out = bash(code, timeout)
    t_ready, t_mono = time.time(), time.monotonic()
    wants = exp["want"]
    dls = [deadline_for(m, t_ready, t_mono) for m in wants]
    hard_end = max(dls + [t_ready + exp["none"], t_ready + 3])
    got = [None] * len(wants)
    while True:
        now = time.time()
        evs = [e for e in events_since(off) if e["event"] not in SCHEDULED]
        used = set()
        got = [None] * len(wants)
        for i, m in enumerate(wants):
            for j, e in enumerate(evs):
                if j not in used and matches(m, e):
                    got[i] = j
                    used.add(j)
                    break
        if all(g is not None for g in got):
            last = max([evs[g]["ts"] for g in got] + [t_ready])
            end = max(last + exp["tail"], t_ready + exp["none"])
            if now >= end:
                break
        elif now >= hard_end + (exp["tail"] if not wants else 2):
            break
        time.sleep(0.5)
    allevs = events_since(off)
    evs = [e for e in allevs if e["event"] not in SCHEDULED]
    res = {"label": label, "rc": rc, "out": out[-1500:], "t_start": t_start, "t_ready": t_ready, "t_end": time.time(),
           "expect": exp_text, "matched": [], "missed": [], "late": [], "noise": [], "allowed": [], "spam": [],
           "scheduled": [e for e in allevs if e["event"] in SCHEDULED], "events": allevs}
    for i, m in enumerate(wants):
        if got[i] is None:
            res["missed"].append(m["line"])
            continue
        e = evs[got[i]]
        lat = round(e["ts"] - t_ready, 2)
        item = {"line": m["line"], "event": e, "latency": lat, "deadline": round(dls[i] - t_ready, 1),
                "tier": "fast" if e["id"] in FAST_IDS else "medium" if e["id"] in MEDIUM_IDS else "other",
                "fullscan": m["within"] == "fullscan"}
        if e["ts"] > dls[i]:
            res["late"].append(item)
        else:
            res["matched"].append(item)
    usedidx = set(g for g in got if g is not None)
    for j, e in enumerate(evs):
        if j in usedidx:
            continue
        if any(matches(a, e) for a in exp["allow"]):
            res["allowed"].append(e)
        else:
            res["noise"].append(e)
    for n, ident in exp["max"]:
        c = sum(1 for e in evs if ident == "*" or e["id"] == ident)
        if c > n:
            res["spam"].append("%d messages for %s (max %d)" % (c, ident, n))
    return res


# ---------- fix check ----------

def advice_cmd(e):
    for line in (e.get("advice") or "").split("\n"):
        for lab in ("Fix: ", "First look: ", "Look into it: ", "Next step: "):
            if line.startswith(lab):
                return lab.strip(": "), line[len(lab):].strip()
    return None, None


def fixcheck(s, on):
    spec = (s.get("FIXCHECK") or "").strip()
    if not spec or spec == "none":
        return None
    r = {"spec": spec}
    if spec == "auto" or spec.startswith("auto"):
        news = [m for m in on["matched"] + on["late"] if m["event"]["event"] in ("new", "worse", "again")]
        if not news:
            r["result"] = "SKIP"
            r["why"] = "no alert to take the advice from"
            return r
        e = news[0]["event"]
        label, cmd = advice_cmd(e)
        r.update({"label": label, "cmd": cmd, "id": e["id"], "subject": e["subject"]})
        if not cmd:
            r["result"] = "BADFIX"
            r["why"] = "alert has no command"
            return r
        if label == "Next step":
            r["result"] = "NOTE"
            r["why"] = "advice is a note, not a command"
            return r
        if re.search(r"<[a-z][a-z _-]*>", cmd):
            r["result"] = "BADFIX"
            r["why"] = "command contains a placeholder"
            return r
        off = hook_size()
        t0 = time.time()
        rc, out = bash("timeout 60 bash -c %s </dev/null" % shlex.quote(cmd), 90)
        r.update({"rc": rc, "out": out[-1200:]})
        if label in ("First look", "Look into it"):
            # a first-look command is fine if it runs and shows something (systemctl status exits 3 for a failed unit)
            ok = rc not in (124, 126, 127) and out.strip() != "" and "command not found" not in out
            hint = spec[5:].strip() if spec.startswith("auto ") else ""
            if hint and not re.search(hint, out):
                ok = False
                r["why"] = "output does not show %r" % hint
            r["result"] = "OK" if ok else "BADFIX"
            if not ok and "why" not in r:
                r["why"] = "exit code %d" % rc
            return r
        # a real fix: the finding must resolve
        within = 40 if e["id"] in FAST_IDS | MEDIUM_IDS else next_tick(time.monotonic()) - time.monotonic() + 30
        end = t0 + within
        while time.time() < end:
            if any(x["event"] == "resolved" and x["id"] == e["id"] and x["subject"] == e["subject"] for x in events_since(off)):
                r["result"] = "OK"
                r["resolved_after"] = round(time.time() - t0, 1)
                return r
            time.sleep(1)
        r["result"] = "BADFIX"
        r["why"] = "exit code %d; not resolved within %ds" % (rc, within)
        return r
    rc, out = bash(spec, 300)
    r.update({"rc": rc, "out": out[-1200:], "result": "OK" if rc == 0 else "BADFIX"})
    if rc != 0:
        r["why"] = "custom fix check failed (exit %d)" % rc
    return r


# ---------- baseline ----------

def open_keys():
    try:
        st = json.load(open("/var/lib/argza/state.json"))
        return sorted(o["finding"]["id"] + "|" + o["finding"].get("subject", "") for o in st.get("open", []))
    except (OSError, ValueError):
        return []


def wait_quiet(q=10, cap=120):
    t0 = time.time()
    last = hook_size()
    lt = time.time()
    while time.time() - t0 < cap:
        time.sleep(1)
        n = hook_size()
        if n != last:
            last, lt = n, time.time()
        elif time.time() - lt >= q:
            return True
    return False


STICKY = {"MEM-0001"}  # since-boot counters: once open, open until reboot


def run_one(s, baseline):
    name = s["NAME"]
    log("--- %s [%s/%s]" % (name, s["FAMILY"], s["TIER"]))
    rec = {"name": name, "family": s["FAMILY"], "tier": s["TIER"], "file": s["FILE"], "note": s.get("NOTE", ""),
           "kind": s.get("KIND") or "promise", "canary": s.get("CANARY", "") == "1", "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    j0 = time.time()
    if s.get("PRE", "").strip():
        rc, out = bash(s["PRE"], 600)
        rec["pre"] = {"rc": rc, "out": out[-800:]}
        wait_quiet(10, 90)
    rec["on"] = window(s["SETUP"], s["EXPECT"], "on", s, 600)
    if s.get("PROBE", "").strip():  # information only (e.g. what a root `argza scan` sees), never scored
        rc, out = bash(s["PROBE"], 300)
        rec["probe"] = {"rc": rc, "out": out[-2000:]}
    rec["fix"] = fixcheck(s, rec["on"])
    if s.get("AFTERFIX", "").strip():  # information only: the server's real state after the advised fix
        rc, out = bash(s["AFTERFIX"], 120)
        rec["afterfix"] = {"rc": rc, "out": out[-1500:]}
    rec["off"] = window(s["CLEANUP"], s.get("EXPECT_OFF", ""), "off", s, 600)
    # fix may already have produced the resolved message the off window expects
    if rec["fix"] and rec["fix"].get("result") == "OK" and rec["off"]["missed"]:
        still = []
        for l in rec["off"]["missed"]:
            if l.startswith("resolved") and rec["fix"].get("resolved_after") is not None:
                rec["off"].setdefault("matched_by_fix", []).append(l)
            else:
                still.append(l)
        rec["off"]["missed"] = still
    wait_quiet(12, 120)
    ok = open_keys()
    extra = [k for k in ok if k not in baseline and k.split("|")[0] not in STICKY]
    if extra:
        log("    not back to baseline: %s -> reset_all" % extra)
        rc, out = bash("reset_all", 600)
        wait_quiet(15, 150)
        extra2 = [k for k in open_keys() if k not in baseline and k.split("|")[0] not in STICKY]
        rec["dirty"] = {"after_cleanup": extra, "after_reset": extra2}
    rec["journal"] = subprocess.run(["journalctl", "-u", "argza", "--since", "@%d" % int(j0), "-o", "cat", "--no-pager"],
                                    capture_output=True, text=True).stdout[-20000:]
    rec["config_changed_lines"] = rec["journal"].count("config changed:")
    rec["score"], rec["flags"] = score(rec)
    rec["seconds"] = round(time.time() - j0, 1)
    json.dump(rec, open("%s/results/%s.json" % (OUT, name), "w"), indent=1)
    log("    %s %s (%ss)" % (rec["score"], ",".join(rec["flags"]), rec["seconds"]))
    return rec


def score(rec):
    flags = []
    for w in ("on", "off"):
        r = rec[w]
        if r["missed"] or r["late"]:
            flags.append("MISSED")
        if r["noise"] or r["spam"]:
            flags.append("NOISE")
        for m in r["matched"]:
            if m["tier"] == "fast" and m["latency"] > 15:
                flags.append("SLOW")
    if rec.get("fix") and rec["fix"].get("result") == "BADFIX":
        flags.append("BADFIX")
    flags = sorted(set(flags), key=["MISSED", "NOISE", "BADFIX", "SLOW"].index)
    return (flags[0] if flags else "PASS"), flags


def main():
    files = sorted(glob.glob(LAB + "/scenarios/*.sh")) + sorted(glob.glob(LAB + "/scenarios/generated/*.sh"))
    scen = [load(f) for f in files]
    if FILTER:
        scen = [s for s in scen if re.search(FILTER, s["FILE"]) or re.search(FILTER, s["NAME"])]
    done = {os.path.basename(p)[:-5] for p in glob.glob(OUT + "/results/*.json")}
    scen = [s for s in scen if s["NAME"] not in done]
    log("=== run: %d scenarios to go (%d already done)" % (len(scen), len(done)))
    bash("reset_all", 600)
    wait_quiet(15, 180)
    bfile = OUT + "/baseline.json"
    if os.path.exists(bfile):
        baseline = json.load(open(bfile))
    else:
        baseline = open_keys()
        json.dump(baseline, open(bfile, "w"))
    log("baseline open problems:", baseline)
    fast = [s for s in scen if s["TIER"] != "full"]
    full = [s for s in scen if s["TIER"] == "full"]
    while fast or full:
        now = time.monotonic()
        to_tick = next_tick(now) - now
        if full and 20 <= to_tick <= 45:
            run_one(full.pop(0), baseline)
        elif fast and (not full or to_tick > 150):
            run_one(fast.pop(0), baseline)
        elif full and to_tick > 45:
            time.sleep(min(to_tick - 44, 5))
        elif full and to_tick < 20:
            time.sleep(to_tick + 1)
        else:
            run_one((fast or full).pop(0), baseline)
    log("=== run finished")


if __name__ == "__main__":
    main()

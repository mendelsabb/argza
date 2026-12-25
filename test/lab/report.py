#!/usr/bin/env python3
"""Build test/lab/results.tsv and the data part of test/lab/RESULTS.md from what lab.sh fetched into test/lab/out/.
Every number here is computed from the per-scenario JSON (webhook log + journal), never typed by hand.
Usage: python3 test/lab/report.py <scenario-vm> [soak-vm]"""
import glob, json, os, statistics, sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
vm = sys.argv[1] if len(sys.argv) > 1 else "gwt-lab"
soakvm = sys.argv[2] if len(sys.argv) > 2 else None
R = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(HERE, "out", vm, "results", "*.json")))]
real = [r for r in R if not r.get("canary")]
can = [r for r in R if r.get("canary")]
SC = ["PASS", "MISSED", "NOISE", "BADFIX", "SLOW"]


def short(e):
    return "%s %s %s [%s]" % (e["event"], e["id"], e["subject"], e["severity"])


def first_lat(r):
    m = r["on"]["matched"]
    return m[0]["latency"] if m else ""


with open(os.path.join(HERE, "results.tsv"), "w") as f:
    cols = ["name", "family", "kind", "tier", "score", "flags", "first_latency_s", "missed", "late", "noise", "spam", "fix",
            "fix_label", "fix_cmd", "dirty_after_cleanup", "config_changed_journal_lines", "seconds", "note"]
    f.write("\t".join(cols) + "\n")
    for r in R:
        fx = r.get("fix") or {}
        row = [r["name"] + (" (canary)" if r.get("canary") else ""), r["family"], r.get("kind", "promise"), r["tier"], r["score"],
               ",".join(r["flags"]), str(first_lat(r)),
               " | ".join(r["on"]["missed"] + ["OFF: " + x for x in r["off"]["missed"]]),
               " | ".join("%s (%.1fs, deadline %ss)" % (m["line"], m["latency"], m["deadline"]) for m in r["on"]["late"] + r["off"]["late"]),
               " | ".join(short(e) for e in r["on"]["noise"] + r["off"]["noise"]),
               " | ".join(r["on"]["spam"] + r["off"]["spam"]),
               fx.get("result", ""), fx.get("label", "") or "", (fx.get("cmd") or "")[:160],
               " ".join((r.get("dirty") or {}).get("after_cleanup", [])), str(r.get("config_changed_lines", 0)),
               str(r["seconds"]), r.get("note", "")]
        f.write("\t".join(x.replace("\t", " ").replace("\n", " ") for x in row) + "\n")

L = []
w = L.append
w("## Totals (computed by report.py from results/*.json)\n")
w("Scenarios run: **%d** real scenarios (+%d canaries that must fail: %s).\n" % (
    len(real), len(can), ", ".join("%s=%s" % (c["name"], c["score"]) for c in can)))
tot = Counter(r["score"] for r in real)
w("| score | count |\n|---|---|")
for s in SC:
    w("| %s | %d |" % (s, tot[s]))
w("\nA scenario gets one score: the first of MISSED, NOISE, BADFIX, SLOW that applies (all flags are in results.tsv).\n")
w("### Per family\n")
fam = defaultdict(Counter)
for r in real:
    fam[r["family"]][r["score"]] += 1
w("| family | n | " + " | ".join(SC) + " |\n|---|---|" + "---|" * len(SC))
names = {"A": "A app as systemd unit", "B": "B nohup process", "C": "C Docker", "D": "D compose stack", "E": "E config changes",
         "F": "F security", "G": "G ops", "H": "H fix flows"}
for k in sorted(fam):
    w("| %s | %d | %s |" % (names.get(k, k), sum(fam[k].values()), " | ".join(str(fam[k][s]) for s in SC)))
w("\n### Promise vs want\n")
w("`promise` = the README says argza catches it; `want` = nothing promises it but an owner would want to hear it.\n")
kd = defaultdict(Counter)
for r in real:
    kd[r.get("kind", "promise")][r["score"]] += 1
w("| kind | n | " + " | ".join(SC) + " |\n|---|---|" + "---|" * len(SC))
for k in sorted(kd):
    w("| %s | %d | %s |" % (k, sum(kd[k].values()), " | ".join(str(kd[k][s]) for s in SC)))

# latency
def lats(pred):
    out = []
    for r in real:
        for wnd in ("on", "off"):
            for m in r[wnd]["matched"]:
                if pred(m):
                    out.append(m["latency"])
    return sorted(out)


def dist(xs):
    if not xs:
        return "n=0"
    p90 = xs[min(len(xs) - 1, int(round(0.9 * (len(xs) - 1))))]
    return "n=%d, median %.1f s, p90 %.1f s, max %.1f s" % (len(xs), statistics.median(xs), p90, xs[-1])


w("\n## Alert latency (seconds from the end of SETUP/CLEANUP to the webhook POST)\n")
w("- fast-probe checks (every 2 s): %s" % dist(lats(lambda m: m["tier"] == "fast" and not m["fullscan"])))
w("  - problems opening (new/worse/again): %s" % dist(lats(lambda m: m["tier"] == "fast" and m["event"]["event"] != "resolved")))
w("  - problems fixed (resolved): %s" % dist(lats(lambda m: m["tier"] == "fast" and m["event"]["event"] == "resolved")))
def lats_start(pred):
    return sorted(round(m["event"]["ts"] - r[wnd]["t_start"], 2) for r in real for wnd in ("on", "off")
                  for m in r[wnd]["matched"] if pred(m))
neg = sum(1 for r in real for wnd in ("on", "off") for m in r[wnd]["matched"] if m["latency"] < 0)
w("  - %d matched alerts arrived before SETUP/CLEANUP had finished (negative latency, included above). The same"
  " fast-probe items measured from the START of SETUP/CLEANUP (an upper bound, includes the setup's own work):" % neg)
w("    - opening: %s" % dist(lats_start(lambda m: m["tier"] == "fast" and m["event"]["event"] != "resolved")))
w("    - resolved: %s" % dist(lats_start(lambda m: m["tier"] == "fast" and m["event"]["event"] == "resolved")))
w("- 15-second probes: %s" % dist(lats(lambda m: m["tier"] == "medium")))
w("- other checks, seen through a config-file event (inotify) or forced full round: %s" % dist(lats(lambda m: m["tier"] == "other" and not m["fullscan"])))
w("- checks that only run in the 10-minute full scan (scenario set up ~25-45 s before a scheduled scan, so this is NOT the real-world wait, which is up to 10 min): %s" % dist(lats(lambda m: m["fullscan"])))
slow = [(r["name"], m["line"], m["latency"]) for r in real for wnd in ("on", "off") for m in r[wnd]["matched"] if m["tier"] == "fast" and m["latency"] > 15]
if slow:
    w("\nSLOW (>15 s for a fast-probe item): " + "; ".join("%s `%s` %.1fs" % s for s in slow))

def table(title, rows):
    w("\n### %s (%d)\n" % (title, len(rows)))
    for x in rows:
        w("- " + x)

table("MISSED", ["**%s** (%s): expected `%s`%s" % (r["name"], r.get("kind"), " ; ".join(r["on"]["missed"] + ["OFF " + x for x in r["off"]["missed"]] +
        ["LATE %s %.0fs" % (m["line"], m["latency"]) for m in r["on"]["late"] + r["off"]["late"]]),
        (". Got: " + "; ".join(short(e) for e in r["on"]["events"] + r["off"]["events"] if e["event"] not in ("digest", "morning"))) if (r["on"]["events"] or r["off"]["events"]) else ". Got nothing.")
      for r in real if "MISSED" in r["flags"]])
table("NOISE", ["**%s**: %s" % (r["name"], "; ".join([short(e) + ' "' + e["summary"][:110] + '"' for e in r["on"]["noise"] + r["off"]["noise"]] + r["on"]["spam"] + r["off"]["spam"]))
      for r in real if "NOISE" in r["flags"]])
table("BADFIX", ["**%s**: %s `%s` -> %s (exit %s)" % (r["name"], r["fix"].get("label"), r["fix"].get("cmd"), r["fix"].get("why"), r["fix"].get("rc"))
      for r in real if "BADFIX" in r["flags"]])
fixes = [r for r in real if r.get("fix")]
w("\n### Fix / first-look commands tried from the alert (%d)\n" % len(fixes))
fc = Counter((r["fix"].get("label") or "custom", r["fix"].get("result")) for r in fixes)
for (lab, res), c in sorted(fc.items(), key=str):
    w("- %s: %s × %d" % (lab, res, c))
dirty = [r for r in R if r.get("dirty")]
w("\n### Scenarios that did not return to the baseline by their own CLEANUP (%d)\n" % len(dirty))
for r in dirty:
    w("- %s: open after cleanup %s; after reset_all %s" % (r["name"], r["dirty"]["after_cleanup"], r["dirty"]["after_reset"]))
cc = [(r["name"], r["config_changed_lines"]) for r in real if r.get("config_changed_lines", 0) >= 5]
w("\n### Journal 'config changed' lines per scenario (top)\n")
for n, c in sorted(cc, key=lambda x: -x[1])[:12]:
    w("- %s: %d" % (n, c))
probes = [r for r in R if r.get("probe")]
w("\n### Probes (information only)\n")
for r in probes:
    w("- %s: `%s`" % (r["name"], r["probe"]["out"].strip().replace("\n", " / ")[:400]))
af = [r for r in R if r.get("afterfix")]
for r in af:
    w("- %s after fix: `%s`" % (r["name"], r["afterfix"]["out"].strip().replace("\n", " / ")[:300]))
sched = Counter(e["event"] for r in R for wnd in ("on", "off") for e in r[wnd]["scheduled"])
w("\nScheduled messages seen during the run (not charged to scenarios): %s" % (dict(sched) or "none"))

if soakvm:
    d = os.path.join(HERE, "out", soakvm)
    acts = open(os.path.join(d, "soak-actions.log")).read().splitlines() if os.path.exists(os.path.join(d, "soak-actions.log")) else []
    hooks = []
    if os.path.exists(os.path.join(d, "hooks.log")):
        for line in open(os.path.join(d, "hooks.log")):
            ts, _, body = line.partition(" ")
            try:
                hooks.append((float(ts), json.loads(body)))
            except ValueError:
                pass
    t0 = float(acts[0].split()[0]) if acts else 0
    t1 = float(acts[-1].split()[0]) if acts else 0
    w("\n## Soak (%s): %.0f minutes of normal operations\n" % (soakvm, (t1 - t0) / 60))
    inwin = [(t, h) for t, h in hooks if t0 <= t <= t1 + 60]
    w("Messages during the soak: **%d**\n" % len(inwin))
    w("| time | message | nearest action before it |\n|---|---|---|")
    for t, h in inwin:
        prev = [a for a in acts if float(a.split()[0]) <= t]
        near = prev[-1].split(" ", 2)[2] if prev else ""
        ago = t - float(prev[-1].split()[0]) if prev else 0
        fd = h.get("finding") or {}
        w("| %s | %s %s %s: %s | %s (%.0fs before) |" % (__import__("time").strftime("%H:%M:%S", __import__("time").localtime(t)),
            h.get("event"), fd.get("id"), fd.get("severity"), (fd.get("summary") or "")[:140].replace("|", "/"), near, ago))
    w("\nActions: %d logged (deploys, builds, logrotate, restarts, upgrade, reboot); see out/%s/soak-actions.log" % (len(acts), soakvm))

MARK = "<!-- everything below is generated by report.py -->"
md = os.path.join(HERE, "RESULTS.md")
head = open(md).read().split(MARK)[0] if os.path.exists(md) else "# argza scenario lab: results\n\n"
open(md, "w").write(head + MARK + "\n\n" + "\n".join(L) + "\n")
print("\n".join(L))

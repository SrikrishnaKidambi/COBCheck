import argparse, json, collections
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--manifest", required=True)
ap.add_argument("--flows", required=True)
ap.add_argument("--tol", type=int, default=2)
a = ap.parse_args()

manifest = [json.loads(l) for l in open(a.manifest, encoding="utf-8") if l.strip()]
d = json.load(open(a.flows, encoding="utf-8"))
flows = d if isinstance(d, list) else next(
    (d[k] for k in ("flows", "taint_flows", "violations", "findings") if k in d), None)
if flows is None:
    raise SystemExit(f"Unknown JSON layout, top-level keys: {list(d)[:10]}")

def get(f, *keys):
    for k in keys:
        if k in f and f[k] is not None:
            return f[k]
    return None

def prog_of(f):
    p = get(f, "sink_program", "program", "file")
    return Path(str(p)).stem.upper() if p else ""

BENIGN = {"LOG_DISPLAY_BENIGN", "LOG_CICS_TD_BENIGN", "ATREST_TS_BENIGN", "MIN_CALL_NARROWED"}
CURED_BUT_FLOWING = {"LOG_DISPLAY_MASKED", "BASIS_MARKETING_GUARDED", "ART9_DISPLAY_GUARDED"}

def site_match(f, m):
    ln, pg = get(f, "sink_line"), prog_of(f)
    if ln is None:
        return False
    for s in m["sites"]:
        names = {s["program_id"].upper(), Path(s["file"]).stem.upper()}
        if pg not in names:
            continue
        if s["role"] == "companion" or s["line_start"] - a.tol <= int(ln) <= s["line_end"] + a.tol:
            return True
    return False

hit = collections.defaultdict(list)
claimed = set()
for i, f in enumerate(flows):
    for m in manifest:
        if site_match(f, m):
            hit[m["injection_id"]].append(f)
            claimed.add(i)
            break

def rate(ms):
    n = len(ms); h = sum(1 for m in ms if hit[m["injection_id"]])
    return f"{h}/{n} ({h / n:.0%})" if n else "n/a"

viol = [m for m in manifest if m["role"] == "violation"]
ben = [m for m in manifest if m["scenario_id"] in BENIGN]
cured = [m for m in manifest if m["scenario_id"] in CURED_BUT_FLOWING]

print(f"flows reported total          : {len(flows)}")
print(f"  matched to an injection     : {len(claimed)}")
print(f"  pre-existing (excluded)     : {len(flows) - len(claimed)}")
print(f"violations with a flow (recall)      : {rate(viol)}")
print(f"benign twins with a flow (FP)        : {rate(ben)}   <- want 0")
print(f"masked/guarded twins with a flow     : {rate(cured)}   <- Arm 2 should flag; Arm 3 should discount")
print("\nPer scenario (flow found at site):")
by = collections.defaultdict(list)
for m in manifest:
    by[m["scenario_id"]].append(m)
for s, ms in sorted(by.items()):
    print(f"  {s:<26}{rate(ms)}")
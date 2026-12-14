import argparse, json, collections
from pathlib import Path

RULE_TO_ARTICLE = {"R1": "Art. 5(1)(f)", "R1B": "Art. 32", "R2": "Art. 6(1)", "R3": "Art. 44",
                   "R4": "Art. 5(1)(f)", "R4B": "Art. 32", "R5": "Art. 9", "R6": "Art. 10",
                   "R7": "Art. 5(1)(e)", "R8": "Art. 6(4)", "R9": "Art. 5(1)(c)"}

ap = argparse.ArgumentParser()
ap.add_argument("--manifest", required=True)
ap.add_argument("--findings", required=True)
ap.add_argument("--arm", choices=["flow", "full"], required=True)
ap.add_argument("--tol", type=int, default=5)
ap.add_argument("--out")
a = ap.parse_args()

manifest = [json.loads(l) for l in open(a.manifest, encoding="utf-8") if l.strip()]
d = json.load(open(a.findings, encoding="utf-8"))
if isinstance(d, dict):
    d = next((d[k] for k in ("violations", "flows", "taint_flows", "findings") if k in d), None)
if d is None:
    raise SystemExit("Unknown findings layout")
findings = d

def locs(f):
    out = []
    for side in ("source", "sink"):
        b = f.get(side)
        if isinstance(b, dict):
            p, l = b.get("program"), b.get("line")
        else:
            p, l = f.get(f"{side}_program"), f.get(f"{side}_line")
        if p and l:
            out.append((str(p).strip().upper(), int(l)))
    return out

def article(f):
    return RULE_TO_ARTICLE.get(f.get("rule_id"))

def on_site(f, m):
    for s in m["sites"]:
        sp = str(s["program_id"]).upper()
        for p, l in locs(f):
            if p == sp and s["line_start"] - a.tol <= l <= s["line_end"] + a.tol:
                return True
    return False

hits, claimed = collections.defaultdict(list), set()
for i, f in enumerate(findings):
    for m in manifest:
        if on_site(f, m):
            hits[m["injection_id"]].append(f); claimed.add(i); break

def fired(m):                 # did the arm flag this injection?
    h = hits[m["injection_id"]]
    if a.arm == "flow":
        return bool(h)
    arts = {article(f) for f in h}
    if m["role"] == "violation":
        return m["primary_article"] in arts
    return bool(arts & set(m["cured_articles"]))

art = collections.defaultdict(lambda: dict(n=0, tp=0, fp=0, n_twin=0))
fam = collections.defaultdict(lambda: dict(n=0, fired=0))
for m in manifest:
    ok = fired(m)
    fam[m["scenario_id"]]["n"] += 1
    fam[m["scenario_id"]]["fired"] += ok
    if m["role"] == "violation":
        k = "ALL" if a.arm == "flow" else m["primary_article"]
        art[k]["n"] += 1; art[k]["tp"] += ok
    else:
        ks = ["ALL"] if a.arm == "flow" else m["cured_articles"]
        for k in ks:
            art[k]["n_twin"] += 1; art[k]["fp"] += ok

print(f"arm={a.arm}  findings={len(findings)}  on injections={len(claimed)}  "
      f"pre-existing (excluded)={len(findings) - len(claimed)}")
print(f"{'article':<14}{'n':>4}{'TP':>4}{'FP':>4}{'twins':>6}{'recall':>8}{'prec':>7}{'F1':>6}")
res = {}
for k, s in sorted(art.items()):
    r = s["tp"] / s["n"] if s["n"] else 0
    p = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else None
    f1 = 2 * p * r / (p + r) if p and (p + r) else None
    res[k] = dict(s, recall=r, precision=p, f1=f1)
    fm = lambda x: f"{x:.2f}" if x is not None else "n/a"
    print(f"{k:<14}{s['n']:>4}{s['tp']:>4}{s['fp']:>4}{s['n_twin']:>6}{r:>8.2f}{fm(p):>7}{fm(f1):>6}")
print("\nper scenario (injections flagged):")
for s, v in sorted(fam.items()):
    print(f"  {s:<26}{v['fired']}/{v['n']}")
if a.out:
    Path(a.out).write_text(json.dumps(dict(articles=res, scenarios=fam), indent=2, default=str))
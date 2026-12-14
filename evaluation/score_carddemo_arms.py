import argparse, json, collections
from pathlib import Path

RULE_TO_ARTICLE = {"R1": "Art. 5(1)(f)", "R1B": "Art. 32", "R2": "Art. 6(1)", "R3": "Art. 44",
                   "R4": "Art. 5(1)(f)", "R4B": "Art. 32", "R5": "Art. 9", "R6": "Art. 10",
                   "R7": "Art. 5(1)(e)", "R8": "Art. 6(4)", "R9": "Art. 5(1)(c)"}

# CardDemo manifest: violation family -> compliant twin family
TWIN_PAIRS = {
    "ART5F_32_LOG_UNMASKED": "ART5F_32_LOG_MASKED",
    "ART5F_32_ATREST_UNMASKED": "ART5F_32_ATREST_MASKED",
    "ART6_1_NO_BASIS": "ART6_1_WITH_BASIS",
    "ART5E_NO_RETENTION": "ART5E_WITH_RETENTION",
    "ART9_SPECIAL_CATEGORY_NO_CONSENT": "ART9_SPECIAL_CATEGORY_WITH_CONSENT",
}
TWIN_TO_V = {v: k for k, v in TWIN_PAIRS.items()}

ap = argparse.ArgumentParser()
ap.add_argument("--manifest", required=True)
ap.add_argument("--findings", required=True)
ap.add_argument("--arm", choices=["flow", "full"], required=True)
ap.add_argument("--tol", type=int, default=5)
ap.add_argument("--out")
a = ap.parse_args()

manifest = [json.loads(l) for l in open(a.manifest, encoding="utf-8") if l.strip()]

# ---- normalise both manifest formats to: role, targets, cured_articles ----
fam_arts = {m["scenario_id"]: list(m["predicted_articles"])
            for m in manifest if m.get("predicted_articles")}
for m in manifest:
    if "role" in m:                                   # GenApp v2 format
        m["targets"] = [m["primary_article"]] if m["role"] == "violation" and m.get("primary_article") else []
        m["cured_articles"] = m.get("cured_articles") or []
    else:                                             # CardDemo format
        sid = m["scenario_id"]
        if sid in TWIN_TO_V:
            m["role"] = "twin"
            m["targets"] = []
            m["cured_articles"] = fam_arts.get(TWIN_TO_V[sid], [])
        elif m.get("predicted_articles"):
            m["role"] = "violation"
            m["targets"] = list(m["predicted_articles"])
            m["cured_articles"] = []
        else:                                         # benign / control family
            m["role"] = "twin"
            m["targets"] = []
            m["cured_articles"] = []
    m.setdefault("injection_id", f"{m['scenario_id']}:{id(m)}")

# ---- load findings ----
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

def fired(m):                       # did the arm flag this injection?
    h = hits[m["injection_id"]]
    if a.arm == "flow":
        return bool(h)
    arts = {article(f) for f in h}
    if m["role"] == "violation":
        return bool(arts & set(m["targets"]))
    return bool(arts & set(m["cured_articles"]))

art = collections.defaultdict(lambda: dict(n=0, tp=0, fp=0, n_twin=0))
fam = collections.defaultdict(lambda: dict(n=0, fired=0))
for m in manifest:
    ok = fired(m)
    fam[m["scenario_id"]]["n"] += 1
    fam[m["scenario_id"]]["fired"] += ok
    if m["role"] == "violation":
        k = "ALL" if a.arm == "flow" else (m["targets"][0] if m["targets"] else "UNKNOWN")
        art[k]["n"] += 1; art[k]["tp"] += ok
    else:
        ks = ["ALL"] if a.arm == "flow" else m["cured_articles"]
        for k in ks:
            art[k]["n_twin"] += 1; art[k]["fp"] += ok

print(f"arm={a.arm}  findings={len(findings)}  on injections={len(claimed)}  "
      f"pre-existing (excluded)={len(findings) - len(claimed)}")
print(f"{'article':<14}{'n':>4}{'TP':>4}{'FP':>4}{'twins':>6}{'recall':>8}{'prec':>7}{'F1':>6}")
fm = lambda x: f"{x:.2f}" if x is not None else "n/a"
res = {}
for k, s in sorted(art.items()):
    r = s["tp"] / s["n"] if s["n"] else 0
    p = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else None
    f1 = 2 * p * r / (p + r) if p and (p + r) else None
    res[k] = dict(s, recall=r, precision=p, f1=f1)
    print(f"{k:<14}{s['n']:>4}{s['tp']:>4}{s['fp']:>4}{s['n_twin']:>6}{r:>8.2f}{fm(p):>7}{fm(f1):>6}")
print("\nper scenario (injections flagged):")
for s, v in sorted(fam.items()):
    print(f"  {s:<36}{v['fired']}/{v['n']}")
if a.out:
    Path(a.out).write_text(json.dumps(dict(articles=res, scenarios=fam), indent=2, default=str))
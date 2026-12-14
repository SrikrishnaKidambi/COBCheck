import json, sys, collections
from pathlib import Path

def load(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]

def is_twin(m):
    return m.get("role") == "twin" or m.get("is_compliant_twin", False)

def report(name, manifest_path, audit_path=None):
    m = load(manifest_path)
    tw = sum(1 for x in m if is_twin(x))
    print(f"\n=== {name} ===")
    print(f"manifest injections : {len(m)}")
    print(f"  violations        : {len(m) - tw}")
    print(f"  twins             : {tw}")
    fams = collections.Counter(x["scenario_id"] for x in m)
    print(f"scenario families   : {len(fams)}")
    comp = sum(1 for x in m if any(s.get("role") == "companion" for s in x["sites"]))
    print(f"with companion prog : {comp}")
    if audit_path and Path(audit_path).exists():
        a = json.load(open(audit_path, encoding="utf-8"))
        print(f"programs eligible   : {a.get('programs_eligible')}")
        print(f"copybooks eligible  : {a.get('copybooks_eligible')}")
        print(f"families in plan    : {len(a.get('scenario_families', []))}")
        print(f"min per family      : {a.get('min_per_family_requested')}")
        print(f"target per family   : {sorted(set(a.get('target_counts', {}).values()))}")
        short = {k: (a['target_counts'][k], v) for k, v in a.get('actual_counts', {}).items()
                 if v < a['target_counts'].get(k, 0)}
        print(f"families under target (target, actual): {short or 'none'}")
    print("per family:")
    for f, n in sorted(fams.items()):
        print(f"  {f:<38}{n}")

def tree_counts(name, root):
    root = Path(root)
    cbl = {p.resolve() for ext in ("*.cbl", "*.CBL") for p in root.rglob(ext)}
    cpy = {p.resolve() for ext in ("*.cpy", "*.CPY") for p in root.rglob(ext)}
    print(f"{name} control tree: {len(cbl)} programs, {len(cpy)} copybooks")

if __name__ == "__main__":
    g, c = "runs/genapp-eval", "runs/carddemo-eval"
    report("GenApp", f"{g}/manifest.jsonl")
    tree_counts("GenApp", f"{g}/control")
    meta = Path(f"{g}/run_metadata.json")
    if meta.exists():
        r = json.load(open(meta, encoding="utf-8"))
        print(f"GenApp eligible programs: {len(r.get('eligible_programs', []))}, "
              f"excluded: {len(r.get('excluded_programs', {}))}, seed: {r.get('seed')}, "
              f"shortfall: {r.get('shortfall') or 'none'}")
    mf = f"{c}/manifest_fixed.jsonl" if Path(f"{c}/manifest_fixed.jsonl").exists() else f"{c}/manifest.jsonl"
    report("CardDemo", mf, f"{c}/plan_audit.json")
    tree_counts("CardDemo", f"{c}/control")
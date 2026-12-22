import json, re, sys
from pathlib import Path

src, dst = sys.argv[1], sys.argv[2]            # manifest.jsonl  manifest_fixed.jsonl
bad = total = 0
out = []
for line in open(src, encoding="utf-8"):
    m = json.loads(line); iid = m["injection_id"]
    for s in m["sites"]:
        if s["role"] == "companion":
            continue
        tag = f"{iid}-CONSUMER" if s["role"] == "copybook_consumer" else iid
        b = re.compile(rf"\*INJ-BEGIN {re.escape(tag)}(?![-\w])")
        e = re.compile(rf"\*INJ-END {re.escape(tag)}(?![-\w])")
        L = Path(s["file"]).read_text(errors="replace").splitlines()
        bi = next((i for i, l in enumerate(L) if b.search(l)), None)
        ei = next((i for i, l in enumerate(L) if e.search(l)), None)
        total += 1
        if bi is None or ei is None:
            print("marker not found:", iid, s["file"]); continue
        if (bi + 1, ei + 1) != (s["line_start"], s["line_end"]):
            bad += 1
        s["line_start"], s["line_end"] = bi + 1, ei + 1
    out.append(json.dumps(m))
Path(dst).write_text("\n".join(out) + "\n")
print(f"{bad}/{total} sites had wrong line ranges")
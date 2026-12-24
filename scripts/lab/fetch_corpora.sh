#!/usr/bin/env bash
# Fetch every corpus at its pinned commit and regenerate the held-out (seed 2)
# injected trees, so the LLM arms can run on a fresh machine (e.g. the lab L40).
# Safe to rerun: existing clones are reused, every step is checked.
#
#   bash scripts/lab/fetch_corpora.sh
#
# Sources: testbeds/SOURCES.md. Clones use core.autocrlf=true so files get the
# same bytes as the Windows trees the manifests were built from (the manifests
# store sha256 hashes of injected lines); the regenerated manifests are then
# compared byte for byte with the committed ones.
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=${PY:-.venv/bin/python}
export PYTHONIOENCODING=utf-8

say() { echo "[fetch] $*"; }

clone() {   # dir url sha
  local dir=$1 url=$2 sha=$3
  if [ ! -d "$dir/.git" ]; then
    say "cloning $url"
    git -c core.autocrlf=true clone -q "$url" "$dir"
  fi
  git -C "$dir" config core.autocrlf true
  git -C "$dir" checkout -q "$sha"
  [ "$(git -C "$dir" rev-parse HEAD)" = "$sha" ] || { say "FAIL: $dir not at $sha"; exit 1; }
  say "ok $dir @ ${sha:0:7}"
}

clone testbeds/genapp_raw   https://github.com/cicsdev/cics-genapp                                f6f3f4b2580d31b7d8dcc31ce3e3676f4cceaaaa
clone testbeds/carddemo_raw https://github.com/aws-samples/aws-mainframe-modernization-carddemo   59cc6c2fd7ebd7ef7925cad552a01a4b8b6e4d5e
clone testbeds/cbsa_raw     https://github.com/cicsdev/cics-banking-sample-application-cbsa       46cbda52051d5cded017d72ad653df68b8ec1b60
clone testbeds/wild/Nantero1_zBANK                          https://github.com/Nantero1/zBANK                                  e860cb7643ccb9a9fba39977b090f4c88b91ff72
clone testbeds/wild/pratikdastw_hlasm_cics_cobol_sample     https://github.com/pratikdastw/hlasm_cics_cobol_sample             65c28042cf1292faaee15f051c09f965d0587744
clone testbeds/wild/NSEvent_cobol-banking-system            https://github.com/NSEvent/cobol-banking-system                    03ea874c84b5c00b11b78c6ca1498ec1a9cb7bb4
clone testbeds/wild/ajaywal_Claims_Processing_Insurance_App_Cobol https://github.com/ajaywal/Claims_Processing_Insurance_App_Cobol e855f169c2f45c3a72786cd4727609fb92446053

# X-COBOL (Zenodo 7968845), checked against the recorded sha256.
ZIP=testbeds/wild/_dl/X-COBOL.zip
ZIP_SHA=4682be35b248ebdb249d94e12845f6ec2a12d4151e3835d4d1f44ea4f2473fa7
mkdir -p testbeds/wild/_dl
if [ ! -f "$ZIP" ]; then
  say "downloading X-COBOL.zip (54 MB)"
  curl -fL -o "$ZIP" https://zenodo.org/api/records/7968845/files/X-COBOL.zip/content
fi
echo "$ZIP_SHA  $ZIP" | sha256sum -c - >/dev/null || { say "FAIL: X-COBOL.zip sha256 mismatch"; exit 1; }
"$PY" -I - "$ZIP" testbeds/wild/xcobol <<'EOF'
import sys, zipfile, pathlib
zp, out = sys.argv[1], pathlib.Path(sys.argv[2])
prefix = "X-COBOL/COBOL_Files/"
n = 0
with zipfile.ZipFile(zp) as z:
    for info in z.infolist():
        if not info.filename.startswith(prefix) or info.is_dir():
            continue
        rel = pathlib.PurePosixPath(info.filename[len(prefix):])
        if ".." in rel.parts:
            continue
        dest = out.joinpath(*rel.parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(z.read(info))
        n += 1
print(f"[fetch] ok X-COBOL: {n} files in {out}")
EOF

# Held-out seed 2 trees: regenerate into scratch, compare, then move into place.
for s in genapp cbsa carddemo; do
  tmp=runs/tmp/regen/$s
  rm -rf "$tmp"
  "$PY" evaluation/inject_core.py --system "$s" --repo-root "testbeds/${s}_raw" \
        --out-root "$tmp" --seed 2 | tail -1
  cmp -s "$tmp/manifest.jsonl" "runs/$s-eval/manifest.jsonl" \
    || { say "FAIL: regenerated $s manifest differs from the committed one"; exit 1; }
  rm -rf "runs/$s-eval/injected" "runs/$s-eval/control"
  mv "$tmp/injected" "$tmp/control" "runs/$s-eval/"
  rm -rf "$tmp"
  say "ok runs/$s-eval/injected (manifest identical to the committed one)"
done
say "ALL DONE"

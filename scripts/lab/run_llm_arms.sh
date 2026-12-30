#!/usr/bin/env bash
# Run the LLM arms (2.3 llm-only, 2.4 llm-flow-only, 3.2 hybrid) against a
# local OpenAI-compatible server (vLLM), score the injected systems, and leave
# every output under runs/ ready to commit. Run fetch_corpora.sh once first.
#
#   bash scripts/lab/run_llm_arms.sh                       # everything
#   ARMS="llm-only" SYSTEMS="genapp" bash scripts/lab/run_llm_arms.sh
#
# Settings (environment variables):
#   ARMS     default "llm-only llm-flow-only hybrid"
#   SYSTEMS  default "genapp cbsa carddemo wild"
#   WORKERS  parallel requests per run (default 8; vLLM batches them)
#   BASE_URL default http://127.0.0.1:8000/v1
#   MODEL    default: the single model the server serves
#   TRIES    attempts per run (default 3); answers are cached, so a retry
#            only resends the requests that failed
#
# Outputs: runs/<system>-eval/<arm>.json (+ .score.json/.score.txt) and
# runs/wild/<repo>/<arm>.json; one line per run in runs/llm_lab_status.tsv.
set -uo pipefail
cd "$(dirname "$0")/../.."
PY=${PY:-.venv/bin/python}
ARMS=${ARMS:-"llm-only llm-flow-only hybrid"}
SYSTEMS=${SYSTEMS:-"genapp cbsa carddemo wild"}
WORKERS=${WORKERS:-8}
BASE_URL=${BASE_URL:-http://127.0.0.1:8000/v1}
TRIES=${TRIES:-3}
export PYTHONIOENCODING=utf-8
STATUS=runs/llm_lab_status.tsv

# Larger than any context (see evaluation/wild_set.md): skipped and listed in the output.
SKIP_IBM_idz_utilities="GAM0VDB"

WILD=${WILD:-"testbeds/wild/pratikdastw_hlasm_cics_cobol_sample testbeds/wild/Nantero1_zBANK
 testbeds/wild/NSEvent_cobol-banking-system testbeds/wild/ajaywal_Claims_Processing_Insurance_App_Cobol
 testbeds/wild/xcobol/rightfold_asdf testbeds/wild/xcobol/mikebharris_BAMS
 testbeds/wild/xcobol/wynro_sistemas-legados_practica-1 testbeds/wild/xcobol/debinix_openjensen
 testbeds/wild/xcobol/debinix_pbs testbeds/wild/xcobol/IBM_example-health-apis
 testbeds/wild/xcobol/bmcsoftware_vscode-ispw testbeds/wild/xcobol/bhbandam_AZ-Legacy-Engineering
 testbeds/wild/xcobol/IBM_idz-utilities"}

say() { echo "[$(date +%H:%M)] $*"; }

if ! curl -fsS "$BASE_URL/models" >/dev/null; then
  say "FAIL: no model server at $BASE_URL (start vLLM first, see LAB_RUN.md)"; exit 1
fi
say "server OK: $(curl -fsS "$BASE_URL/models" | "$PY" -c 'import sys,json; print(", ".join(m["id"] for m in json.load(sys.stdin)["data"]))')"
[ -f "$STATUS" ] || printf "time\tsystem\tarm\texit\tminutes\toutput\n" > "$STATUS"

ANY_FAIL=0

run_one() {   # name src out arm flowfacts skip
  local name=$1 src=$2 out=$3 arm=$4 facts=$5 skip=$6
  local log="${out%.json}.log" extra=() rc=1 t0 try
  [ -n "$MODEL" ] && extra+=(--llm-model "$MODEL")
  [ "$arm" = "hybrid" ] && extra+=(--flow-facts "$facts")
  [ -n "$skip" ] && extra+=(--skip-programs $skip)
  t0=$(date +%s)
  for try in $(seq 1 "$TRIES"); do
    "$PY" -m cobcheck.cli --src "$src" --copybooks "$src" --arm "$arm" \
      --llm-provider local --llm-base-url "$BASE_URL" --llm-workers "$WORKERS" \
      ${extra[@]+"${extra[@]}"} --output "$out" > "$log" 2>&1
    rc=$?
    [ $rc -eq 0 ] && break
    say "  $name $arm attempt $try exit=$rc (incomplete or error; see $log)"
  done
  local mins=$(( ($(date +%s) - t0) / 60 ))
  printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$(date -Iseconds)" "$name" "$arm" "$rc" "$mins" "$out" >> "$STATUS"
  say "$name $arm exit=$rc minutes=$mins"
  [ $rc -eq 0 ] || ANY_FAIL=1
  return $rc
}

MODEL=${MODEL:-}
for sys in $SYSTEMS; do
  for arm in $ARMS; do
    if [ "$sys" = "wild" ]; then
      for repo in $WILD; do
        name=$(basename "$repo")
        d=runs/wild/$name
        mkdir -p "$d"
        skipvar="SKIP_${name//-/_}"
        run_one "$name" "$repo" "$d/$arm.json" "$arm" "$d/deterministic-flow-only.json" "${!skipvar:-}"
      done
    else
      d=runs/$sys-eval
      [ -d "$d/injected" ] || { say "FAIL: $d/injected missing (run scripts/lab/fetch_corpora.sh)"; exit 1; }
      if run_one "$sys" "$d/injected" "$d/$arm.json" "$arm" "$d/deterministic-flow-only.json" ""; then
        "$PY" evaluation/score.py --manifest "$d/manifest.jsonl" --findings "$d/$arm.json" \
          --out "$d/$arm.score.json" > "$d/$arm.score.txt" 2>&1 \
          && say "  scored: $(grep -m1 -i 'overall' "$d/$arm.score.txt" || true)"
      fi
    fi
  done
done

if [ $ANY_FAIL -ne 0 ]; then
  say "DONE WITH FAILURES: see $STATUS; rerun the same command to retry (cached answers are reused)"
  exit 1
fi
say "ALL DONE. Commit: git add runs/ && git commit -m 'LLM arm runs (local model)' && git push"

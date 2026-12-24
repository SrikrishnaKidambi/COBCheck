# Running the LLM arms on the lab machine (L40)

Who: Srikrishna or any lab member. What it does: runs the three LLM arms
(llm-only, llm-flow-only, hybrid) on GenApp, CBSA, CardDemo and the 13 wild
repositories with a local model, scores them, and saves everything under
`runs/` to be pushed. Nothing secret is needed on the machine (no API key, no
personal login).

Model (decision D2, changed from Groq): **Qwen2.5-Coder-32B-Instruct (AWQ
4-bit) on vLLM**, temperature 0, seed 0, max 6000 output tokens. Every output
records the model, settings, prompt/codebook version and the vLLM version.

## 0. Connect
1. College VPN on, then `ssh <user>@<machine>`.
2. Work inside tmux so a dropped connection does not stop the runs:
   `tmux new -s cob` (detach: Ctrl+B then D; come back: `tmux attach -t cob`).

## 1. One-time setup (about 30 min, mostly the 20 GB model download)
```bash
git clone <repo-url> COBCheck && cd COBCheck && git checkout decfeatureimp
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
python3 -m venv ~/vllm-env && ~/vllm-env/bin/pip install vllm
nvidia-smi                       # check: L40, about 48 GB free
df -h ~                          # need about 30 GB free
```

## 2. Start the model server (tmux window 1, leave it running)
```bash
cd COBCheck && bash scripts/lab/start_vllm.sh
```
Wait for `Application startup complete`. Check from another window:
`curl http://127.0.0.1:8000/v1/models`.
Out of memory? Stop it (Ctrl+C) and use `MAX_LEN=98304 bash scripts/lab/start_vllm.sh`.

## 3. Fetch the corpora (tmux window 2, once, about 5 min)
```bash
cd COBCheck && bash scripts/lab/fetch_corpora.sh
```
It must end with `[fetch] ALL DONE`. It clones every repository at its pinned
commit, downloads X-COBOL (sha256-checked) and regenerates the held-out
seed-2 injected trees, checking each manifest against the committed one.

## 4. Run the arms (tmux window 2)
Try one small system first and send the output to Srikrishna:
```bash
ARMS="llm-only" SYSTEMS="genapp" bash scripts/lab/run_llm_arms.sh
```
Then everything (several hours; safe to stop and restart, answers already
received are cached):
```bash
bash scripts/lab/run_llm_arms.sh
```
It must end with `ALL DONE`. If it says `DONE WITH FAILURES`, run the same
command again; only the failed requests are resent. Progress per run is in
`runs/llm_lab_status.tsv`.

## 5. Save the results
```bash
git add runs/
git commit -m "LLM arm runs on the lab L40 (Qwen2.5-Coder-32B AWQ, vLLM)"
git push origin decfeatureimp
```
Only result files are added (`runs/**/injected`, `control`, logs and the LLM
cache are ignored by git).

## What gets written
| File | Content |
|---|---|
| `runs/<system>-eval/<arm>.json` | arm output (findings or flows + full metadata) |
| `runs/<system>-eval/<arm>.score.json`, `.score.txt` | scores against the manifest |
| `runs/wild/<repo>/<arm>.json` | wild-set output (unscored) |
| `runs/llm_lab_status.tsv` | one line per run: exit code, minutes |

`<system>` is genapp, cbsa, carddemo; `<arm>` is llm-only, llm-flow-only, hybrid.
`GAM0VDB` (IBM idz-utilities) is larger than the model's context: it is
skipped and listed under `skipped_programs` in those outputs.

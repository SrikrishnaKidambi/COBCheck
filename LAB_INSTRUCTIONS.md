# COBCheck: running the LLM jobs on the lab L40

Thanks for helping! You will run a local AI model on the lab GPU, run three
scripts and push the results. **Don't change any code.** If any step fails,
stop and send the error to Srikrishna.

Before you start:
- accept the GitHub invite to `SrikrishnaKidambi/COBCheck`
- be able to log in to the lab machine (VPN + `ssh`)
- the machine needs internet (for GitHub and the model download)

## 1. Log in and open tmux
```bash
ssh <your-user>@<lab-machine>
tmux new -s cob
```
tmux keeps the jobs running if your connection drops. To come back later:
`tmux attach -t cob`. To leave it running: press `Ctrl+B`, then `D`.

## 2. One-time setup (about 30 min)
```bash
git clone https://github.com/SrikrishnaKidambi/COBCheck.git
cd COBCheck
git checkout decfeatureimp
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
python3 -m venv ~/vllm-env && ~/vllm-env/bin/pip install vllm
```

## 3. Start the model (window 1, leave it running)
```bash
bash scripts/lab/start_vllm.sh
```
The first start downloads about 20 GB. Wait until you see
`Application startup complete`.

If it says **out of memory**: press `Ctrl+C`, then run
`MAX_LEN=98304 bash scripts/lab/start_vllm.sh`.

## 4. Get the data (new window: `Ctrl+B` then `C`)
```bash
cd ~/COBCheck
bash scripts/lab/fetch_corpora.sh
```
It must end with `[fetch] ALL DONE`.

## 5. Small test first (about 30–60 min)
```bash
ARMS="llm-only" SYSTEMS="genapp" bash scripts/lab/run_llm_arms.sh
```
Send Srikrishna the last 10 lines of the output and the file
`runs/llm_lab_status.tsv`. **Wait for his OK** before step 6.

## 6. Full run (several hours)
```bash
bash scripts/lab/run_llm_arms.sh
```
You can detach and come back later. When it finishes:
- `ALL DONE`: go to step 7.
- `DONE WITH FAILURES`: run the same command again; it only redoes the
  missing parts.

## 7. Push the results
```bash
git config user.name "<your name>"
git config user.email "<your GitHub email>"
git add runs/
git commit -m "LLM arm runs on lab L40"
git push origin decfeatureimp
```
If git asks you to log in, use **your own** GitHub username and a personal
access token from your account (GitHub no longer accepts passwords here).
Only add `runs/`, and push only to `decfeatureimp`, **never `main`**.
Then tell Srikrishna it's pushed.

## 8. Clean up
Stop the model in window 1 with `Ctrl+C`, then type `exit` in each tmux window.

# COBCheck: lab follow-up (one small rerun, about 10 min)

Anna, the full run was good. One program (`WBXFER`, wild set, llm-flow-only)
failed because the model's reply had one broken item. The below commands will only rerun that one broken thing.

## 1. Get the fix
```bash
tmux attach -t cob
cd ~/COBCheck
git checkout -- scripts/lab/start_vllm.sh   # drops your local rope_theta edit; the repo now has it
git pull origin decfeatureimp
```

## 2. Make sure the model is running
If the vLLM window is closed, start it again (window 1) and wait for
`Application startup complete`:
```bash
bash scripts/lab/start_vllm.sh
```

## 3. Rerun the failed program (other programs come from the cache)
```bash
ARMS="llm-flow-only" SYSTEMS="wild" WILD="testbeds/wild/xcobol/bhbandam_AZ-Legacy-Engineering" bash scripts/lab/run_llm_arms.sh
```
It must end with `ALL DONE`.

**Also this below commands in 4 run and push the files created, the versions are required to report in paper anna**
## 4. Save the library versions (for the paper's reproducibility)
```bash
pip freeze | grep -iE "vllm|transformers|torch" > runs/lab_versions.txt
~/vllm-env/bin/pip freeze | grep -iE "vllm|transformers|torch" >> runs/lab_versions.txt
cat runs/lab_versions.txt
```

## 5. Push
add and commit and push to below branch.
```bash
git push origin decfeatureimp
```
Push only to `decfeatureimp`, **never `main`**. Then text me the last 10 lines of step 3.

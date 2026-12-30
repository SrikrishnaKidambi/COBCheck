#!/usr/bin/env bash
# Serve the local model for the LLM arms on one NVIDIA L40 (48 GB).
# Run it in its own tmux window and leave it running:
#
#   bash scripts/lab/start_vllm.sh
#
# Model: Qwen2.5-Coder-32B-Instruct, 4-bit AWQ (about 19 GB of weights).
# Context: 131072 tokens via YaRN (factor 4 over the native 32768), needed
# because CardDemo COACTUPC plus its flow facts is about 100K tokens; the
# fp8 KV cache is what makes that fit in 48 GB.
# If it fails with out-of-memory: MAX_LEN=98304 bash scripts/lab/start_vllm.sh
# (then hybrid may fail on COACTUPC; report it).
set -euo pipefail
VLLM=${VLLM:-$HOME/vllm-env/bin/vllm}
MODEL=${MODEL:-Qwen/Qwen2.5-Coder-32B-Instruct-AWQ}
MAX_LEN=${MAX_LEN:-131072}
PORT=${PORT:-8000}

exec "$VLLM" serve "$MODEL" \
  --host 127.0.0.1 --port "$PORT" \
  --max-model-len "$MAX_LEN" \
  --kv-cache-dtype fp8 \
  --gpu-memory-utilization 0.95 \
  --max-num-seqs 8 \
  --hf-overrides '{"rope_scaling":{"rope_type":"yarn","factor":4.0,"original_max_position_embeddings":32768,"rope_theta":1000000.0}}'

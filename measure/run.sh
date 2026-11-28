#!/bin/sh
# Runs inside the measure container: clone TerraGoat, run Checkov, compare.
set -eu
cd /data
[ -d terragoat ] || git clone -q https://github.com/bridgecrewio/terragoat.git
git -C terragoat checkout -q "${TERRAGOAT_REF:-729f8da62c6a85ce4af5ad3d123de97776d954c4}"
checkov -d terragoat --framework terraform dockerfile secrets -o json --skip-download \
    > checkov.json 2> checkov.err || true   # exits 1 when checks fail
python -I /measure/compare.py --repo terragoat --checkov checkov.json \
    --checkov-version "$(checkov --version)" --hand-check /measure/hand_check.json \
    --extra /extra/tests/fixtures /extra/examples/sample-infra \
    --ollama-url "${OLLAMA_URL:-http://ollama:11434}" --model "${MODEL:-llama3.2:1b}" \
    --out /measure

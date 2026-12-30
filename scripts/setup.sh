#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python_bin="${PYTHON_BIN:-python3}"
"$python_bin" -c 'import sys; assert sys.version_info[:2] in ((3,11),(3,12)), "Install Python 3.11 or 3.12"'
"$python_bin" -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
if [ ! -f .env ]; then cp .env.example .env; fi
.venv/bin/python -m scripts.initialize_database
if [ ! -f data/sample/dataset_metadata.json ]; then
  .venv/bin/python -m scripts.generate_demo_data
fi
printf '%s\n' 'Run ./scripts/start.sh and open http://127.0.0.1:8501'

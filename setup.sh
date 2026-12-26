#!/usr/bin/env bash
# =============================================================================
# ETA-Hunter - Environment Setup (Linux / macOS)
# Installs Ollama, pulls Llama 3.1 8B, and installs Python dependencies.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

MODEL="llama3.1:latest"
VENV_DIR=".venv"
python3 -c 'import sys; sys.exit("Python 3.11+ is required") if sys.version_info < (3, 11) else None'

echo "==> [1/4] Installing Ollama (if not already installed)..."
if command -v ollama >/dev/null 2>&1; then
    echo "    Ollama already installed: $(ollama --version)"
else
    curl -fsSL https://ollama.com/install.sh | sh
fi

echo "==> [2/4] Checking the Ollama server on :11434..."
if ! curl -fsS -m 3 http://localhost:11434/api/version >/dev/null; then
    echo "Start 'ollama serve' in another terminal, then rerun this script."
    exit 1
fi
echo "    Ollama server is up."

echo "==> [3/4] Pulling model: ${MODEL} (~4.9 GB on first run)..."
ollama pull "${MODEL}"

echo "==> [4/4] Creating virtualenv (${VENV_DIR}) and installing Python deps..."
python3 -m venv "${VENV_DIR}"
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
pip install --upgrade pip
pip install -r requirements.txt

echo
echo "Setup complete. Run the app with:"
echo "    source ${VENV_DIR}/bin/activate && python main.py"
echo "For live ingestion, set ETA_API_TOKEN first. See README.md."

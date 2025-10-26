#!/usr/bin/env bash
set -e

echo "[*] Preparando ambiente para CyberShield (Parrot OS / Debian-based)..."

# recomendação para instalar nmap via apt if missing
if ! command -v nmap >/dev/null 2>&1; then
  echo "[!] nmap não encontrado. Instalando via apt (pode pedir sudo)..."
  sudo apt update
  sudo apt install -y nmap
fi

# cria venv
python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt

echo
echo "[OK] Dependências Python instaladas no virtualenv '.venv'."
echo "Para executar:"
echo "  source .venv/bin/activate"
echo "  sudo python3 main.py"

#!/usr/bin/env bash
# Prepara una EC2 Ubuntu 22.04/24.04: instala Docker + Compose y levanta el stack.
# Uso (dentro de la EC2, en la carpeta del repo):  bash scripts/setup-ec2.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo ">> Instalando Docker..."
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi

# 2 GB de swap: evita que Grafana/Prometheus se queden sin memoria en instancias pequeñas
if ! sudo swapon --show | grep -q swapfile; then
  echo ">> Creando swap de 2 GB..."
  sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
  sudo mkswap /swapfile && sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

if [ ! -f .env ]; then
  cp .env.example .env
  echo ""
  echo "!! Se creó .env a partir de .env.example."
  echo "!! Edítalo con:  nano .env   (claves y datos de Telegram) y vuelve a ejecutar este script."
  exit 1
fi

bash scripts/generate-keys.sh
sudo docker compose up -d --build
sudo docker compose ps
IP=$(curl -s --max-time 3 http://checkip.amazonaws.com || echo "<IP_PUBLICA>")
echo ""
echo "Stack levantado:"
echo "  Servicio de Identidad: http://$IP:5000/health"
echo "  API de Transacciones:  http://$IP:5001/health"
echo "  Grafana:               http://$IP:3000"

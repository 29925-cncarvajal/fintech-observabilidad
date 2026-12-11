#!/usr/bin/env bash
# Genera el par de llaves RSA para firmar los JWT (RS256). Las llaves quedan en ./keys (ignorado por git).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p keys
if [ -f keys/private.pem ]; then
  echo "keys/private.pem ya existe; no se sobrescribe."
  exit 0
fi
openssl genrsa -out keys/private.pem 2048
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
chmod 644 keys/private.pem   # legible por el usuario sin privilegios del contenedor
echo "Llaves generadas en ./keys (NO subir a GitHub)."

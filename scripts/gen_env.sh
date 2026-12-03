#!/usr/bin/env bash
# Creates .env from .env.example with random secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] && { echo ".env already exists, not overwriting."; exit 1; }
cp .env.example .env
rnd() { openssl rand -hex 24; }
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rnd)|" .env
sed -i "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$(rnd)|" .env
sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$(openssl rand -hex 32)|" .env
sed -i "s|^SETUP_TOKEN=.*|SETUP_TOKEN=$(openssl rand -hex 16)|" .env
chmod 600 .env
echo ".env created with random secrets. Add your AI keys if needed."

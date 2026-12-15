#!/bin/bash
# Server-side deploy script for SHIT inventory app
set -e

REPO_DIR="/var/www/HomeProject"
APP_DIR="$REPO_DIR/inventory"

echo "==> Deploying SHIT..."
cd "$REPO_DIR"

echo "==> Pulling latest from main..."
git pull origin main

echo "==> Installing dependencies..."
cd "$APP_DIR"
npm install --omit=dev

echo "==> Restarting app..."
if command -v pm2 &> /dev/null; then
  pm2 delete cache-inventory 2>/dev/null || true
  # Env vars (DB, API keys, email) live in ecosystem.config.js on the server
  pm2 start "$REPO_DIR/ecosystem.config.js" --only cache-inventory
  pm2 save
else
  echo "WARNING: pm2 not found."
fi

echo "==> Done. SHIT is live on port 3001."

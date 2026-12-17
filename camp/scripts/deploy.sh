#!/bin/bash
# Server-side deploy script for Himpcamp
set -e

REPO_DIR="/var/www/HomeProject"
APP_DIR="$REPO_DIR/camp"

echo "==> Deploying Himpcamp..."
cd "$REPO_DIR"

echo "==> Pulling latest from main..."
git pull origin main

echo "==> Installing dependencies..."
cd "$APP_DIR"
npm install --omit=dev

echo "==> Restarting app..."
if command -v pm2 &> /dev/null; then
  pm2 delete himpcamp 2>/dev/null || true
  # Env vars (DB, Stripe, email) live in ecosystem.config.js on the server
  pm2 start "$REPO_DIR/ecosystem.config.js" --only himpcamp
  pm2 save
else
  echo "WARNING: pm2 not found."
fi

echo "==> Done. Himpcamp is live on port 3006 at /camp"

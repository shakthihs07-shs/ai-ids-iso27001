#!/usr/bin/env bash
# Stores the Anthropic API key for the AI analyst and starts it. Run on the VM:  sudo bash /opt/honeypot/set-anthropic-key.sh
# The key is read without echo, written to .env (mode 600, which docker compose reads), and is never printed.
# Before this, set a monthly spend limit for the key in the Anthropic Console (docs/10).
set -euo pipefail
cd "$(dirname "$0")"
read -rsp "Paste the Anthropic API key (input is hidden): " key; echo
[[ "$key" =~ ^sk-ant-[A-Za-z0-9_-]{20,}$ ]] || { echo "That does not look like an Anthropic API key (sk-ant-...). Nothing was changed." >&2; exit 1; }
umask 077
touch .env
{ grep -v '^ANTHROPIC_API_KEY=' .env || true; printf 'ANTHROPIC_API_KEY=%s\n' "$key"; } > .env.new
mv .env.new .env
chmod 600 .env
docker compose up -d --force-recreate triage
sleep 8
docker compose logs --tail 3 triage

#!/usr/bin/env bash
# Stores the Anthropic API key for the AI analyst and starts it. Run on the VM:  sudo bash /opt/honeypot/set-anthropic-key.sh
# The key is read without echo, written to .env (mode 600, which docker compose reads), and is never printed.
# Before this, set a monthly spend limit for the key in the Anthropic Console (docs/10).
set -euo pipefail
cd "$(dirname "$0")"
read -rsp "Paste the Anthropic API key (input is hidden): " key; echo
if [[ "$key" == sk-ant-admin* || "$key" == sk-ant-usr-* || "$key" == sk-ant-oat* ]]; then
  echo "That is not a standard API key (it starts with ${key:0:11}...). The Messages API rejects it with 401." >&2
  echo "In the Console: API keys > Create key, 'Somewhere else'. A standard key starts with sk-ant-api03-. Nothing was changed." >&2; exit 1
fi
[[ "$key" =~ ^sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{60,}$ ]] || { echo "That does not look like an Anthropic API key (sk-ant-api03-...). Nothing was changed." >&2; exit 1; }
umask 077
touch .env
{ grep -v '^ANTHROPIC_API_KEY=' .env || true; printf 'ANTHROPIC_API_KEY=%s\n' "$key"; } > .env.new
mv .env.new .env
chmod 600 .env
docker compose up -d --force-recreate triage
sleep 8
docker compose logs --tail 3 triage

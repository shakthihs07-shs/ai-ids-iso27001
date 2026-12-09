#!/bin/sh
# Self-healing (docs/06 INC-09). OpenCanary can stay "Up" while it accepts no connections (file descriptors
# exhausted by hanging sessions), so container status says nothing. The test that matters: has an attack been
# logged recently? Normal traffic is ~20,000 events an hour and had no 15-minute gap in 18 days, so 15 quiet
# minutes means broken. Runs every 5 minutes from cron (setup-host.sh watchdog); logs only when it acts.
set -u
cd "$(dirname "$0")"
STATE=/var/lib/honeypot-watchdog.last
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 'http://127.0.0.1:8000/api/health?fresh=900')
# The SOC engine runs every minute; 10 minutes without a run means it is stuck (only the SOC, never the honeypot)
soc=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 'http://127.0.0.1:8000/api/soc?fresh=600')
if [ "$code" = 200 ] && [ "$soc" = 503 ]; then
  echo "$(date -u +%FT%TZ) SOC engine has not run for 10 minutes: restarting soc"
  docker compose restart soc
fi
[ "$code" = 200 ] && exit 0
now=$(date +%s)
last=$(cat "$STATE" 2>/dev/null || echo 0)
if [ $((now - last)) -lt 1800 ]; then  # never restart in a loop: one attempt per 30 minutes, then UptimeRobot alerts
  echo "$(date -u +%FT%TZ) health $code, restarted $(((now - last) / 60)) min ago: waiting"
  exit 0
fi
echo "$now" > "$STATE"
# 503: no recent attack logged (honeypot or collector stuck); anything else: the collector does not answer
if [ "$code" = 503 ]; then services="opencanary collector"; else services="collector"; fi
echo "$(date -u +%FT%TZ) health $code: restarting $services"
docker compose restart $services

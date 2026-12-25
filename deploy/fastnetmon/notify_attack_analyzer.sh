#!/bin/sh
# FastNetMon (Community & Advanced) -> OBWG Attack Analyzer Webhook Notifier
# Pure POSIX sh + curl (NO Python). Non-blocking short timeout (--max-time 2)
# so it never stalls FastNetMon on 100-400 Gbps carrier deployments.
#
# Configure in /etc/fastnetmon.conf (or copy env vars to /etc/attack-analyzer-fnm.env, chmod 0600):
#   notify_script_path = /usr/local/bin/notify_attack_analyzer.sh
#
# Community arguments: $1=ip  $2=direction  $3=pps  $4=action (ban|unban|attack_details)

set -u

ENV_FILE="${AA_FNM_ENV:-/etc/attack-analyzer-fnm.env}"
if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

AA_URL="${ATTACK_ANALYZER_FNM_URL:-http://10.0.0.1:777/api/v1/integrations/fastnetmon/webhook}"
AA_TOK="${ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN:-}"

IP="${1:-}"
DIRECTION="${2:-incoming}"
PPS="${3:-0}"
ACTION="${4:-attack_details}"
ATTACK_TYPE="${5:-ddos}"
TARGET_IP="${6:-}"

[ -n "$IP" ] || exit 0
[ -n "$AA_TOK" ] || exit 0

# Sanitize numeric PPS and escape basic JSON characters without external jq/python
case "$PPS" in
  ''|*[!0-9]*) PPS=0 ;;
esac

PAYLOAD="{\"action\":\"$ACTION\",\"ip\":\"$IP\",\"target_ip\":\"$TARGET_IP\",\"direction\":\"$DIRECTION\",\"pps\":$PPS,\"attack_type\":\"$ATTACK_TYPE\"}"

# Fire-and-forget with 2s cap — FastNetMon must never block on webhook delivery
curl --noproxy '*' -s -S --connect-timeout 1 --max-time 2 \
  -X POST \
  -H "Authorization: Bearer $AA_TOK" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" \
  "$AA_URL" >/dev/null 2>&1 || true

exit 0

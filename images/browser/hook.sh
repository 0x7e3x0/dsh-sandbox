# Pluggable profile hook for standalone browser (noVNC + Chromium)
if [[ "${DSH_SANDBOX_PROFILE:-browser}" == "browser" ]]; then
  CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  PORT="${DSH_SANDBOX_PORT:-19100}"
  PUB_HOST="${DSH_SANDBOX_HOST:-${CONTAINER_IP:-127.0.0.1}}"
  VNC_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
  printf 'browser vnc: http://%s:%s/vnc.html?autoconnect=true&resize=scale&password=%s\n' "$PUB_HOST" "$PORT" "$VNC_PASS"
  SANDBOX_DEFAULT_CMD=(/usr/local/bin/sandbox-start-vnc.sh "${CONTAINER_IP:-0.0.0.0}" "${PORT}" "${VNC_PASS}" "1")
fi

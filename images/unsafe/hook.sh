# Pluggable profile hook for general-purpose unsafe/security testing sandbox with ttyd + tmux browser Web UI
if [[ -n "${DSH_LLM_GW_URL:-}" ]]; then
  export OPENAI_BASE_URL="${OPENAI_BASE_URL:-${DSH_LLM_GW_URL}}"
  export OPENAI_API_BASE="${OPENAI_API_BASE:-${DSH_LLM_GW_URL}}"
fi

CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
PORT="${DSH_SANDBOX_PORT:-19100}"
PUB_HOST="${DSH_SANDBOX_HOST:-${CONTAINER_IP:-127.0.0.1}}"
WEB_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

printf 'unsafe web: http://%s:%s/t/%s/\n' "$PUB_HOST" "$PORT" "$WEB_TOKEN"

SANDBOX_DEFAULT_CMD=(
  ttyd
  --writable
  --interface "${CONTAINER_IP:-0.0.0.0}"
  --port "${PORT}"
  --base-path "/t/${WEB_TOKEN}"
  -t fontSize=14
  -t 'titleFixed=Unsafe Sandbox'
  -t 'theme={"background":"#0d1117","foreground":"#e6edf3"}'
  tmux new-session -A -s unsafe bash -l
)

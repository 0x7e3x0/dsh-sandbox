# Pluggable profile hook for OpenAI Codex CLI with ttyd + tmux browser Web UI
if [[ -n "${DSH_LLM_GW_URL:-}" ]]; then
  export OPENAI_BASE_URL="${OPENAI_BASE_URL:-${DSH_LLM_GW_URL}}"
  export OPENAI_API_BASE="${OPENAI_API_BASE:-${DSH_LLM_GW_URL}}"
  # Auto-configure ~/.codex/config.toml on first launch so codex uses the Docker-bridge LLM gateway out of the box
  mkdir -p "${HOME}/.codex"
  if [[ ! -f "${HOME}/.codex/config.toml" ]]; then
    _codex_model="${DSH_CODEX_MODEL:-deepseek-v4.1-flash}"
    cat > "${HOME}/.codex/config.toml" <<EOF
model = "${_codex_model}"
model_provider = "sandbox"

[model_providers.sandbox]
name = "Sandbox LLM Gateway"
base_url = "${DSH_LLM_GW_URL}"
env_key = "OPENAI_API_KEY"
wire_api = "chat"
EOF
    unset _codex_model
  fi
fi

CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
PORT="${DSH_SANDBOX_PORT:-19100}"
PUB_HOST="${DSH_SANDBOX_HOST:-${CONTAINER_IP:-127.0.0.1}}"
WEB_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

printf 'codex web: http://%s:%s/t/%s/\n' "$PUB_HOST" "$PORT" "$WEB_TOKEN"

SANDBOX_DEFAULT_CMD=(
  ttyd
  --writable
  --interface "${CONTAINER_IP:-0.0.0.0}"
  --port "${PORT}"
  --base-path "/t/${WEB_TOKEN}"
  -t fontSize=14
  -t 'titleFixed=Codex Sandbox'
  -t 'theme={"background":"#0d1117","foreground":"#e6edf3"}'
  tmux new-session -A -s codex bash -lc 'codex; exec bash'
)

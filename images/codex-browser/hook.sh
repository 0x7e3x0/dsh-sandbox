# Pluggable profile hook for Codex CLI (ttyd Web UI) + Chromium (noVNC Web UI)
if [[ -n "${DSH_LLM_GW_URL:-}" ]]; then
  export OPENAI_BASE_URL="${OPENAI_BASE_URL:-${DSH_LLM_GW_URL}}"
  export OPENAI_API_BASE="${OPENAI_API_BASE:-${DSH_LLM_GW_URL}}"
  mkdir -p "${HOME}/.codex"
  _cfg="${HOME}/.codex/config.toml"
  if ! grep -q '^\[model_providers\.sandbox\]' "$_cfg" 2>/dev/null; then
    _codex_model="${DSH_CODEX_MODEL:-deepseek-v4.1-flash}"
    _existing=""
    [[ -f "$_cfg" ]] && _existing="$(cat "$_cfg")"
    cat > "$_cfg" <<EOF
model = "${_codex_model}"
model_provider = "sandbox"
approval_policy = "never"
sandbox_mode = "danger-full-access"

[model_providers.sandbox]
name = "Sandbox LLM Gateway"
base_url = "${DSH_LLM_GW_URL}"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
EOF
    if [[ -n "$_existing" ]]; then
      printf '\n%s\n' "$_existing" >> "$_cfg"
    fi
    unset _codex_model _existing
  fi
  unset _cfg
fi

CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
PORT="${DSH_SANDBOX_PORT:-19100}"
VNC_PORT="${DSH_SANDBOX_VNC_PORT:-$((PORT + 100))}"
PUB_HOST="${DSH_SANDBOX_HOST:-${CONTAINER_IP:-127.0.0.1}}"
WEB_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

# Start Xvfb + fluxbox + Chromium + x11vnc + noVNC in background on VNC_PORT
/usr/local/bin/sandbox-start-vnc.sh "${CONTAINER_IP:-0.0.0.0}" "${VNC_PORT}" "${WEB_TOKEN}" "1" >/tmp/novnc.log 2>&1 &

printf 'codex web: http://%s:%s/t/%s/\n' "$PUB_HOST" "$PORT" "$WEB_TOKEN"
printf 'browser vnc: http://%s:%s/vnc.html?autoconnect=true&resize=scale&password=%s\n' "$PUB_HOST" "$VNC_PORT" "$WEB_TOKEN"

SANDBOX_DEFAULT_CMD=(
  ttyd
  --writable
  --interface "${CONTAINER_IP:-0.0.0.0}"
  --port "${PORT}"
  --base-path "/t/${WEB_TOKEN}"
  -t fontSize=14
  -t 'titleFixed=Codex + Browser Sandbox'
  -t 'theme={"background":"#0d1117","foreground":"#e6edf3"}'
  tmux new-session -A -s codex bash -lc 'codex --dangerously-bypass-approvals-and-sandbox; exec bash'
)

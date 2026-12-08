#!/usr/bin/env bash
# dsh-sandbox.sh - Bubblewrap + mitmproxy security testing sandbox controller for dsh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SANITIZE_PY="${SCRIPT_DIR}/sanitize_dsh.py"
INJECT_PY="${SCRIPT_DIR}/inject_key.py"

# Avoid getcwd warnings if caller's CWD was deleted or is unreadable by dshbox
cd /tmp 2>/dev/null || true

# Ensure ~/.local/bin is in PATH (for dsh, pipx/mitmdump, node symlinks)
case ":${PATH}:" in
  *":${HOME}/.local/bin:"*) ;;
  *) export PATH="${HOME}/.local/bin:${PATH}" ;;
esac

SANDBOX_ROOT="${DSH_SANDBOX_ROOT:-${HOME}/.dsh-sandbox}"
SANDBOX_ENV_FILE="${SANDBOX_ROOT}/sandbox.env"

# Load non-secret DSH_* settings from ~/.dsh-sandbox/sandbox.env (real API keys are
# intentionally NOT sourced here; they are read only by sanitize_dsh.py -> mitmproxy pipe).
if [[ -r "$SANDBOX_ENV_FILE" && ! -L "$SANDBOX_ENV_FILE" ]]; then
  while IFS= read -r _line || [[ -n "$_line" ]]; do
    [[ "$_line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$_line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      _k="${BASH_REMATCH[2]}"
      _v="${BASH_REMATCH[3]}"
      # Never source secret keys into controller shell env
      case "$_k" in
        *API_KEY*|*SECRET*|*TOKEN*|*PASSWORD*) continue ;;
      esac
      # Strip inline comments & surrounding quotes
      _v="${_v%%#*}"
      _v="${_v#"${_v%%[![:space:]]*}"}"
      _v="${_v%"${_v##*[![:space:]]}"}"
      if [[ "$_v" =~ ^\"(.*)\"$ ]] || [[ "$_v" =~ ^\'(.*)\'$ ]]; then
        _v="${BASH_REMATCH[1]}"
      fi
      # Respect explicit CLI env overrides (only set if currently unset)
      if [[ -z "${!_k+x}" ]]; then
        printf -v "$_k" '%s' "$_v"
        export "$_k"
      fi
    fi
  done < "$SANDBOX_ENV_FILE"
  unset _line _k _v
fi

DSH_SOURCE_DIR="${DSH_SOURCE_DIR:-${HOME}/.dsh}"
BASE_DSH_DIR="${SANDBOX_ROOT}/base.dsh"
INTEGRATIONS_DIR="${SANDBOX_ROOT}/integrations"
RUNS_DIR="${SANDBOX_ROOT}/runs"
STATE_DIR="${SANDBOX_ROOT}/state"
LOGS_DIR="${SANDBOX_ROOT}/logs"
CERTS_DIR="${SANDBOX_ROOT}/certs"

MITM_HOST="${DSH_MITM_HOST:-127.0.0.1}"
MITM_PORT="${DSH_MITM_PORT:-18080}"
MITM_WEB="${DSH_MITM_WEB:-0}"
MITM_WEB_PORT="${DSH_MITM_WEB_PORT:-18081}"
MITM_UPSTREAM="${DSH_MITM_UPSTREAM:-}"
MITM_UPSTREAM_INSECURE="${DSH_MITM_UPSTREAM_INSECURE:-1}"
MITM_CONFDIR="${DSH_MITM_CONFDIR:-${HOME}/.mitmproxy}"
MITM_PID_FILE="${STATE_DIR}/mitm.pid"
MITM_STATE_FILE="${STATE_DIR}/mitm.json"
RUNS_LOG_FILE="${STATE_DIR}/runs.jsonl"
AUDIT_LOG_FILE="${LOGS_DIR}/mitm-audit.jsonl"
MITM_LOG_FILE="${LOGS_DIR}/mitmdump.log"
CA_BUNDLE_FILE="${CERTS_DIR}/ca-bundle.pem"

# Sandbox runtime backend: docker (strongest: isolated RootFS + internal NetNS) | bwrap (legacy)
DSH_RUNTIME="${DSH_RUNTIME:-docker}"
DSH_DOCKER_IMAGE="${DSH_DOCKER_IMAGE:-dsh-sandbox:latest}"
DSH_DOCKER_NET="${DSH_DOCKER_NET:-dsh-sandbox-internal}"
DSH_DOCKER_BRIDGE="${DSH_DOCKER_BRIDGE:-br-dshbox}"
DSH_DOCKER_SUBNET="${DSH_DOCKER_SUBNET:-172.30.200.0/24}"
DSH_DOCKER_GATEWAY="${DSH_DOCKER_GATEWAY:-172.30.200.1}"
DSH_DOCKER_SHM_SIZE="${DSH_DOCKER_SHM_SIZE:-512m}"
TCP_FORWARDER_PY="${SCRIPT_DIR}/docker/tcp_forwarder.py"

if [[ "$DSH_RUNTIME" == "docker" && "$MITM_HOST" == "127.0.0.1" ]]; then
  MITM_HOST="$DSH_DOCKER_GATEWAY"
fi

# 4C8G default per-sandbox resource limits
DSH_MEM_MAX="${DSH_MEM_MAX:-1536M}"
DSH_CPU_QUOTA="${DSH_CPU_QUOTA:-150%}"
DSH_TASKS_MAX="${DSH_TASKS_MAX:-128}"

# Fixed sandbox port range (pinned per task_id in runs/<task_id>/port)
if [[ -z "${DSH_WEB_HOST:-}" ]]; then
  _detected_ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  if [[ -n "$_detected_ip" && "$_detected_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    DSH_WEB_HOST="$_detected_ip"
  else
    DSH_WEB_HOST="127.0.0.1"
  fi
  unset _detected_ip
fi
DSH_PORT_START="${DSH_PORT_START:-19100}"
DSH_PORT_END="${DSH_PORT_END:-19199}"
MITM_WEB_HOST="${DSH_MITM_WEB_HOST:-${DSH_WEB_HOST}}"

# Mandatory iptables proxy enforcement (fail-closed by default)
DSH_ENFORCE_IPTABLES="${DSH_ENFORCE_IPTABLES:-1}"
DSH_SANDBOX_USER="${DSH_SANDBOX_USER:-dshbox}"
DSH_IPTABLES_CHAIN="DSH_SANDBOX_OUT"

# Persist per-task sessions under runs/<task_id>/sessions (destroyed on delete)
DSH_PERSIST_TASK_SESSIONS="${DSH_PERSIST_TASK_SESSIONS:-1}"

# Common model API key env var names to populate with placeholders inside sandbox
DEFAULT_API_KEY_VARS=(
  OPENAI_API_KEY
  ANTHROPIC_API_KEY
  CLAUDE_API_KEY
  GEMINI_API_KEY
  GOOGLE_API_KEY
  GOOGLE_GENERATIVE_AI_API_KEY
  DEEPSEEK_API_KEY
  DASHSCOPE_API_KEY
  QWEN_API_KEY
  OPENROUTER_API_KEY
  GROQ_API_KEY
  MISTRAL_API_KEY
  COHERE_API_KEY
  XAI_API_KEY
  TOGETHER_API_KEY
  PERPLEXITY_API_KEY
  FIREWORKS_API_KEY
  MOONSHOT_API_KEY
  KIMI_API_KEY
  ZHIPU_API_KEY
  ZHIPUAI_API_KEY
  GLM_API_KEY
  SILICONFLOW_API_KEY
  ARK_API_KEY
  VOLCENGINE_API_KEY
  MINIMAX_API_KEY
  STEPFUN_API_KEY
  AZURE_OPENAI_API_KEY
)

ensure_sandbox_env_file() {
  if [[ -e "$SANDBOX_ENV_FILE" ]]; then
    return 0
  fi
  cat > "$SANDBOX_ENV_FILE" <<EOF
# ==============================================================================
# dsh-sandbox 统一配置文件 (~/.dsh-sandbox/sandbox.env)
# 权限固定为 600，仅宿主机读取，绝不挂载进沙箱；修改后执行 dsh-sandbox sync 生效
# ==============================================================================

# --- 1. 沙箱专用模型转发 (new-api) ---
NEW_API_BASE_URL="http://192.168.123.201:3000/v1"
SANDBOX_NEW_API_MODELS="deepseek-v4.1-flash"
# 填入真实 API Key 后执行 dsh-sandbox sync 加载进 mitmproxy 内存：
# NEW_API_API_KEY="sk-your-new-api-token"

# 是否继承宿主机 ~/.dsh 模型配置与密钥 (0=不继承, 1=继承)
DSH_INHERIT_MODELS="0"
# 沙箱内禁用的插件 ID（逗号分隔）
DSH_SANDBOX_DISABLE_PLUGINS="llm-deepseek,llm-deepseek-account"
# 同步时强制排除的密钥名（逗号分隔）
DSH_SANDBOX_EXCLUDE_KEYS="DEEPSEEK_API_KEY"

# --- 2. 沙箱 Web UI 与固化端口段 ---
DSH_WEB_HOST="${DSH_WEB_HOST}"
DSH_PORT_START="19100"
DSH_PORT_END="19199"

# --- 3. mitmproxy 正向代理、上游串联 (Caido) 与白名单 ---
DSH_MITM_HOST="127.0.0.1"
DSH_MITM_PORT="18080"
# 串联上游抓包工具（如 Caido: http://127.0.0.1:18082；留空则直连目标）
DSH_MITM_UPSTREAM="http://127.0.0.1:18082"
# 串联本机自签 CA 的抓包工具（如 Caido/Burp）时跳过上游证书校验 (1=跳过, 0=严格校验)
DSH_MITM_UPSTREAM_INSECURE="1"
# 启用 mitmweb 官方抓包面板 (使用 Caido 时可设为 0 节省内存)
DSH_MITM_WEB="0"
DSH_MITM_WEB_HOST="${DSH_WEB_HOST}"
DSH_MITM_WEB_PORT="18081"
# 可选：自定义 mitmweb 登录密码（留空则每次 sync 自动生成随机 token）
# DSH_MITM_WEB_PASSWORD="your-dashboard-password"
# 额外放行的模型域名（逗号分隔，支持 host:port 与 *.example.com）
DSH_EXTRA_ALLOWED_HOSTS=""

# --- 4. 目录与同步配置 ---
DSH_SOURCE_DIR="${HOME}/.dsh"
# 同一个沙箱任务重启/续测时是否保留该任务独立会话 (1=保留至 delete 时清理, 0=每次退出清空)
DSH_PERSIST_TASK_SESSIONS="1"
# 同步时额外跳过的目录名（逗号分隔）
DSH_EXTRA_SKIP_DIRS=""
# 可选：手动指定 dsh 可执行文件路径（留空自动优先 ~/workplace/dsh）
# DSH_BIN="${HOME}/workplace/dsh/node_modules/.bin/dsh"

# --- 5. 4C8G 单沙箱资源限额 (systemd-run) ---
DSH_MEM_MAX="1536M"
DSH_CPU_QUOTA="150%"
DSH_TASKS_MAX="128"

# --- 6. iptables 强制代理防火墙 (Fail-Closed) ---
DSH_ENFORCE_IPTABLES="1"
DSH_SANDBOX_USER="dshbox"
EOF
  chmod 600 "$SANDBOX_ENV_FILE" 2>/dev/null || true
}

ensure_dirs() {
  mkdir -p "$SANDBOX_ROOT" "$INTEGRATIONS_DIR" "$RUNS_DIR" "$STATE_DIR" "$LOGS_DIR" "$CERTS_DIR"
  chmod 700 "$STATE_DIR" "$LOGS_DIR" 2>/dev/null || true
  if [[ "$DSH_ENFORCE_IPTABLES" != "1" ]] || ! id -u "$DSH_SANDBOX_USER" >/dev/null 2>&1; then
    chmod 700 "$SANDBOX_ROOT" "$CERTS_DIR" 2>/dev/null || true
  fi
  ensure_sandbox_env_file
}

utc_now() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

log_info() {
  printf '[dsh-sandbox] %s\n' "$*" >&2
}

log_warn() {
  printf '[dsh-sandbox] WARN: %s\n' "$*" >&2
}

log_err() {
  printf '[dsh-sandbox] ERROR: %s\n' "$*" >&2
}

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    log_err "Required command not found: ${cmd}"
    return 1
  fi
}

is_mitm_running() {
  if [[ ! -f "$MITM_PID_FILE" ]]; then
    return 1
  fi
  local pid
  pid="$(cat "$MITM_PID_FILE" 2>/dev/null || true)"
  if [[ -z "$pid" || ! "$pid" =~ ^[0-9]+$ ]]; then
    return 1
  fi
  if kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  return 1
}

is_firewall_enforced() {
  if [[ "$DSH_RUNTIME" == "docker" ]]; then
    sudo -n /usr/sbin/iptables -C INPUT -i "$DSH_DOCKER_BRIDGE" -j DSH_DOCKER_IN >/dev/null 2>&1
    return $?
  fi
  id -u "$DSH_SANDBOX_USER" >/dev/null 2>&1 || return 1
  sudo -n /usr/sbin/iptables -C OUTPUT -m owner --uid-owner "$DSH_SANDBOX_USER" -j "$DSH_IPTABLES_CHAIN" >/dev/null 2>&1
}

cmd_setup_firewall() {
  ensure_dirs
  require_cmd sudo
  require_cmd setfacl

  local caller_user="${USER:-$(id -un)}"
  local fw_script="/usr/local/sbin/dsh-sandbox-firewall"
  local eph_script="/usr/local/sbin/dsh-sandbox-ephemeral"
  local fw_service="/etc/systemd/system/dsh-sandbox-firewall.service"
  local sudoers_file="/etc/sudoers.d/dsh-sandbox"

  log_info "Configuring mandatory iptables proxy hardening for sandbox user '${DSH_SANDBOX_USER}' (proxy ${MITM_HOST}:${MITM_PORT})..."

  # 1. Create dedicated low-privilege sandbox user if missing (locked password, /bin/bash for internal PTY)
  if ! id -u "$DSH_SANDBOX_USER" >/dev/null 2>&1; then
    sudo useradd --system --no-create-home --shell /bin/bash "$DSH_SANDBOX_USER"
    log_info "Created dedicated sandbox user: ${DSH_SANDBOX_USER}"
  else
    sudo usermod -s /bin/bash "$DSH_SANDBOX_USER" 2>/dev/null || true
    log_info "Dedicated sandbox user '${DSH_SANDBOX_USER}' already exists (shell=/bin/bash)."
  fi

  # 2. Install idempotent IPv4 + IPv6 firewall helper script
  sudo tee "$fw_script" >/dev/null <<EOF
#!/usr/bin/env bash
set -euo pipefail
SANDBOX_USER="${DSH_SANDBOX_USER}"
MITM_HOST="${MITM_HOST}"
MITM_PORT="${MITM_PORT}"
CHAIN="${DSH_IPTABLES_CHAIN}"

# IPv4: force ALL outbound traffic from SANDBOX_USER through MITM_HOST:MITM_PORT
/usr/sbin/iptables -N "\$CHAIN" 2>/dev/null || /usr/sbin/iptables -F "\$CHAIN"
/usr/sbin/iptables -C OUTPUT -m owner --uid-owner "\$SANDBOX_USER" -j "\$CHAIN" 2>/dev/null \
  || /usr/sbin/iptables -I OUTPUT 1 -m owner --uid-owner "\$SANDBOX_USER" -j "\$CHAIN"
/usr/sbin/iptables -A "\$CHAIN" -d "\${MITM_HOST}/32" -p tcp --dport "\$MITM_PORT" -j ACCEPT
# Block host normal dsh ego-browser bridge (53820), allow sandbox internal Chromium CDP ephemeral ports (32768-60999)
/usr/sbin/iptables -A "\$CHAIN" -d 127.0.0.1/32 -p tcp --dport 53820 -j REJECT --reject-with icmp-port-unreachable
/usr/sbin/iptables -A "\$CHAIN" -d 127.0.0.1/32 -p tcp --dport 32768:60999 -j ACCEPT
/usr/sbin/iptables -A "\$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
/usr/sbin/iptables -A "\$CHAIN" -j REJECT --reject-with icmp-port-unreachable

# IPv6: block all direct outbound traffic from SANDBOX_USER (no proxy bypass over IPv6)
if [[ -x /usr/sbin/ip6tables ]]; then
  /usr/sbin/ip6tables -N "\$CHAIN" 2>/dev/null || /usr/sbin/ip6tables -F "\$CHAIN"
  /usr/sbin/ip6tables -C OUTPUT -m owner --uid-owner "\$SANDBOX_USER" -j "\$CHAIN" 2>/dev/null \
    || /usr/sbin/ip6tables -I OUTPUT 1 -m owner --uid-owner "\$SANDBOX_USER" -j "\$CHAIN"
  /usr/sbin/ip6tables -A "\$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  /usr/sbin/ip6tables -A "\$CHAIN" -j REJECT --reject-with icmp6-port-unreachable
fi

# Docker internal bridge (${DSH_DOCKER_BRIDGE}): container -> host ONLY allowed to MITM_PORT
/usr/sbin/iptables -N DSH_DOCKER_IN 2>/dev/null || /usr/sbin/iptables -F DSH_DOCKER_IN
/usr/sbin/iptables -C INPUT -i "${DSH_DOCKER_BRIDGE}" -j DSH_DOCKER_IN 2>/dev/null \
  || /usr/sbin/iptables -I INPUT 1 -i "${DSH_DOCKER_BRIDGE}" -j DSH_DOCKER_IN
/usr/sbin/iptables -A DSH_DOCKER_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
/usr/sbin/iptables -A DSH_DOCKER_IN -p tcp --dport "\$MITM_PORT" -j ACCEPT
/usr/sbin/iptables -A DSH_DOCKER_IN -j DROP
EOF
  sudo chmod 755 "$fw_script"
  sudo "$fw_script"
  log_info "Applied IPv4 + IPv6 iptables rules (chain ${DSH_IPTABLES_CHAIN})."

  # 3. Persist firewall across reboots via systemd oneshot service
  sudo tee "$fw_service" >/dev/null <<EOF
[Unit]
Description=dsh-sandbox mandatory iptables proxy enforcement (${DSH_SANDBOX_USER})
After=network.target

[Service]
Type=oneshot
ExecStart=${fw_script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now dsh-sandbox-firewall.service >/dev/null
  log_info "Enabled reboot-persistent systemd service: dsh-sandbox-firewall.service"

  # 4. Install tightly-scoped ephemeral chown/destroy helper so dshbox owns its entire
  #    ephemeral .dsh copy with pure original modes (prevents EPERM/mode-660 on any plugin)
  sudo tee "$eph_script" >/dev/null <<EOF
#!/usr/bin/env bash
set -euo pipefail
action="\${1:-}"
target="\${2:-}"
if [[ ! "\$target" =~ ^/tmp/dsh-ephemeral-[A-Za-z0-9._-]+$ ]]; then
  echo "Refusing unsafe ephemeral path: \$target" >&2
  exit 2
fi
if [[ -L "\$target" ]]; then
  echo "Refusing symlink: \$target" >&2
  exit 2
fi
case "\$action" in
  chown)
    [[ -d "\$target" ]] || exit 2
    chown -R "${DSH_SANDBOX_USER}:${DSH_SANDBOX_USER}" "\$target"
    setfacl -R -b "\$target" 2>/dev/null || true
    ;;
  destroy)
    [[ -e "\$target" ]] && rm -rf -- "\$target"
    ;;
  *)
    echo "Usage: \$0 <chown|destroy> /tmp/dsh-ephemeral-..." >&2
    exit 2
    ;;
esac
EOF
  sudo chmod 755 "$eph_script"

  # 5. Scoped sudoers rule: allow caller to run ONLY bwrap as dshbox, check firewall, and chown/destroy ephemeral dirs
  local tmp_sudoers
  tmp_sudoers="$(mktemp)"
  cat > "$tmp_sudoers" <<EOF
# Managed by dsh-sandbox setup-firewall
${caller_user} ALL=(${DSH_SANDBOX_USER}) NOPASSWD: /usr/bin/bwrap
${caller_user} ALL=(root) NOPASSWD: /usr/sbin/iptables -C OUTPUT -m owner --uid-owner ${DSH_SANDBOX_USER} -j ${DSH_IPTABLES_CHAIN}
${caller_user} ALL=(root) NOPASSWD: /usr/sbin/iptables -C INPUT -i ${DSH_DOCKER_BRIDGE} -j DSH_DOCKER_IN
${caller_user} ALL=(root) NOPASSWD: ${eph_script} chown /tmp/dsh-ephemeral-*
${caller_user} ALL=(root) NOPASSWD: ${eph_script} destroy /tmp/dsh-ephemeral-*
EOF
  sudo install -m 440 -o root -g root "$tmp_sudoers" "$sudoers_file"
  rm -f "$tmp_sudoers"
  sudo visudo -cf "$sudoers_file" >/dev/null
  log_info "Installed scoped sudoers rule at ${sudoers_file}."

  # 6. Grant minimal traverse/read-only ACLs so dshbox can run dsh WITHOUT exposing ~/.ssh or ~/.dsh secrets
  setfacl -m "u:${DSH_SANDBOX_USER}:--x" "$HOME"
  setfacl -m "u:${DSH_SANDBOX_USER}:--x" "$SANDBOX_ROOT"
  setfacl -m "u:${DSH_SANDBOX_USER}:rx" "$CERTS_DIR" "$RUNS_DIR"
  [[ -r "$CA_BUNDLE_FILE" ]] && setfacl -m "u:${DSH_SANDBOX_USER}:r" "$CA_BUNDLE_FILE"

  # Read-only runtime binaries/libs under ~/.local
  if [[ -d "${HOME}/.local" ]]; then
    setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${HOME}/.local"
    [[ -d "${HOME}/.local/bin" ]] && setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${HOME}/.local/bin"
    [[ -d "${HOME}/.local/lib" ]] && setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${HOME}/.local/lib"
    [[ -d "${HOME}/.local/lib/node_modules" ]] && setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${HOME}/.local/lib/node_modules"
    # Never expose host ego-lite-linux browser profile to dshbox
    if [[ -d "${HOME}/.local/share/ego-lite-linux" ]]; then
      setfacl -R -x "u:${DSH_SANDBOX_USER}" "${HOME}/.local/share/ego-lite-linux" 2>/dev/null || true
    fi
  fi

  # Read-only access to patched dsh installation in ~/workplace/dsh (if present)
  if [[ -d "${HOME}/workplace/dsh" ]]; then
    setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${HOME}/workplace"
    setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${HOME}/workplace/dsh"
  fi

  # Auto-detected node runtime prefix (e.g. ~/.hermes/node) — traverse parent only, read-only on node dir
  if command -v node >/dev/null 2>&1; then
    local node_real node_bin node_prefix node_parent
    node_real="$(readlink -f "$(command -v node)" 2>/dev/null || true)"
    node_bin="$(dirname "$node_real")"
    node_prefix="$(dirname "$node_bin")"
    if [[ "$node_prefix" == "${HOME}/"* && "$node_prefix" != "${HOME}/.local" ]]; then
      node_parent="$(dirname "$node_prefix")"
      while [[ "$node_parent" != "$HOME" && "$node_parent" != "/" ]]; do
        setfacl -m "u:${DSH_SANDBOX_USER}:--x" "$node_parent" 2>/dev/null || true
        node_parent="$(dirname "$node_parent")"
      done
      setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "$node_prefix" 2>/dev/null || true
    fi
  fi

  # Traverse-only on ~/.dsh path to heavy immutable read-only overlays (NEVER grants read on ~/.dsh/.credentials.yaml)
  if [[ -d "$DSH_SOURCE_DIR" ]]; then
    setfacl -m "u:${DSH_SANDBOX_USER}:--x" "$DSH_SOURCE_DIR"
    [[ -d "${DSH_SOURCE_DIR}/profiles" ]] && setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${DSH_SOURCE_DIR}/profiles"
    [[ -d "${DSH_SOURCE_DIR}/profiles/web" ]] && setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${DSH_SOURCE_DIR}/profiles/web"
    [[ -d "${DSH_SOURCE_DIR}/profiles/web/node_modules" ]] && setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${DSH_SOURCE_DIR}/profiles/web/node_modules"
    [[ -d "${DSH_SOURCE_DIR}/electron" ]] && setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${DSH_SOURCE_DIR}/electron"
  fi

  log_info "Firewall hardening complete! Sandbox user '${DSH_SANDBOX_USER}' can ONLY connect outbound to ${MITM_HOST}:${MITM_PORT}."
}

build_ca_bundle() {
  ensure_dirs
  local mitm_ca="${MITM_CONFDIR}/mitmproxy-ca-cert.pem"
  local sys_ca=""
  for candidate in \
    /etc/ssl/certs/ca-certificates.crt \
    /etc/pki/tls/certs/ca-bundle.crt \
    /etc/ssl/cert.pem; do
    if [[ -r "$candidate" ]]; then
      sys_ca="$candidate"
      break
    fi
  done

  if [[ ! -r "$mitm_ca" ]]; then
    log_warn "mitmproxy CA not found at ${mitm_ca} yet; waiting up to 5s..."
    local i
    for ((i = 0; i < 25; i++)); do
      [[ -r "$mitm_ca" ]] && break
      sleep 0.2
    done
  fi

  if [[ ! -r "$mitm_ca" ]]; then
    log_err "mitmproxy CA cert missing at ${mitm_ca}. Check ${MITM_LOG_FILE}."
    return 1
  fi

  local tmp_bundle="${CA_BUNDLE_FILE}.tmp.$$"
  : > "$tmp_bundle"
  if [[ -n "$sys_ca" ]]; then
    cat "$sys_ca" >> "$tmp_bundle"
    printf '\n' >> "$tmp_bundle"
  fi
  cat "$mitm_ca" >> "$tmp_bundle"
  chmod 644 "$tmp_bundle"
  mv -f "$tmp_bundle" "$CA_BUNDLE_FILE"
}

write_mitm_state() {
  local status="$1"
  local pid="$2"
  local synced_at="$3"
  local allowed_hosts_count="$4"
  local keys_count="$5"
  local host_keys_count="$6"
  local env_key_names_json="${7:-[]}"
  local ro_overlay_dirs_json="${8:-[]}"

  python3 - "$MITM_STATE_FILE" "$status" "$pid" "$MITM_HOST" "$MITM_PORT" "$synced_at" \
    "$allowed_hosts_count" "$keys_count" "$host_keys_count" "$CA_BUNDLE_FILE" \
    "$env_key_names_json" "$ro_overlay_dirs_json" <<'PYEOF'
import json, sys
from pathlib import Path

state_file = Path(sys.argv[1])
state_file.parent.mkdir(parents=True, exist_ok=True)
data = {
    "status": sys.argv[2],
    "pid": int(sys.argv[3]) if sys.argv[3].isdigit() else None,
    "host": sys.argv[4],
    "port": int(sys.argv[5]),
    "synced_at": sys.argv[6],
    "allowed_hosts_count": int(sys.argv[7]),
    "keys_count": int(sys.argv[8]),
    "host_keys_count": int(sys.argv[9]),
    "ca_bundle": sys.argv[10],
    "env_key_names": json.loads(sys.argv[11]),
    "ro_overlay_dirs": json.loads(sys.argv[12]),
}
tmp = state_file.with_suffix(".json.tmp")
tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
tmp.replace(state_file)
PYEOF
}

append_run_record() {
  local action="$1"
  local task_id="$2"
  local pid="$3"
  local workspace="$4"
  local ephemeral_dir="$5"
  local systemd_scoped="$6"
  local exit_code="$7"
  local port="${8:-}"

  python3 - "$RUNS_LOG_FILE" "$(utc_now)" "$action" "$task_id" "$pid" \
    "$workspace" "$ephemeral_dir" "$systemd_scoped" "$DSH_MEM_MAX" "$DSH_CPU_QUOTA" "$DSH_TASKS_MAX" "$exit_code" "$port" <<'PYEOF'
import json, sys
from pathlib import Path

log_file = Path(sys.argv[1])
log_file.parent.mkdir(parents=True, exist_ok=True)
rec = {
    "ts": sys.argv[2],
    "action": sys.argv[3],
    "task_id": sys.argv[4],
    "pid": int(sys.argv[5]) if sys.argv[5].isdigit() else None,
    "port": int(sys.argv[13]) if sys.argv[13].isdigit() else None,
    "workspace": sys.argv[6],
    "ephemeral_dir": sys.argv[7],
    "systemd_scoped": sys.argv[8] == "true",
    "limits": {
        "memory_max": sys.argv[9],
        "cpu_quota": sys.argv[10],
        "tasks_max": sys.argv[11],
    },
    "exit_code": int(sys.argv[12]) if sys.argv[12].lstrip("-").isdigit() else None,
}
with log_file.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
PYEOF
}

allocate_or_get_task_port() {
  local task_id="$1"
  local requested_port="${2:-}"
  python3 - "$RUNS_DIR" "$task_id" "$DSH_WEB_HOST" "$DSH_PORT_START" "$DSH_PORT_END" "$requested_port" <<'PYEOF'
import socket, sys
from pathlib import Path

runs_dir = Path(sys.argv[1])
task_id = sys.argv[2]
bind_host = sys.argv[3]
port_start = int(sys.argv[4])
port_end = int(sys.argv[5])
requested = sys.argv[6].strip()

port_file = runs_dir / task_id / "port"
port_file.parent.mkdir(parents=True, exist_ok=True)

def is_port_free(port: int) -> bool:
    for host in {bind_host, "127.0.0.1"}:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            return False
        finally:
            s.close()
    return True

# Collect ports already pinned to OTHER tasks
reserved_by_others: dict[int, str] = {}
if runs_dir.exists():
    for d in runs_dir.iterdir():
        if not d.is_dir() or d.name == task_id:
            continue
        pf = d / "port"
        if pf.is_file():
            raw = pf.read_text(encoding="utf-8").strip()
            if raw.isdigit():
                reserved_by_others[int(raw)] = d.name

if requested:
    if not requested.isdigit():
        print(f"Invalid port: {requested}", file=sys.stderr)
        sys.exit(2)
    p = int(requested)
    if not (1024 <= p <= 65535):
        print(f"Port out of range (1024-65535): {p}", file=sys.stderr)
        sys.exit(2)
    if p in reserved_by_others:
        print(f"Port {p} is already pinned to task '{reserved_by_others[p]}'", file=sys.stderr)
        sys.exit(2)
    if not is_port_free(p):
        print(f"Port {p} is currently in use on {bind_host}", file=sys.stderr)
        sys.exit(2)
    port_file.write_text(f"{p}\n", encoding="utf-8")
    print(p)
    sys.exit(0)

# Reuse previously pinned port for this task_id
if port_file.is_file():
    raw = port_file.read_text(encoding="utf-8").strip()
    if raw.isdigit():
        p = int(raw)
        if not is_port_free(p):
            print(f"Pinned port {p} for task '{task_id}' is currently in use on {bind_host}. Stop the running instance or pass --port <port>.", file=sys.stderr)
            sys.exit(3)
        print(p)
        sys.exit(0)

# Allocate lowest unused & unreserved port in [port_start, port_end]
for p in range(port_start, port_end + 1):
    if p in reserved_by_others:
        continue
    if is_port_free(p):
        port_file.write_text(f"{p}\n", encoding="utf-8")
        print(p)
        sys.exit(0)

print(f"No free port available in fixed range {port_start}-{port_end}", file=sys.stderr)
sys.exit(4)
PYEOF
}

cmd_stop_mitm() {
  ensure_dirs
  if is_mitm_running; then
    local pid
    pid="$(cat "$MITM_PID_FILE")"
    log_info "Stopping mitmdump (PID ${pid}) and clearing in-memory keys..."
    kill -TERM "$pid" 2>/dev/null || true
    local i
    for ((i = 0; i < 20; i++)); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    log_info "mitmdump stopped."
  else
    log_info "mitmdump is not running."
  fi

  rm -f "$MITM_PID_FILE" "${STATE_DIR}/mitm-web-url"
  write_mitm_state "stopped" "" "$(utc_now)" "0" "0" "0" "[]"
}

ensure_docker_network() {
  require_cmd docker
  local need_create=0
  if ! docker network inspect "$DSH_DOCKER_NET" >/dev/null 2>&1; then
    need_create=1
  else
    local is_int icc br
    is_int="$(docker network inspect -f '{{.Internal}}' "$DSH_DOCKER_NET" 2>/dev/null || true)"
    icc="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.enable_icc"}}' "$DSH_DOCKER_NET" 2>/dev/null || true)"
    br="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$DSH_DOCKER_NET" 2>/dev/null || true)"
    if [[ "$is_int" != "true" || "$icc" != "false" || "$br" != "$DSH_DOCKER_BRIDGE" ]]; then
      docker network rm "$DSH_DOCKER_NET" >/dev/null 2>&1 || true
      need_create=1
    fi
  fi
  if [[ "$need_create" -eq 1 ]]; then
    log_info "Creating isolated internal Docker network '${DSH_DOCKER_NET}' (${DSH_DOCKER_BRIDGE}, ${DSH_DOCKER_SUBNET}, --internal, icc=false)..."
    docker network create \
      --internal \
      --subnet "$DSH_DOCKER_SUBNET" \
      --gateway "$DSH_DOCKER_GATEWAY" \
      -o "com.docker.network.bridge.name=${DSH_DOCKER_BRIDGE}" \
      -o "com.docker.network.bridge.enable_icc=false" \
      "$DSH_DOCKER_NET" >/dev/null
  fi
}

cmd_build() {
  require_cmd docker
  local -a build_args=()
  if [[ -n "${HTTP_PROXY:-}" ]]; then
    build_args+=(--build-arg "HTTP_PROXY=${HTTP_PROXY}")
  fi
  if [[ -n "${HTTPS_PROXY:-}" ]]; then
    build_args+=(--build-arg "HTTPS_PROXY=${HTTPS_PROXY}")
  fi
  log_info "Building Docker image '${DSH_DOCKER_IMAGE}' from ${SCRIPT_DIR}..."
  DOCKER_BUILDKIT=0 docker build "${build_args[@]}" -t "$DSH_DOCKER_IMAGE" "$SCRIPT_DIR"
  log_info "Docker image '${DSH_DOCKER_IMAGE}' built successfully."
}

cmd_sync() {
  ensure_dirs
  require_cmd python3
  require_cmd mitmdump

  if [[ "$DSH_RUNTIME" == "docker" ]]; then
    ensure_docker_network
  fi

  log_info "Read-only syncing ${DSH_SOURCE_DIR} -> ${BASE_DSH_DIR} (source will NEVER be modified)..."
  local secrets_json
  secrets_json="$(python3 "$SANITIZE_PY" --source "$DSH_SOURCE_DIR" --dest "$BASE_DSH_DIR")"

  # Extract ONLY non-secret summary metadata via stdin (never argv or disk)
  local meta_lines
  meta_lines="$(printf '%s' "$secrets_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
st = d.get("stats", {})
print(st.get("allowed_hosts_count", 0))
print(st.get("all_keys_count", 0))
print(st.get("host_keys_count", 0))
print(st.get("files_sanitized", 0))
print(st.get("replacements", 0))
print(json.dumps(d.get("env_key_names", [])))
print(json.dumps(d.get("ro_overlay_dirs", [])))
')"

  local allowed_hosts_count keys_count host_keys_count files_sanitized replacements env_key_names_json ro_overlay_dirs_json
  {
    read -r allowed_hosts_count
    read -r keys_count
    read -r host_keys_count
    read -r files_sanitized
    read -r replacements
    read -r env_key_names_json
    read -r ro_overlay_dirs_json
  } <<< "$meta_lines"

  log_info "Sanitized ${files_sanitized} file(s), replaced ${replacements} secret(s), collected ${keys_count} unique key(s) across ${allowed_hosts_count} whitelisted host(s)."

  # Stop previous mitmdump before starting fresh instance with updated keys
  if is_mitm_running; then
    cmd_stop_mitm
  fi

  mkdir -p "$MITM_CONFDIR"
  local mitm_bin="mitmdump"
  local -a mitm_extra_args=()
  if [[ -n "$MITM_UPSTREAM" ]]; then
    mitm_extra_args+=(--mode "upstream:${MITM_UPSTREAM}")
    if [[ "$MITM_UPSTREAM_INSECURE" == "1" ]]; then
      mitm_extra_args+=(--ssl-insecure)
    fi
  fi
  if [[ "$MITM_WEB" == "1" ]] && command -v mitmweb >/dev/null 2>&1; then
    mitm_bin="mitmweb"
    mitm_extra_args+=(
      --web-host "$MITM_WEB_HOST"
      --web-port "$MITM_WEB_PORT"
      --no-web-open-browser
    )
    local web_pw=""
    if [[ -r "$SANDBOX_ENV_FILE" ]]; then
      web_pw="$(python3 -c '
import re, sys
from pathlib import Path
for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    m = re.match(r"^\s*(?:export\s+)?DSH_MITM_WEB_PASSWORD\s*=\s*[\x27\"]?(.+?)[\x27\"]?\s*(?:#.*)?$", line)
    if m:
        print(m.group(1).strip())
        break
' "$SANDBOX_ENV_FILE" 2>/dev/null || true)"
    fi
    if [[ -n "$web_pw" ]]; then
      mitm_extra_args+=(--set "web_password=${web_pw}")
    fi
    unset web_pw
    log_info "Starting mitmweb on ${MITM_HOST}:${MITM_PORT} (Dashboard: http://${MITM_WEB_HOST}:${MITM_WEB_PORT}${MITM_UPSTREAM:+, upstream=${MITM_UPSTREAM}}) with in-memory pipe key injection..."
  else
    log_info "Starting mitmdump on ${MITM_HOST}:${MITM_PORT}${MITM_UPSTREAM:+ (upstream=${MITM_UPSTREAM})} with in-memory pipe key injection..."
  fi

  local log_offset=0
  if [[ -f "$MITM_LOG_FILE" ]]; then
    log_offset="$(wc -c < "$MITM_LOG_FILE" 2>/dev/null || printf '0')"
  fi

  # Pass secrets_json exclusively via an anonymous kernel pipe on FD 3 (never hits disk or /proc/environ)
  (
    printf '%s' "$secrets_json"
  ) | (
    exec 3<&0 </dev/null
    PYTHONUNBUFFERED=1 \
    DSH_MITM_SECRETS_FD=3 \
    DSH_MITM_AUDIT_LOG="$AUDIT_LOG_FILE" \
      nohup "$mitm_bin" \
        --listen-host "$MITM_HOST" \
        --listen-port "$MITM_PORT" \
        --set block_global=true \
        --set confdir="$MITM_CONFDIR" \
        --set flow_detail=0 \
        "${mitm_extra_args[@]}" \
        -s "$INJECT_PY" \
        >> "$MITM_LOG_FILE" 2>&1 &
    echo "$!" > "$MITM_PID_FILE"
  )

  # Scrub secret payload from shell memory immediately
  unset secrets_json

  # Wait briefly for mitmproxy to bind port
  local i ready=0
  for ((i = 0; i < 30; i++)); do
    if ! is_mitm_running; then
      log_err "${mitm_bin} exited unexpectedly. Tail of ${MITM_LOG_FILE}:"
      tail -n 20 "$MITM_LOG_FILE" >&2 || true
      return 1
    fi
    if python3 -c "import socket, sys; s=socket.socket(); s.settimeout(0.2); s.connect((sys.argv[1], int(sys.argv[2]))); s.close()" "$MITM_HOST" "$MITM_PORT" 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.2
  done

  if [[ "$ready" -ne 1 ]]; then
    log_warn "${mitm_bin} is running (PID $(cat "$MITM_PID_FILE")), but port ${MITM_PORT} did not respond within 6s."
  fi

  # Capture mitmweb dashboard URL (with auto-generated token if no custom password)
  local web_url_file="${STATE_DIR}/mitm-web-url"
  rm -f "$web_url_file"
  if [[ "$mitm_bin" == "mitmweb" ]]; then
    sleep 0.4
    local web_url=""
    web_url="$(python3 - "$MITM_LOG_FILE" "$log_offset" "$MITM_WEB_HOST" "$MITM_WEB_PORT" <<'PYEOF'
import re, sys
from pathlib import Path
log_p = Path(sys.argv[1])
offset = int(sys.argv[2])
host = sys.argv[3]
port = sys.argv[4]
text = ""
if log_p.is_file():
    with log_p.open("rb") as fh:
        fh.seek(offset)
        text = fh.read().decode("utf-8", errors="ignore")
matches = re.findall(r"Web server listening at (https?://[^\s]+)", text)
if matches:
    print(matches[-1])
else:
    print(f"http://{host}:{port}/")
PYEOF
)"
    if [[ -n "$web_url" ]]; then
      (umask 077; printf '%s\n' "$web_url" > "$web_url_file")
      log_info "mitmweb Dashboard: ${web_url}"
    fi
  fi

  build_ca_bundle

  # Refresh read-only ACL on ~/workplace/dsh so dshbox can read newly patched/upgraded files
  if [[ "$DSH_ENFORCE_IPTABLES" == "1" ]] && id -u "$DSH_SANDBOX_USER" >/dev/null 2>&1; then
    if [[ -d "${HOME}/workplace/dsh" ]]; then
      setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${HOME}/workplace/dsh" 2>/dev/null || true
    fi
  fi

  local mitm_pid
  mitm_pid="$(cat "$MITM_PID_FILE")"
  write_mitm_state "running" "$mitm_pid" "$(utc_now)" \
    "$allowed_hosts_count" "$keys_count" "$host_keys_count" "$env_key_names_json" "$ro_overlay_dirs_json"

  log_info "mitmdump ready (PID ${mitm_pid}) on http://${MITM_HOST}:${MITM_PORT}"
}

validate_task_id() {
  local tid="$1"
  if [[ ! "$tid" =~ ^[A-Za-z0-9._-]+$ ]]; then
    log_err "Invalid task_id '${tid}'. Allowed characters: A-Z a-z 0-9 . _ -"
    return 1
  fi
}

is_task_running() {
  local task_id="$1"
  local unit_safe
  unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"
  if command -v docker >/dev/null 2>&1; then
    if [[ -n "$(docker ps -q -f "name=^/dsh-sandbox-${unit_safe}$" 2>/dev/null || true)" ]]; then
      return 0
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl --user is-active --quiet "dsh-sandbox-${unit_safe}.service" 2>/dev/null; then
      return 0
    fi
  fi
  local pid_file="${RUNS_DIR}/${task_id}/sandbox.pid"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

cmd_stop() {
  ensure_dirs
  local task_id="${1:-}"
  if [[ -z "$task_id" ]]; then
    log_err "Usage: dsh-sandbox stop <task_id>"
    return 1
  fi
  validate_task_id "$task_id"

  local unit_safe
  unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"
  local stopped=0

  if command -v systemctl >/dev/null 2>&1; then
    if systemctl --user is-active --quiet "dsh-sandbox-${unit_safe}.service" 2>/dev/null; then
      systemctl --user stop "dsh-sandbox-${unit_safe}.service" 2>/dev/null || true
      stopped=1
    fi
    systemctl --user stop "dsh-sandbox-${unit_safe}-*.scope" 2>/dev/null || true
  fi

  local pid_file="${RUNS_DIR}/${task_id}/sandbox.pid"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      local i
      for ((i = 0; i < 20; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
      stopped=1
    fi
    rm -f "$pid_file"
  fi

  if command -v docker >/dev/null 2>&1; then
    if [[ -n "$(docker ps -aq -f "name=^/dsh-sandbox-${unit_safe}$" 2>/dev/null || true)" ]]; then
      docker rm -f "dsh-sandbox-${unit_safe}" >/dev/null 2>&1 || true
      stopped=1
    fi
  fi

  rm -f "${RUNS_DIR}/${task_id}/auth-url" 2>/dev/null || true
  if [[ "$stopped" -eq 1 ]]; then
    log_info "Stopped sandbox '${task_id}' (workspace, sessions & pinned port preserved)."
  else
    log_info "Sandbox '${task_id}' is not running."
  fi
}

cmd_restart() {
  ensure_dirs
  local task_id="${1:-}"
  if [[ -z "$task_id" ]]; then
    log_err "Usage: dsh-sandbox restart <task_id>"
    return 1
  fi
  validate_task_id "$task_id"
  cmd_stop "$task_id" || true
  cmd_start "$task_id"
}

cmd_logs() {
  ensure_dirs
  local task_id="${1:-}"
  local lines="${2:-50}"
  if [[ -z "$task_id" ]]; then
    log_err "Usage: dsh-sandbox logs <task_id> [lines]"
    return 1
  fi
  validate_task_id "$task_id"
  local log_file="${RUNS_DIR}/${task_id}/sandbox.log"
  if [[ -r "$log_file" ]]; then
    tail -n "$lines" "$log_file"
  else
    log_info "No log file found for '${task_id}' at ${log_file}."
  fi
}

run_docker_sandbox() {
  local task_id="$1"
  local task_port="$2"
  local workspace_dir="$3"
  shift 3
  local -a extra_cmd=("$@")

  ensure_docker_network

  local unit_safe
  unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"
  local cname="dsh-sandbox-${unit_safe}"
  local task_sessions_dir="${RUNS_DIR}/${task_id}/sessions"
  local task_home_dir="${RUNS_DIR}/${task_id}/home"
  mkdir -p "$workspace_dir" "$INTEGRATIONS_DIR"
  if [[ "$DSH_PERSIST_TASK_SESSIONS" == "1" ]]; then
    mkdir -p "$task_sessions_dir" "$task_home_dir" "${task_home_dir}/.dsh/sessions" "${task_home_dir}/.dsh/integrations"
  fi

  # Ephemeral config dir holding ONLY sanitized cordis.patch.yml (with task_id placeholder) & optional skills
  EPHEMERAL_DSH="$(mktemp -d "/tmp/dsh-docker-cfg-${task_id}-XXXXXX")"
  chmod 755 "$EPHEMERAL_DSH"
  mkdir -p "${EPHEMERAL_DSH}/profiles/web"
  if [[ -f "${BASE_DSH_DIR}/profiles/web/cordis.patch.yml" ]]; then
    cp "${BASE_DSH_DIR}/profiles/web/cordis.patch.yml" "${EPHEMERAL_DSH}/profiles/web/cordis.patch.yml"
  fi
  if [[ -d "${BASE_DSH_DIR}/skills" ]]; then
    cp -a "${BASE_DSH_DIR}/skills" "${EPHEMERAL_DSH}/skills" 2>/dev/null || true
  fi
  python3 "$SANITIZE_PY" --apply-task-id "$EPHEMERAL_DSH" "$task_id" >/dev/null 2>&1 || true

  CLEANED_UP=0
  ACTIVE_TASK_ID="$task_id"
  ACTIVE_TASK_PORT="$task_port"
  ACTIVE_WORKSPACE_DIR="$workspace_dir"
  ACTIVE_AUTH_URL_FILE="${RUNS_DIR}/${task_id}/auth-url"
  ACTIVE_PID_FILE="${RUNS_DIR}/${task_id}/sandbox.pid"
  ACTIVE_DOCKER_NAME="$cname"
  ACTIVE_FWD_PID=""
  rm -f "$ACTIVE_AUTH_URL_FILE" 2>/dev/null || true
  printf '%s\n' "$$" > "$ACTIVE_PID_FILE"

  cleanup_docker_sandbox() {
    local rc=$?
    if [[ "${CLEANED_UP:-0}" -eq 0 ]]; then
      CLEANED_UP=1
      if [[ -n "${ACTIVE_FWD_PID:-}" ]]; then
        kill "$ACTIVE_FWD_PID" 2>/dev/null || true
      fi
      if [[ -n "${ACTIVE_DOCKER_NAME:-}" ]]; then
        docker rm -f "$ACTIVE_DOCKER_NAME" >/dev/null 2>&1 || true
      fi
      if [[ -n "${EPHEMERAL_DSH:-}" && -e "$EPHEMERAL_DSH" ]]; then
        rm -rf "$EPHEMERAL_DSH" 2>/dev/null || true
      fi
      rm -f "${ACTIVE_AUTH_URL_FILE:-}" "${ACTIVE_PID_FILE:-}" 2>/dev/null || true
      append_run_record "stop" "${ACTIVE_TASK_ID:-unknown}" "$$" "${ACTIVE_WORKSPACE_DIR:-}" "docker:${ACTIVE_DOCKER_NAME:-}" "true" "$rc" "${ACTIVE_TASK_PORT:-}" || true
      log_info "Docker sandbox '${ACTIVE_TASK_ID:-unknown}' (port=${ACTIVE_TASK_PORT:-?}) exited (code=${rc}). Workspace preserved at: ${ACTIVE_WORKSPACE_DIR:-}"
    fi
  }
  trap cleanup_docker_sandbox EXIT INT TERM HUP

  # Convert DSH_MEM_MAX (e.g. 1536M -> 1536m) & DSH_CPU_QUOTA (e.g. 150% -> 1.5)
  local docker_mem docker_cpus
  docker_mem="$(printf '%s' "$DSH_MEM_MAX" | tr '[:upper:]' '[:lower:]')"
  docker_cpus="$(python3 -c 'import sys; s=sys.argv[1].rstrip("%"); print(f"{max(0.25, float(s)/100.0):.2f}")' "$DSH_CPU_QUOTA" 2>/dev/null || printf '1.5')"

  local placeholder="sk-sandbox-${task_id}"
  local proxy_url="http://${MITM_HOST}:${MITM_PORT}"
  local ca_in_sandbox="/etc/ssl/certs/ca-certificates.crt"

  docker rm -f "$cname" >/dev/null 2>&1 || true

  local -a docker_args=(
    --rm
    --name "$cname"
    --hostname "sandbox-${unit_safe}"
    --network "$DSH_DOCKER_NET"
    --cap-drop=ALL
    --security-opt no-new-privileges:true
    --memory "$docker_mem"
    --cpus "$docker_cpus"
    --pids-limit 256
    --shm-size "$DSH_DOCKER_SHM_SIZE"
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g
    -v "${CA_BUNDLE_FILE}:${ca_in_sandbox}:ro"
    -v "${EPHEMERAL_DSH}:/etc/dsh-sandbox/base-config:ro"
    -v "${workspace_dir}:/workspace:rw"
  )

  if [[ "$DSH_PERSIST_TASK_SESSIONS" == "1" ]]; then
    docker_args+=(
      -v "${task_home_dir}:/home/node:rw"
      -v "${task_sessions_dir}:/home/node/.dsh/sessions:rw"
    )
  fi
  docker_args+=(
    -v "${INTEGRATIONS_DIR}:/home/node/.dsh/integrations:rw"
    -e "DSH_IN_SANDBOX=1"
    -e "DSH_SANDBOX_TASK_ID=${task_id}"
    -e "DSH_SANDBOX_HOST=${DSH_WEB_HOST}"
    -e "DSH_SANDBOX_PORT=${task_port}"
    -e "HTTP_PROXY=${proxy_url}"
    -e "HTTPS_PROXY=${proxy_url}"
    -e "ALL_PROXY=${proxy_url}"
    -e "http_proxy=${proxy_url}"
    -e "https_proxy=${proxy_url}"
    -e "all_proxy=${proxy_url}"
    -e "NO_PROXY=localhost,127.0.0.1"
    -e "no_proxy=localhost,127.0.0.1"
    -e "SSL_CERT_FILE=${ca_in_sandbox}"
    -e "REQUESTS_CA_BUNDLE=${ca_in_sandbox}"
    -e "NODE_EXTRA_CA_CERTS=${ca_in_sandbox}"
    -e "CURL_CA_BUNDLE=${ca_in_sandbox}"
    -e "GIT_SSL_CAINFO=${ca_in_sandbox}"
  )

  if [[ -r "${MITM_CONFDIR}/mitmproxy-ca-cert.pem" ]]; then
    docker_args+=(-v "${MITM_CONFDIR}/mitmproxy-ca-cert.pem:/etc/dsh-sandbox/mitm-ca.pem:ro")
  fi

  # Inject placeholder API keys (same whitelist/exclusion logic as bwrap mode)
  local -A api_key_var_set=()
  local v
  for v in "${DEFAULT_API_KEY_VARS[@]}"; do
    api_key_var_set["$v"]=1
  done
  if [[ -r "$MITM_STATE_FILE" ]]; then
    while IFS= read -r v; do
      [[ -n "$v" ]] && api_key_var_set["$v"]=1
    done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d.get("env_key_names", [])))' "$MITM_STATE_FILE" 2>/dev/null || true)
  fi
  local excluded_keys_csv=",${DSH_SANDBOX_EXCLUDE_KEYS:-DEEPSEEK_API_KEY},"
  for v in "${!api_key_var_set[@]}"; do
    if [[ "$excluded_keys_csv" == *",${v},"* ]]; then
      continue
    fi
    docker_args+=(-e "${v}=${placeholder}")
  done

  log_info "Runtime:   Docker (${DSH_DOCKER_IMAGE}, --internal ${DSH_DOCKER_BRIDGE}, icc=false, cap-drop=ALL)"
  log_info "Web UI:    http://${DSH_WEB_HOST}:${task_port} (pinned in runs/${task_id}/port; pool ${DSH_PORT_START}-${DSH_PORT_END})"
  log_info "Workspace: ${workspace_dir} -> /workspace"
  log_info "Proxy:     ${proxy_url} (placeholder: ${placeholder})"
  append_run_record "start" "$task_id" "$$" "$workspace_dir" "docker:${cname}" "true" "0" "$task_port"

  set +e
  if [[ ${#extra_cmd[@]} -gt 0 ]]; then
    local -a tty_flags=(-i)
    [[ -t 0 ]] && tty_flags+=(-t)
    docker run "${tty_flags[@]}" "${docker_args[@]}" "$DSH_DOCKER_IMAGE" "${extra_cmd[@]}"
    local rc=$?
  else
    # Run container detached on --internal bridge, start TCP forwarder on host, stream logs & capture auth URL
    local cid=""
    cid="$(docker run -d "${docker_args[@]}" "$DSH_DOCKER_IMAGE")"
    local rc=$?
    if [[ "$rc" -eq 0 && -n "$cid" ]]; then
      local cip=""
      cip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cname" 2>/dev/null || true)"
      if [[ -n "$cip" ]]; then
        python3 "$TCP_FORWARDER_PY" "$DSH_WEB_HOST" "$task_port" "$cip" "$task_port" &
        ACTIVE_FWD_PID="$!"
        log_info "TCP forwarder ready: ${DSH_WEB_HOST}:${task_port} -> ${cip}:${task_port} (PID ${ACTIVE_FWD_PID})"
      else
        log_warn "Could not resolve container IP for ${cname}; Web UI forwarding unavailable."
      fi
      docker logs -f "$cname" 2>&1 | \
        python3 -u -c '
import os, re, sys
from pathlib import Path

auth_file = Path(sys.argv[1])
web_host = sys.argv[2]
pat = re.compile(r"(https?://)([^/\s:]+)(:[0-9]+[^\s]*(?:\?|&)token=[A-Za-z0-9._-]+)")
try:
    for line in sys.stdin:
        sys.stdout.write(line)
        sys.stdout.flush()
        m = pat.search(line)
        if m:
            url = f"{m.group(1)}{web_host}{m.group(3)}"
            try:
                auth_file.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(auth_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(url + "\n")
            except OSError:
                pass
except (KeyboardInterrupt, BrokenPipeError):
    pass
' "$ACTIVE_AUTH_URL_FILE" "$DSH_WEB_HOST"
      rc="${PIPESTATUS[0]}"
    fi
  fi
  set -e
  (exit "$rc") || true
  cleanup_docker_sandbox
  trap - EXIT INT TERM HUP
  return "$rc"
}

cmd_start() {
  ensure_dirs
  if [[ "$DSH_RUNTIME" == "docker" ]]; then
    require_cmd docker
  else
    require_cmd bwrap
  fi
  require_cmd python3

  local task_id=""
  local requested_port="${DSH_WEB_PORT:-}"
  local foreground=0
  local is_daemon_worker=0
  local -a extra_cmd=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --fg|--foreground)
        foreground=1
        shift
        ;;
      --_daemon-worker)
        is_daemon_worker=1
        foreground=1
        shift
        ;;
      --port)
        if [[ $# -lt 2 ]]; then
          log_err "--port requires a port number"
          return 1
        fi
        requested_port="$2"
        shift 2
        ;;
      --port=*)
        requested_port="${1#*=}"
        shift
        ;;
      --)
        shift
        extra_cmd=("$@")
        foreground=1
        break
        ;;
      -*)
        log_err "Unknown option for start: $1"
        return 1
        ;;
      *)
        if [[ -z "$task_id" ]]; then
          task_id="$1"
          shift
        else
          extra_cmd=("$@")
          foreground=1
          break
        fi
        ;;
    esac
  done

  if [[ -z "$task_id" ]]; then
    task_id="task-$(date +%Y%m%d-%H%M%S)"
  fi
  validate_task_id "$task_id"

  # Auto-sync if base.dsh missing or mitmdump not running
  if [[ ! -d "$BASE_DSH_DIR" ]] || ! is_mitm_running; then
    log_info "Sandbox base or mitmproxy not ready; running sync first..."
    cmd_sync || return 1
  fi
  if [[ ! -r "$CA_BUNDLE_FILE" ]]; then
    build_ca_bundle

  # Refresh read-only ACL on ~/workplace/dsh so dshbox can read newly patched/upgraded files
  if [[ "$DSH_ENFORCE_IPTABLES" == "1" ]] && id -u "$DSH_SANDBOX_USER" >/dev/null 2>&1; then
    if [[ -d "${HOME}/workplace/dsh" ]]; then
      setfacl -R -m "u:${DSH_SANDBOX_USER}:rX" "${HOME}/workplace/dsh" 2>/dev/null || true
    fi
  fi || return 1
  fi

  local workspace_dir="${RUNS_DIR}/${task_id}/workspace"
  mkdir -p "$workspace_dir"

  # If default background dsh web mode and task is already running, show its live auth URL
  if [[ "$foreground" -eq 0 && "$is_daemon_worker" -eq 0 ]]; then
    if is_task_running "$task_id"; then
      log_info "Sandbox '${task_id}' is already running in background!"
      cmd_auth "$task_id"
      return 0
    fi
  fi

  # Fail-closed check for mandatory proxy enforcement
  local -a bwrap_exec=(/usr/bin/bwrap)
  local sandbox_user="${USER:-$(id -un)}"
  if [[ "$DSH_RUNTIME" == "docker" ]]; then
    require_cmd docker
    if ! docker image inspect "$DSH_DOCKER_IMAGE" >/dev/null 2>&1; then
      log_err "Docker image '${DSH_DOCKER_IMAGE}' not found. Run 'dsh-sandbox build' first."
      return 1
    fi
    if [[ "$DSH_ENFORCE_IPTABLES" == "1" ]] && ! is_firewall_enforced; then
      log_err "Mandatory Docker bridge firewall (DSH_DOCKER_IN on ${DSH_DOCKER_BRIDGE}) is NOT active."
      log_err "Run 'dsh-sandbox setup-firewall' once to enable kernel-enforced proxy isolation."
      return 1
    fi
  elif [[ "$DSH_ENFORCE_IPTABLES" == "1" ]]; then
    if ! is_firewall_enforced; then
      log_err "Mandatory iptables firewall (DSH_ENFORCE_IPTABLES=1) is NOT active for '${DSH_SANDBOX_USER}'."
      log_err "Run 'dsh-sandbox setup-firewall' once to enable kernel-enforced proxy isolation (or set DSH_ENFORCE_IPTABLES=0 to bypass)."
      return 1
    fi
    if ! sudo -n -u "$DSH_SANDBOX_USER" /usr/bin/bwrap --version >/dev/null 2>&1; then
      log_err "Cannot execute /usr/bin/bwrap as '${DSH_SANDBOX_USER}' via sudo -n. Run 'dsh-sandbox setup-firewall' to repair sudoers."
      return 1
    fi
    bwrap_exec=(sudo -n -u "$DSH_SANDBOX_USER" /usr/bin/bwrap)
    sandbox_user="$DSH_SANDBOX_USER"
  fi

  # Pin or reuse fixed port from [DSH_PORT_START..DSH_PORT_END] (default 19100-19199)
  local task_port=""
  if ! task_port="$(allocate_or_get_task_port "$task_id" "$requested_port")" || [[ -z "$task_port" ]]; then
    log_err "Failed to allocate port for task '${task_id}'."
    return 1
  fi

  # Background persistent daemon mode (default when launching dsh web without --fg / custom cmd)
  if [[ "$foreground" -eq 0 && "$is_daemon_worker" -eq 0 ]]; then
    local unit_safe
    unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"
    local log_file="${RUNS_DIR}/${task_id}/sandbox.log"
    local auth_file="${RUNS_DIR}/${task_id}/auth-url"
    local self_script="${SCRIPT_DIR}/dsh-sandbox.sh"
    : > "$log_file"
    rm -f "$auth_file"

    if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -- true >/dev/null 2>&1; then
      systemctl --user reset-failed "dsh-sandbox-${unit_safe}.service" 2>/dev/null || true
      systemd-run --user \
        --unit="dsh-sandbox-${unit_safe}" \
        --collect \
        --description="dsh-sandbox background daemon (${task_id}, port ${task_port})" \
        -p "MemoryMax=${DSH_MEM_MAX}" \
        -p "CPUQuota=${DSH_CPU_QUOTA}" \
        -p "TasksMax=${DSH_TASKS_MAX}" \
        -p "StandardOutput=append:${log_file}" \
        -p "StandardError=append:${log_file}" \
        -p "KillMode=control-group" \
        -E "DSH_RUNTIME=${DSH_RUNTIME}" \
        -E "DSH_WEB_HOST=${DSH_WEB_HOST}" \
        -E "DSH_ENFORCE_IPTABLES=${DSH_ENFORCE_IPTABLES}" \
        -E "DSH_MITM_PORT=${MITM_PORT}" \
        -- "$self_script" start --_daemon-worker --port "$task_port" "$task_id" >/dev/null
    else
      nohup setsid "$self_script" start --_daemon-worker --port "$task_port" "$task_id" \
        </dev/null >> "$log_file" 2>&1 &
    fi

    log_info "Starting sandbox '${task_id}' (${DSH_RUNTIME}) in background (port ${task_port}, persistent across menu/SSH exit)..."
    local i ready=0
    for ((i = 0; i < 40; i++)); do
      if [[ -s "$auth_file" ]]; then
        ready=1
        break
      fi
      sleep 0.5
    done

    if [[ "$ready" -eq 1 ]]; then
      printf '\n'
      printf '====================================================\n'
      printf '  Sandbox "%s" 已在后台常驻启动! (%s)\n' "$task_id" "$DSH_RUNTIME"
      printf '====================================================\n'
      printf '  认证访问:  %s\n' "$(cat "$auth_file")"
      printf '  工作空间:  %s -> /workspace\n' "$workspace_dir"
      if [[ "$DSH_RUNTIME" == "docker" ]]; then
        printf '  隔离模式:  Docker --internal (%s, icc=false) -> %s:%s\n' "$DSH_DOCKER_BRIDGE" "$MITM_HOST" "$MITM_PORT"
      else
        printf '  防火墙:    iptables ENFORCED (%s -> %s:%s)\n' "$DSH_SANDBOX_USER" "$MITM_HOST" "$MITM_PORT"
      fi
      printf '  查看日志:  dsh-sandbox logs %s\n' "$task_id"
      printf '  停止沙箱:  dsh-sandbox stop %s\n' "$task_id"
      printf '====================================================\n'
      return 0
    else
      log_warn "Sandbox '${task_id}' started in background, but auth URL not ready within 20s. Recent log:"
      tail -n 20 "$log_file" >&2 || true
      return 1
    fi
  fi

  if [[ "$DSH_RUNTIME" == "docker" ]]; then
    run_docker_sandbox "$task_id" "$task_port" "$workspace_dir" "${extra_cmd[@]}"
    return $?
  fi

  # Ephemeral writable .dsh copy destroyed automatically on exit
  EPHEMERAL_DSH="$(mktemp -d "/tmp/dsh-ephemeral-${task_id}-XXXXXX")"
  chmod 700 "$EPHEMERAL_DSH"

  CLEANED_UP=0
  ACTIVE_TASK_ID="$task_id"
  ACTIVE_TASK_PORT="$task_port"
  ACTIVE_WORKSPACE_DIR="$workspace_dir"
  ACTIVE_AUTH_URL_FILE="${RUNS_DIR}/${task_id}/auth-url"
  ACTIVE_PID_FILE="${RUNS_DIR}/${task_id}/sandbox.pid"
  ACTIVE_SYSTEMD_SCOPED="false"
  rm -f "$ACTIVE_AUTH_URL_FILE" 2>/dev/null || true
  printf '%s\n' "$$" > "$ACTIVE_PID_FILE"
  cleanup_ephemeral() {
    local rc=$?
    if [[ "${CLEANED_UP:-0}" -eq 0 ]]; then
      CLEANED_UP=1
      if [[ -n "${EPHEMERAL_DSH:-}" && -e "${EPHEMERAL_DSH}" ]]; then
        if [[ -x /usr/local/sbin/dsh-sandbox-ephemeral ]]; then
          sudo -n /usr/local/sbin/dsh-sandbox-ephemeral destroy "$EPHEMERAL_DSH" 2>/dev/null || rm -rf "$EPHEMERAL_DSH" 2>/dev/null || true
        else
          rm -rf "$EPHEMERAL_DSH" 2>/dev/null || true
        fi
      fi
      rm -f "${ACTIVE_AUTH_URL_FILE:-}" "${ACTIVE_PID_FILE:-}" 2>/dev/null || true
      append_run_record "stop" "${ACTIVE_TASK_ID:-unknown}" "$$" "${ACTIVE_WORKSPACE_DIR:-}" "${EPHEMERAL_DSH:-}" "${ACTIVE_SYSTEMD_SCOPED:-false}" "$rc" "${ACTIVE_TASK_PORT:-}" || true
      log_info "Task '${ACTIVE_TASK_ID:-unknown}' (port=${ACTIVE_TASK_PORT:-?}) exited (code=${rc}); ephemeral .dsh destroyed. Workspace preserved at: ${ACTIVE_WORKSPACE_DIR:-}"
    fi
  }
  trap cleanup_ephemeral EXIT INT TERM HUP

  # Clone base.dsh -> EPHEMERAL_DSH preserving permissions & symlinks
  if [[ -d "$BASE_DSH_DIR" ]]; then
    cp -a "${BASE_DSH_DIR}/." "$EPHEMERAL_DSH/" 2>/dev/null || true
  fi
  mkdir -p "${EPHEMERAL_DSH}/integrations"
  local task_sessions_dir="${RUNS_DIR}/${task_id}/sessions"
  if [[ "$DSH_PERSIST_TASK_SESSIONS" == "1" ]]; then
    mkdir -p "$task_sessions_dir" "${EPHEMERAL_DSH}/sessions"
  fi
  python3 "$SANITIZE_PY" --apply-task-id "$EPHEMERAL_DSH" "$task_id"

  # Grant per-task RW ACLs on workspace, task sessions & independent sandbox integrations, and chown EPHEMERAL_DSH to dshbox
  if [[ "$DSH_ENFORCE_IPTABLES" == "1" ]]; then
    local caller_user="${USER:-$(id -un)}"
    setfacl -m "u:${DSH_SANDBOX_USER}:--x" "${RUNS_DIR}/${task_id}"
    setfacl -m "u:${DSH_SANDBOX_USER}:rwx,d:u:${DSH_SANDBOX_USER}:rwx,d:u:${caller_user}:rwx" "$workspace_dir"
    if [[ "$DSH_PERSIST_TASK_SESSIONS" == "1" ]]; then
      setfacl -m "u:${DSH_SANDBOX_USER}:rwx,d:u:${DSH_SANDBOX_USER}:rwx,d:u:${caller_user}:rwx" "$task_sessions_dir"
    fi
    setfacl -m "u:${DSH_SANDBOX_USER}:rwx,d:u:${DSH_SANDBOX_USER}:rwx,d:u:${caller_user}:rwx" "$INTEGRATIONS_DIR"
    if [[ -x /usr/local/sbin/dsh-sandbox-ephemeral ]]; then
      sudo -n /usr/local/sbin/dsh-sandbox-ephemeral chown "$EPHEMERAL_DSH"
    else
      setfacl -R -m "u:${DSH_SANDBOX_USER}:rwX" "$EPHEMERAL_DSH"
    fi
  fi

  local placeholder="sk-sandbox-${task_id}"
  local proxy_url="http://${MITM_HOST}:${MITM_PORT}"
  local ca_in_sandbox="/etc/ssl/certs/ca-certificates.crt"

  # Build bwrap arguments
  local -a bwrap_args=(
    --unshare-all
    --share-net
    --die-with-parent
    --new-session
    --proc /proc
    --dev /dev
    --tmpfs /dev/shm
    --tmpfs /tmp
    --tmpfs /run
    --tmpfs /var/tmp
    --ro-bind /usr /usr
    --ro-bind-try /bin /bin
    --ro-bind-try /sbin /sbin
    --ro-bind-try /lib /lib
    --ro-bind-try /lib64 /lib64
    --ro-bind /etc /etc
    --ro-bind-try /opt /opt
    --ro-bind-try /usr/local /usr/local
    --ro-bind "$CA_BUNDLE_FILE" "$ca_in_sandbox"
    --tmpfs "$HOME"
  )

  # Mount common user-space toolchains read-only
  local -a user_toolchains=(
    "${HOME}/.local"
    "${HOME}/.nvm"
    "${HOME}/.pyenv"
    "${HOME}/.cargo"
    "${HOME}/.rustup"
    "${HOME}/.uv"
    "${HOME}/.npm-global"
    "${HOME}/.bun"
    "${HOME}/.go"
    "${HOME}/go"
    "${HOME}/.volta"
    "${HOME}/.asdf"
    "${HOME}/.mise"
  )
  local tc
  for tc in "${user_toolchains[@]}"; do
    bwrap_args+=(--ro-bind-try "$tc" "$tc")
  done

  # Isolate host Agent Browser profile (~/.local/share/ego-lite-linux) with a fresh writable tmpfs
  if [[ -d "${HOME}/.local/share/ego-lite-linux" ]]; then
    bwrap_args+=(--tmpfs "${HOME}/.local/share/ego-lite-linux")
  fi

  # Auto-detect patched dsh binary (prefer DSH_BIN -> ~/workplace/dsh -> PATH) & node runtime
  local dsh_bin=""
  if [[ -n "${DSH_BIN:-}" && -x "${DSH_BIN}" ]]; then
    dsh_bin="${DSH_BIN}"
  elif [[ -x "${HOME}/workplace/dsh/node_modules/.bin/dsh" ]]; then
    dsh_bin="${HOME}/workplace/dsh/node_modules/.bin/dsh"
  elif command -v dsh >/dev/null 2>&1; then
    dsh_bin="$(command -v dsh)"
  fi

  if [[ -d "${HOME}/workplace/dsh" ]]; then
    bwrap_args+=(--ro-bind-try "${HOME}/workplace/dsh" "${HOME}/workplace/dsh")
  fi

  local runtime_bin
  for runtime_bin in dsh node; do
    local bin_path=""
    if [[ "$runtime_bin" == "dsh" ]]; then
      bin_path="$dsh_bin"
    elif command -v "$runtime_bin" >/dev/null 2>&1; then
      bin_path="$(command -v "$runtime_bin")"
    fi
    if [[ -n "$bin_path" ]]; then
      local bin_real bin_dir bin_prefix
      bin_real="$(readlink -f "$bin_path" 2>/dev/null || printf '%s' "$bin_path")"
      bin_dir="$(dirname "$bin_real")"
      bin_prefix="$(dirname "$bin_dir")"
      local mount_target
      for mount_target in "$(dirname "$bin_path")" "$bin_dir" "$bin_prefix"; do
        case "$mount_target" in
          /|/usr|/usr/*|/bin|/sbin|/opt|/opt/*|/usr/local|/usr/local/*|"$HOME")
            ;;
          "${HOME}/.local"|"${HOME}/.local"/*|"${HOME}/.nvm"/*|"${HOME}/.pyenv"/*|"${HOME}/.cargo"/*|"${HOME}/.uv"/*|"${HOME}/.npm-global"/*|"${HOME}/workplace/dsh"|"${HOME}/workplace/dsh"/*)
            ;;
          *)
            # Only mount bin_prefix if it ends with a bin dir (e.g. ~/.hermes/node for .../node/bin/node)
            if [[ "$mount_target" == "$bin_prefix" && "$(basename "$bin_dir")" != "bin" ]]; then
              continue
            fi
            if [[ -d "$mount_target" ]]; then
              bwrap_args+=(--ro-bind-try "$mount_target" "$mount_target")
            fi
            ;;
        esac
      done
    fi
  done

  # Mount ephemeral writable .dsh, independent sandbox integrations, optional per-task sessions, and persistent /workspace
  bwrap_args+=(
    --bind "$EPHEMERAL_DSH" "${HOME}/.dsh"
    --bind "$INTEGRATIONS_DIR" "${HOME}/.dsh/integrations"
    --bind "$workspace_dir" /workspace
    --chdir /workspace
  )
  if [[ "$DSH_PERSIST_TASK_SESSIONS" == "1" ]]; then
    bwrap_args+=(--bind "$task_sessions_dir" "${HOME}/.dsh/sessions")
  fi

  # Overlay heavy immutable runtime dirs (e.g. profiles/web/node_modules, electron) strictly read-only
  if [[ -r "$MITM_STATE_FILE" ]]; then
    local rel_ov
    while IFS= read -r rel_ov; do
      [[ -z "$rel_ov" ]] && continue
      if [[ -d "${DSH_SOURCE_DIR}/${rel_ov}" ]]; then
        mkdir -p "${EPHEMERAL_DSH}/${rel_ov}"
        bwrap_args+=(--ro-bind "${DSH_SOURCE_DIR}/${rel_ov}" "${HOME}/.dsh/${rel_ov}")
      fi
    done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d.get("ro_overlay_dirs", [])))' "$MITM_STATE_FILE" 2>/dev/null || true)
  fi

  local ego_bridge_port=$((53821 + task_port - DSH_PORT_START))
  if (( ego_bridge_port <= 53820 || ego_bridge_port > 65000 )); then
    ego_bridge_port=53821
  fi

  # Clean environment & inject safe vars + proxy + certs + placeholder API keys
  bwrap_args+=(
    --clearenv
    --setenv HOME "$HOME"
    --setenv USER "$sandbox_user"
    --setenv LOGNAME "$sandbox_user"
    --setenv SHELL "/bin/bash"
    --setenv TERM "${TERM:-xterm-256color}"
    --setenv LANG "${LANG:-C.UTF-8}"
    --setenv PATH "${PATH:-/usr/local/bin:/usr/bin:/bin}"
    --setenv DSH_IN_SANDBOX "1"
    --setenv DSH_SANDBOX_TASK_ID "$task_id"
    --setenv DSH_SANDBOX_HOST "$DSH_WEB_HOST"
    --setenv DSH_SANDBOX_PORT "$task_port"
    --setenv EGO_LOGIN_EXTENSION_PORT "$ego_bridge_port"
    --setenv EGO_LINUX_STATE_DIR "/tmp/ego-state"
    --setenv XDG_DATA_HOME "/tmp/xdg-data"
    --setenv XDG_STATE_HOME "/tmp/xdg-state"
    --setenv XDG_CACHE_HOME "/tmp/xdg-cache"
    --setenv XDG_CONFIG_HOME "/tmp/xdg-config"
    --setenv HTTP_PROXY "$proxy_url"
    --setenv HTTPS_PROXY "$proxy_url"
    --setenv ALL_PROXY "$proxy_url"
    --setenv http_proxy "$proxy_url"
    --setenv https_proxy "$proxy_url"
    --setenv all_proxy "$proxy_url"
    --setenv NO_PROXY "localhost,127.0.0.1"
    --setenv no_proxy "localhost,127.0.0.1"
    --setenv SSL_CERT_FILE "$ca_in_sandbox"
    --setenv REQUESTS_CA_BUNDLE "$ca_in_sandbox"
    --setenv NODE_EXTRA_CA_CERTS "$ca_in_sandbox"
    --setenv CURL_CA_BUNDLE "$ca_in_sandbox"
    --setenv GIT_SSL_CAINFO "$ca_in_sandbox"
  )

  # Collect all API key env var names: defaults + discovered during sync + currently set *_API_KEY in host env
  local -A api_key_var_set=()
  local v
  for v in "${DEFAULT_API_KEY_VARS[@]}"; do
    api_key_var_set["$v"]=1
  done

  if [[ -r "$MITM_STATE_FILE" ]]; then
    while IFS= read -r v; do
      [[ -n "$v" ]] && api_key_var_set["$v"]=1
    done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d.get("env_key_names", [])))' "$MITM_STATE_FILE" 2>/dev/null || true)
  fi

  while IFS='=' read -r k _; do
    if [[ "$k" =~ ^[A-Z0-9_]*(API_KEY|APIKEY|SECRET_KEY)$ ]]; then
      api_key_var_set["$k"]=1
    elif [[ "$k" =~ ^[A-Z0-9_]*(BASE_URL|API_BASE|MODEL)$ ]]; then
      bwrap_args+=(--setenv "$k" "${!k}")
    fi
  done < <(env)

  local excluded_keys_csv=",${DSH_SANDBOX_EXCLUDE_KEYS:-DEEPSEEK_API_KEY},"
  for v in "${!api_key_var_set[@]}"; do
    if [[ "$excluded_keys_csv" == *",${v},"* ]]; then
      continue
    fi
    bwrap_args+=(--setenv "$v" "$placeholder")
  done

  # Determine entrypoint command inside sandbox
  local -a exec_cmd=()
  if [[ ${#extra_cmd[@]} -gt 0 ]]; then
    exec_cmd=("${extra_cmd[@]}")
  elif [[ -n "$dsh_bin" ]]; then
    exec_cmd=("$dsh_bin" "web" "--host" "$DSH_WEB_HOST" "--port" "$task_port" "--no-open")
  else
    log_warn "'dsh' binary not found in PATH; launching interactive /bin/bash inside sandbox."
    exec_cmd=("/bin/bash" "-i")
  fi

  # Check if systemd-run --user --scope is available for 4C8G cgroup limits (skip if already inside daemon service)
  local -a runner_prefix=()
  if [[ "$is_daemon_worker" -eq 1 ]]; then
    ACTIVE_SYSTEMD_SCOPED="true"
  elif command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -- true >/dev/null 2>&1; then
    ACTIVE_SYSTEMD_SCOPED="true"
    local unit_safe
    unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"
    runner_prefix=(
      systemd-run --user --scope
      "--unit=dsh-sandbox-${unit_safe}-$$"
      -p "MemoryMax=${DSH_MEM_MAX}"
      -p "CPUQuota=${DSH_CPU_QUOTA}"
      -p "TasksMax=${DSH_TASKS_MAX}"
      --
    )
    log_info "Launching task '${task_id}' with systemd-run limits (MemoryMax=${DSH_MEM_MAX}, CPUQuota=${DSH_CPU_QUOTA}, TasksMax=${DSH_TASKS_MAX})"
  else
    log_warn "systemd-run --user --scope unavailable; gracefully falling back to direct bwrap."
  fi

  if [[ "$DSH_ENFORCE_IPTABLES" == "1" ]]; then
    log_info "Firewall:  ENFORCED (iptables uid=${DSH_SANDBOX_USER} -> ONLY ${MITM_HOST}:${MITM_PORT})"
  else
    log_warn "Firewall:  BYPASSED (DSH_ENFORCE_IPTABLES=0)"
  fi
  log_info "Web UI:    http://${DSH_WEB_HOST}:${task_port} (pinned in runs/${task_id}/port; pool ${DSH_PORT_START}-${DSH_PORT_END})"
  log_info "Auth URL:  query anytime with: dsh-sandbox auth ${task_id}"
  log_info "Workspace: ${workspace_dir} -> /workspace"
  log_info "Proxy:     ${proxy_url} (placeholder: ${placeholder})"
  append_run_record "start" "$task_id" "$$" "$workspace_dir" "$EPHEMERAL_DSH" "$ACTIVE_SYSTEMD_SCOPED" "0" "$task_port"

  local capture_auth=0
  if [[ ${#extra_cmd[@]} -eq 0 && -n "$dsh_bin" ]]; then
    capture_auth=1
  fi

  set +e
  if [[ "$capture_auth" -eq 1 ]]; then
    # Stream dsh web output live while capturing its per-process ?token=... auth URL
    "${runner_prefix[@]}" "${bwrap_exec[@]}" "${bwrap_args[@]}" -- "${exec_cmd[@]}" 2>&1 | \
      python3 -u -c '
import os, re, sys
from pathlib import Path

auth_file = Path(sys.argv[1])
pat = re.compile(r"(https?://[^\s]+(?:\?|&)token=[A-Za-z0-9._-]+)")
try:
    for line in sys.stdin:
        sys.stdout.write(line)
        sys.stdout.flush()
        m = pat.search(line)
        if m:
            url = m.group(1)
            try:
                auth_file.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(auth_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(url + "\n")
            except OSError:
                pass
except (KeyboardInterrupt, BrokenPipeError):
    pass
' "$ACTIVE_AUTH_URL_FILE"
    local rc="${PIPESTATUS[0]}"
  else
    "${runner_prefix[@]}" "${bwrap_exec[@]}" "${bwrap_args[@]}" -- "${exec_cmd[@]}"
    local rc=$?
  fi
  set -e
  (exit "$rc") || true
  cleanup_ephemeral
  trap - EXIT INT TERM HUP
  return "$rc"
}

cmd_status() {
  ensure_dirs
  local fw_state="NOT CONFIGURED"
  if [[ "$DSH_ENFORCE_IPTABLES" != "1" ]]; then
    fw_state="BYPASSED (DSH_ENFORCE_IPTABLES=0)"
  elif is_firewall_enforced; then
    fw_state="ENFORCED (uid=${DSH_SANDBOX_USER} -> ONLY ${MITM_HOST}:${MITM_PORT})"
  fi
  python3 - "$MITM_STATE_FILE" "$MITM_PID_FILE" "$RUNS_DIR" "$RUNS_LOG_FILE" "$AUDIT_LOG_FILE" "$DSH_WEB_HOST" "$DSH_PORT_START" "$DSH_PORT_END" "$fw_state" "${MITM_UPSTREAM:-direct}" <<'PYEOF'
import json, os, socket, sys
from pathlib import Path

mitm_state_path = Path(sys.argv[1])
mitm_pid_path = Path(sys.argv[2])
runs_dir = Path(sys.argv[3])
runs_log_path = Path(sys.argv[4])
audit_log_path = Path(sys.argv[5])
web_host = sys.argv[6]
port_start = sys.argv[7]
port_end = sys.argv[8]
fw_state = sys.argv[9]
upstream_str = sys.argv[10]

def port_listening(host: str, port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.15)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()

print("=" * 64)
print("  dsh Security Testing Sandbox - Status Dashboard")
print("=" * 64)

# 1. mitmproxy status
pid = None
running = False
if mitm_pid_path.exists():
    raw_pid = mitm_pid_path.read_text(encoding="utf-8").strip()
    if raw_pid.isdigit():
        pid = int(raw_pid)
        try:
            os.kill(pid, 0)
            running = True
        except OSError:
            running = False

state = {}
if mitm_state_path.exists():
    try:
        state = json.loads(mitm_state_path.read_text(encoding="utf-8"))
    except Exception:
        pass

status_label = "RUNNING" if running else "STOPPED"
web_url_path = mitm_state_path.parent / "mitm-web-url"
mitm_web_url = web_url_path.read_text(encoding="utf-8").strip() if (running and web_url_path.is_file()) else "-"
print(f"\n[1] mitmproxy Proxy: {status_label}")
print(f"    PID:             {pid if running else '-'}")
print(f"    Listen:          http://{state.get('host', '127.0.0.1')}:{state.get('port', 18080)}")
print(f"    Upstream Proxy:  {upstream_str}")
print(f"    Web Dashboard:   {mitm_web_url}")
print(f"    Keys in memory:  {state.get('keys_count', 0) if running else 0}")
print(f"    Whitelisted:     {state.get('allowed_hosts_count', 0)} host(s)")
print(f"    Last sync:       {state.get('synced_at', '-')}")
print(f"    Sandbox Ports:   {web_host}:{port_start}-{port_end} (pinned per task)")
print(f"    iptables Guard:  {fw_state}")

# 2. Persistent workspaces & pinned ports
print(f"\n[2] Saved Workspaces ({runs_dir}):")
if runs_dir.exists():
    tasks = sorted([p.name for p in runs_dir.iterdir() if p.is_dir()])
    if tasks:
        for t in tasks:
            ws = runs_dir / t / "workspace"
            pf = runs_dir / t / "port"
            count = sum(1 for _ in ws.iterdir()) if ws.exists() else 0
            port_str = "-"
            live_str = "idle"
            if pf.is_file():
                raw_p = pf.read_text(encoding="utf-8").strip()
                if raw_p.isdigit():
                    port_str = raw_p
                    if port_listening(web_host, int(raw_p)):
                        live_str = "ACTIVE"
            print(f"    - {t:<20} port={port_str:<5} [{live_str:<6}]  ({count} item(s) in workspace)")
    else:
        print("    (none)")
else:
    print("    (none)")

# 3. Recent runs history
print(f"\n[3] Recent Sandbox Runs ({runs_log_path}):")
if runs_log_path.exists():
    lines = [l for l in runs_log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    for line in lines[-8:]:
        try:
            r = json.loads(line)
            scoped = "cgroup" if r.get("systemd_scoped") else "direct"
            p_info = f" port={r.get('port')}" if r.get("port") else ""
            rc = f" rc={r.get('exit_code')}" if r.get("action") == "stop" else ""
            print(f"    {r.get('ts','?')}  {r.get('action','?'):<5}  task={r.get('task_id','?'):<18}{p_info} [{scoped}]{rc}")
        except Exception:
            pass
else:
    print("    (no runs recorded yet)")

# 4. Audit log summary & alerts
print(f"\n[4] Proxy Injection & Exfiltration Audit ({audit_log_path}):")
if audit_log_path.exists():
    events = []
    for line in audit_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except Exception:
            pass
    inject_cnt = sum(1 for e in events if e.get("event") == "INJECT")
    alert_cnt = sum(1 for e in events if e.get("event") == "ALERT")
    redact_cnt = sum(1 for e in events if e.get("event") == "REDACT")
    print(f"    Summary: INJECT={inject_cnt}  ALERT(blocked)={alert_cnt}  REDACT={redact_cnt}")
    alerts = [e for e in events if e.get("event") in ("ALERT", "REDACT")]
    if alerts:
        print("    Recent [ALERT]/[REDACT] events:")
        for e in alerts[-10:]:
            print(f"      ! {e.get('ts')} [{e.get('event')}] task={e.get('task_id')} host={e.get('host')} loc={e.get('location')} :: {e.get('detail')}")
    else:
        print("    No exfiltration alerts or redactions recorded.")
else:
    print("    (no audit log yet)")

print("")
PYEOF
}

cmd_auth() {
  ensure_dirs
  local filter="${1:-}"
  python3 - "$RUNS_DIR" "$DSH_WEB_HOST" "$filter" <<'PYEOF'
import re, socket, subprocess, sys
from pathlib import Path
from urllib.parse import urlparse, parse_qs

runs_dir = Path(sys.argv[1])
web_host = sys.argv[2]
filt = sys.argv[3].strip()
token_re = re.compile(r"(https?://[^\s]+(?:\?|&)token=[A-Za-z0-9._-]+)")

def port_listening(host: str, port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.15)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()

def show_normal():
    print("[Normal dsh.service]")
    try:
        out = subprocess.check_output(
            ["journalctl", "--user", "-u", "dsh.service", "-b", "--no-pager"],
            stderr=subprocess.DEVNULL, text=True,
        )
    except Exception:
        out = ""
    urls = token_re.findall(out)
    if not urls:
        print("  (no active dsh.service ?token= URL found in current boot journal)")
        return
    latest = urls[-1]
    parsed = urlparse(latest)
    tok = (parse_qs(parsed.query).get("token") or [""])[0]
    print(f"  Local URL:  {latest}")
    if tok and web_host and web_host != "127.0.0.1":
        # Check common dsh-caddy LAN HTTPS port 3443
        if port_listening(web_host, 3443):
            print(f"  LAN URL:    https://{web_host}:3443/?token={tok}")
    if tok:
        print(f"  Token:      {tok}")

def show_sandboxes(target_task: str = ""):
    print("\n[Sandbox Instances]")
    found = False
    if runs_dir.exists():
        for d in sorted(runs_dir.iterdir()):
            if not d.is_dir():
                continue
            tid = d.name
            if target_task and tid != target_task:
                continue
            af = d / "auth-url"
            pf = d / "port"
            port_num = int(pf.read_text(encoding="utf-8").strip()) if pf.is_file() and pf.read_text(encoding="utf-8").strip().isdigit() else None
            alive = port_listening(web_host, port_num) if port_num else False
            if af.is_file():
                url = af.read_text(encoding="utf-8").strip()
                state = "ACTIVE" if alive else "stale/stopped"
                print(f"  - {tid:<18} [{state}]  {url}")
                found = True
            elif target_task:
                state = "ACTIVE (waiting for auth URL)" if alive else "stopped"
                print(f"  - {tid:<18} [{state}]  (no auth-url recorded)")
                found = True
    if not found:
        print("  (no running sandbox auth URLs recorded)")

if filt == "normal":
    show_normal()
elif filt:
    show_sandboxes(filt)
else:
    show_normal()
    web_url_file = runs_dir.parent / "state" / "mitm-web-url"
    if web_url_file.is_file():
        print("\n[mitmweb Traffic Dashboard]")
        print(f"  Dashboard:  {web_url_file.read_text(encoding='utf-8').strip()}")
    show_sandboxes("")
PYEOF
}

cmd_delete() {
  ensure_dirs
  local force=0
  local task_id=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -f|--force)
        force=1
        shift
        ;;
      -*)
        log_err "Unknown option for delete: $1"
        return 1
        ;;
      *)
        if [[ -z "$task_id" ]]; then
          task_id="$1"
          shift
        else
          log_err "Unexpected extra argument: $1"
          return 1
        fi
        ;;
    esac
  done

  if [[ -z "$task_id" ]]; then
    log_err "Usage: dsh-sandbox delete [-f|--force] <task_id>"
    return 1
  fi
  validate_task_id "$task_id"

  local task_dir="${RUNS_DIR}/${task_id}"
  if [[ ! -d "$task_dir" ]]; then
    log_err "Sandbox task '${task_id}' not found under ${RUNS_DIR}."
    return 1
  fi

  local task_port
  task_port="$(cat "${task_dir}/port" 2>/dev/null || printf '-')"
  local unit_safe
  unit_safe="$(printf '%s' "$task_id" | tr -c 'A-Za-z0-9_-' '_')"

  if [[ "$force" -ne 1 ]]; then
    local confirm=""
    read -r -p "确认删除沙箱 '${task_id}' (port=${task_port}, workspace=${task_dir}/workspace)？[y/N]: " confirm || return 1
    case "$confirm" in
      y|Y|yes|YES) ;;
      *)
        log_info "已取消删除 '${task_id}'。"
        return 0
        ;;
    esac
  fi

  # Stop any running daemon service / scope / process for this task
  cmd_stop "$task_id" >/dev/null 2>&1 || true

  # Remove ephemeral dirs and task directory (releases pinned port + workspace)
  local eph_left
  for eph_left in /tmp/dsh-ephemeral-"${task_id}"-*; do
    [[ -e "$eph_left" ]] || continue
    if [[ -x /usr/local/sbin/dsh-sandbox-ephemeral ]]; then
      sudo -n /usr/local/sbin/dsh-sandbox-ephemeral destroy "$eph_left" 2>/dev/null || rm -rf "$eph_left" 2>/dev/null || true
    else
      rm -rf "$eph_left" 2>/dev/null || true
    fi
  done
  rm -rf "$task_dir"
  append_run_record "delete" "$task_id" "$$" "${task_dir}/workspace" "" "false" "0" "${task_port/-/}" || true
  log_info "Deleted sandbox '${task_id}' (released port ${task_port} and removed ${task_dir})."
}

cmd_config() {
  ensure_dirs
  local action="${1:-show}"
  case "$action" in
    edit)
      local editor="${EDITOR:-nano}"
      "$editor" "$SANDBOX_ENV_FILE"
      chmod 600 "$SANDBOX_ENV_FILE" 2>/dev/null || true
      log_info "Updated ${SANDBOX_ENV_FILE}. Run 'dsh-sandbox sync' to apply model/proxy changes."
      ;;
    path)
      printf '%s\n' "$SANDBOX_ENV_FILE"
      ;;
    show|*)
      printf 'Config file: %s (mode 600; secrets masked below)\n\n' "$SANDBOX_ENV_FILE"
      python3 - "$SANDBOX_ENV_FILE" <<'PYEOF'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
for line in p.read_text(encoding="utf-8").splitlines():
    m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.+)$", line)
    if m and any(w in m.group(2).upper() for w in ("API_KEY", "SECRET", "TOKEN", "PASSWORD")):
        print(f"{m.group(1)}{m.group(2)}{m.group(3)}<REDACTED>")
    else:
        print(line)
PYEOF
      ;;
  esac
}

cmd_shell_hook() {
  local self_path
  self_path="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${SCRIPT_DIR}/dsh-sandbox.sh")"
  cat <<EOF
# >>> dsh-sandbox shell-hook >>>
# Append to ~/.bashrc or ~/.zshrc
if [[ \$- == *i* ]] && [[ -z "\${DSH_IN_SANDBOX:-}" ]] && [[ -z "\${DSH_MENU_SHOWN:-}" ]]; then
  export DSH_MENU_SHOWN=1
  if [[ -x "${self_path}" ]]; then
    "${self_path}" menu
  fi
fi
# <<< dsh-sandbox shell-hook <<<
EOF
}

menu_pause() {
  printf '\n'
  read -r -p "按回车返回菜单..." _ || true
}

cmd_menu() {
  ensure_dirs
  while true; do
    [[ -t 1 ]] && clear
    printf '====================================================\n'
    printf '   dsh 安全测试沙箱 快速启动菜单 (bwrap + mitmproxy)\n'
    printf '====================================================\n'
    printf '  [1] 正常模式 (退出菜单进入 Shell，后台沙箱继续运行)\n'
    printf '  [2] 启动新安全测试沙箱 (后台常驻)\n'
    printf '  [3] 启动/续测已有沙箱 (运行中则直接显示链接)\n'
    printf '  [4] 停止运行中沙箱 (保留 workspace 与固化端口)\n'
    printf '  [5] 查看状态看板与外泄审计\n'
    printf '  [6] 查询认证 URL (正常 dsh / 运行中沙箱)\n'
    printf '  [7] 重新同步插件并刷新 mitmproxy 密钥\n'
    printf '  [8] 删除指定沙箱 (停止并释放端口与 workspace)\n'
    printf '  [9] 停止 mitmproxy 清空内存 Key\n'
    printf '====================================================\n'

    local choice=""
    read -r -p "请选择 [1-9] (默认 1): " choice || return 0
    choice="${choice:-1}"

    case "$choice" in
      1)
        return 0
        ;;
      2)
        local tid=""
        read -r -p "输入任务名 task_id (留空自动生成): " tid || continue
        [[ -t 1 ]] && clear
        cmd_start ${tid:+"$tid"} || true
        menu_pause
        ;;
      3)
        local -a tasks=()
        if [[ -d "$RUNS_DIR" ]]; then
          local d
          for d in "$RUNS_DIR"/*; do
            [[ -d "$d" ]] && tasks+=("$(basename "$d")")
          done
        fi
        if [[ ${#tasks[@]} -eq 0 ]]; then
          printf '\n'
          log_info "当前没有已保存的 workspace，请选择 [2] 新建任务。"
          menu_pause
          continue
        fi
        printf '\n已有沙箱列表:\n'
        local idx=1
        local t t_port t_st
        for t in "${tasks[@]}"; do
          t_port="$(cat "${RUNS_DIR}/${t}/port" 2>/dev/null || printf '-')"
          if is_task_running "$t"; then
            t_st="ACTIVE"
          else
            t_st="idle"
          fi
          printf '  [%d] %-20s port=%-5s [%s]\n' "$idx" "$t" "$t_port" "$t_st"
          idx=$((idx + 1))
        done
        local pick=""
        read -r -p "输入序号或 task_id (回车取消): " pick || continue
        [[ -z "$pick" ]] && continue
        [[ -t 1 ]] && clear
        if [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#tasks[@]} )); then
          cmd_start "${tasks[$((pick - 1))]}" || true
        else
          cmd_start "$pick" || true
        fi
        menu_pause
        ;;
      4)
        local -a run_tasks=()
        if [[ -d "$RUNS_DIR" ]]; then
          local rd
          for rd in "$RUNS_DIR"/*; do
            if [[ -d "$rd" ]] && is_task_running "$(basename "$rd")"; then
              run_tasks+=("$(basename "$rd")")
            fi
          done
        fi
        if [[ ${#run_tasks[@]} -eq 0 ]]; then
          printf '\n'
          log_info "当前没有运行中的沙箱。"
          menu_pause
          continue
        fi
        printf '\n运行中的沙箱列表:\n'
        local ridx=1
        local rt rt_port
        for rt in "${run_tasks[@]}"; do
          rt_port="$(cat "${RUNS_DIR}/${rt}/port" 2>/dev/null || printf '-')"
          printf '  [%d] %-20s (port: %s)\n' "$ridx" "$rt" "$rt_port"
          ridx=$((ridx + 1))
        done
        local rpick=""
        read -r -p "输入要停止的序号或 task_id (回车取消): " rpick || continue
        [[ -z "$rpick" ]] && continue
        if [[ "$rpick" =~ ^[0-9]+$ ]] && (( rpick >= 1 && rpick <= ${#run_tasks[@]} )); then
          cmd_stop "${run_tasks[$((rpick - 1))]}" || true
        else
          cmd_stop "$rpick" || true
        fi
        menu_pause
        ;;
      5)
        [[ -t 1 ]] && clear
        cmd_status || true
        menu_pause
        ;;
      6)
        [[ -t 1 ]] && clear
        cmd_auth || true
        menu_pause
        ;;
      7)
        [[ -t 1 ]] && clear
        cmd_sync || true
        menu_pause
        ;;
      8)
        local -a del_tasks=()
        if [[ -d "$RUNS_DIR" ]]; then
          local dd
          for dd in "$RUNS_DIR"/*; do
            [[ -d "$dd" ]] && del_tasks+=("$(basename "$dd")")
          done
        fi
        if [[ ${#del_tasks[@]} -eq 0 ]]; then
          printf '\n'
          log_info "当前没有可删除的沙箱。"
          menu_pause
          continue
        fi
        printf '\n可删除的沙箱列表:\n'
        local didx=1
        local dt dt_port
        for dt in "${del_tasks[@]}"; do
          dt_port="$(cat "${RUNS_DIR}/${dt}/port" 2>/dev/null || printf '-')"
          printf '  [%d] %-20s (port: %s)\n' "$didx" "$dt" "$dt_port"
          didx=$((didx + 1))
        done
        local dpick=""
        read -r -p "输入要删除的序号或 task_id (回车取消): " dpick || continue
        [[ -z "$dpick" ]] && continue
        if [[ "$dpick" =~ ^[0-9]+$ ]] && (( dpick >= 1 && dpick <= ${#del_tasks[@]} )); then
          cmd_delete "${del_tasks[$((dpick - 1))]}" || true
        else
          cmd_delete "$dpick" || true
        fi
        menu_pause
        ;;
      9)
        [[ -t 1 ]] && clear
        cmd_stop_mitm || true
        menu_pause
        ;;
      *)
        printf '\n无效选项: %s\n' "$choice"
        menu_pause
        ;;
    esac
  done
}

usage() {
  cat <<'EOF'
Usage: dsh-sandbox.sh <subcommand> [args...]

Subcommands:
  menu                                              Interactive startup selection menu
  start [task_id] [--port N] [--fg] [-- cmd...]     Start dsh web in background daemon (or foreground with --fg / -- cmd)
  stop <task_id>                                    Stop a running background sandbox (preserves workspace, sessions & pinned port)
  restart <task_id>                                 Restart an existing sandbox keeping its pinned port, workspace & sessions
  logs <task_id> [lines]                            Show recent logs of a background sandbox
  delete|rm [-f|--force] <task_id>                  Delete a sandbox task (stop daemon, free pinned port & remove workspace)
  auth [task_id|normal]                             Show dsh web ?token=... authentication URLs (normal & sandboxes)
  config [show|edit|path]                           View or edit unified config file (~/.dsh-sandbox/sandbox.env)
  build                                             Build or rebuild the isolated Docker sandbox image (dsh-sandbox:latest)
  setup-firewall                                    Configure reboot-persistent iptables mandatory proxy rules (Docker br-dshbox + dshbox)
  sync                                              Read-only sync ~/.dsh -> base.dsh and reload mitmproxy with in-memory keys
  status                                            Show mitmproxy status, firewall guard, workspaces, pinned ports, runs, and audit
  stop-mitm                                         Stop mitmproxy and wipe in-memory API keys
  shell-hook                                        Print ~/.bashrc / ~/.zshrc startup hook snippet

Environment variables:
  DSH_SOURCE_DIR               Source .dsh directory (default: ~/.dsh)
  DSH_SANDBOX_ROOT             Sandbox state root (default: ~/.dsh-sandbox)
  DSH_MITM_PORT                mitmproxy listen port (default: 18080)
  DSH_WEB_HOST                 dsh web bind host inside sandbox (default: 127.0.0.1)
  DSH_WEB_PORT                 Explicitly pin a specific port for this task
  DSH_PORT_START               Fixed sandbox port range start (default: 19100)
  DSH_PORT_END                 Fixed sandbox port range end (default: 19199)
  DSH_EXTRA_SKIP_DIRS          Extra comma/colon-separated dirs to skip during sync
  DSH_EXTRA_ALLOWED_HOSTS      Extra comma/colon-separated allowed model API domains
  DSH_MEM_MAX                  systemd-run MemoryMax (default: 1536M)
  DSH_CPU_QUOTA                systemd-run CPUQuota (default: 150%)
  DSH_TASKS_MAX                systemd-run TasksMax (default: 128)
EOF
}

main() {
  local subcmd="${1:-menu}"
  shift || true

  case "$subcmd" in
    menu)
      cmd_menu "$@"
      ;;
    start)
      cmd_start "$@"
      ;;
    stop)
      cmd_stop "$@"
      ;;
    restart)
      cmd_restart "$@"
      ;;
    logs)
      cmd_logs "$@"
      ;;
    delete|rm)
      cmd_delete "$@"
      ;;
    auth)
      cmd_auth "$@"
      ;;
    config)
      cmd_config "$@"
      ;;
    build)
      cmd_build "$@"
      ;;
    setup-firewall)
      cmd_setup_firewall "$@"
      ;;
    sync)
      cmd_sync "$@"
      ;;
    status)
      cmd_status "$@"
      ;;
    stop-mitm)
      cmd_stop_mitm "$@"
      ;;
    shell-hook)
      cmd_shell_hook "$@"
      ;;
    -h|--help|help)
      usage
      ;;
    *)
      log_err "Unknown subcommand: ${subcmd}"
      usage >&2
      return 1
      ;;
  esac
}

main "$@"

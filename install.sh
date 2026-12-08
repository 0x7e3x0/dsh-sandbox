#!/usr/bin/env bash
# install.sh - One-command bootstrap for dsh-sandbox (Docker + gVisor runsc + mitmproxy + LLM gateway)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
INSTALL_RUNSC="${INSTALL_RUNSC:-1}"
BUILD_IMAGE="${BUILD_IMAGE:-1}"
SETUP_FIREWALL="${SETUP_FIREWALL:-1}"

log() { printf '[dsh-sandbox-install] %s\n' "$*"; }

# 1. Host prerequisites (Debian / Ubuntu)
log "Checking host dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  command -v curl >/dev/null 2>&1 || MISSING_PKGS+=(curl)
  command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=(python3)
  python3 -c 'import yaml' >/dev/null 2>&1 || MISSING_PKGS+=(python3-yaml)
  command -v pipx >/dev/null 2>&1 || MISSING_PKGS+=(pipx)
  command -v iptables >/dev/null 2>&1 || MISSING_PKGS+=(iptables)
  command -v docker >/dev/null 2>&1 || MISSING_PKGS+=(docker.io)
  if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    log "Installing missing packages: ${MISSING_PKGS[*]}"
    sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y "${MISSING_PKGS[@]}"
  fi
fi

# Ensure current user is in docker group
if command -v docker >/dev/null 2>&1 && ! id -nG "$USER" | grep -qw docker; then
  log "Adding ${USER} to docker group (you may need to re-login if docker commands fail)."
  sudo usermod -aG docker "$USER" || true
fi

# 2. Install mitmproxy via pipx if missing
export PATH="${HOME}/.local/bin:${PATH}"
if ! command -v mitmdump >/dev/null 2>&1; then
  log "Installing mitmproxy via pipx..."
  pipx install mitmproxy
fi

# 3. Install latest official gVisor runsc (supports Linux 6.12+ kernels)
if [[ "$INSTALL_RUNSC" == "1" ]]; then
  ARCH="$(dpkg --print-architecture 2>/dev/null || printf 'amd64')"
  if ! command -v runsc >/dev/null 2>&1 || ! docker info --format '{{.Runtimes}}' 2>/dev/null | grep -qw runsc; then
    log "Installing latest official gVisor runsc (${ARCH})..."
    PKG_URL="https://storage.googleapis.com/gvisor/releases/dists/release/main/binary-${ARCH}/Packages"
    DEB_REL="$(curl -fsSL "$PKG_URL" | awk '/^Package: runsc$/{f=1} f && /^Filename:/{print $2; exit}')"
    if [[ -z "$DEB_REL" ]]; then
      log "ERROR: Failed to resolve latest runsc .deb from ${PKG_URL}" >&2
      exit 1
    fi
    TMP_DEB="$(mktemp /tmp/runsc-XXXXXX.deb)"
    curl -fsSL -o "$TMP_DEB" "https://storage.googleapis.com/gvisor/releases/${DEB_REL}"
    sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l dpkg -i "$TMP_DEB"
    rm -f "$TMP_DEB"
    sudo runsc install
    sudo systemctl reload docker
    log "Installed $(runsc --version | head -n 1)"
  else
    log "gVisor runsc already installed and registered in Docker."
  fi
fi

# 4. Permissions, symlink & shell aliases
chmod +x \
  "${SCRIPT_DIR}/dsh-sandbox.sh" \
  "${SCRIPT_DIR}/core/inject_key.py" \
  "${SCRIPT_DIR}/core/llm_gateway.py" \
  "${SCRIPT_DIR}/core/tcp_forwarder.py" \
  "${SCRIPT_DIR}/core/socks5_bridge.py" \
  "${SCRIPT_DIR}/images/base/entrypoint.sh" \
  "${SCRIPT_DIR}/images/browser/start-vnc.sh" \
  "${SCRIPT_DIR}/images/browser/hook.sh" \
  "${SCRIPT_DIR}/images/dsh/sanitize_dsh.py" \
  "${SCRIPT_DIR}/images/dsh/hook.sh" \
  "${SCRIPT_DIR}/images/codex/hook.sh" \
  "${SCRIPT_DIR}/images/codex-browser/hook.sh"

mkdir -p "${HOME}/.local/bin"
ln -sf "${SCRIPT_DIR}/dsh-sandbox.sh" "${HOME}/.local/bin/dsh-sandbox"

if [[ -f "${HOME}/.bashrc" ]] && ! grep -q '>>> dsh-sandbox aliases >>>' "${HOME}/.bashrc"; then
  cat >> "${HOME}/.bashrc" <<EOF

# >>> dsh-sandbox aliases >>>
alias dsh-sandbox='${SCRIPT_DIR}/dsh-sandbox.sh'
alias dsh-box='${SCRIPT_DIR}/dsh-sandbox.sh menu'
# <<< dsh-sandbox aliases <<<
EOF
  log "Added dsh-sandbox / dsh-box aliases to ~/.bashrc"
fi

# 5. Build Docker sandbox image
if [[ "$BUILD_IMAGE" == "1" ]]; then
  "${SCRIPT_DIR}/dsh-sandbox.sh" build
fi

# 6. Configure reboot-persistent Docker bridge firewall (br-dshbox -> 18080 & 18090 only)
if [[ "$SETUP_FIREWALL" == "1" ]]; then
  "${SCRIPT_DIR}/dsh-sandbox.sh" setup-firewall
fi

cat <<'EOF'

================================================================
  dsh-sandbox 安装完成!
================================================================
  下一步：
    1. 编辑配置文件填入你的模型地址与 API Key：
       dsh-sandbox config edit
    2. 同步配置并启动 mitmproxy + 网桥 LLM 反代网关：
       dsh-sandbox sync
    3. 启动一个强隔离常驻沙箱（或运行 dsh-box 打开菜单）：
       dsh-sandbox start demo
================================================================
EOF

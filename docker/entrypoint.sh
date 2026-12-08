#!/usr/bin/env bash
set -euo pipefail

DSH_DIR="${HOME}/.dsh"
WEB_PROF="${DSH_DIR}/profiles/web"
BASE_CFG="/etc/dsh-sandbox/base-config"

mkdir -p "${WEB_PROF}" "${DSH_DIR}/sessions" "${DSH_DIR}/integrations" "${HOME}/.pki/nssdb"
if [[ ! -e "${HOME}/workspace" ]]; then
  ln -s /workspace "${HOME}/workspace" 2>/dev/null || true
fi

# Initialize writable web profile backed by read-only baked-in /opt/dsh/profile-web/node_modules
if [[ ! -f "${WEB_PROF}/package.json" ]]; then
  cp /opt/dsh/profile-web/package.json "${WEB_PROF}/package.json"
fi
if [[ ! -f "${WEB_PROF}/cordis.yml" ]]; then
  cp /opt/dsh/profile-web/cordis.yml "${WEB_PROF}/cordis.yml"
fi
if [[ ! -e "${WEB_PROF}/node_modules" ]]; then
  ln -s /opt/dsh/profile-web/node_modules "${WEB_PROF}/node_modules"
fi

# Overlay sanitized model/plugin config (cordis.patch.yml) from host base-config
if [[ -f "${BASE_CFG}/profiles/web/cordis.patch.yml" ]]; then
  cp "${BASE_CFG}/profiles/web/cordis.patch.yml" "${WEB_PROF}/cordis.patch.yml"
fi

# Copy sanitized skills if present
if [[ -d "${BASE_CFG}/skills" && ! -e "${DSH_DIR}/skills" ]]; then
  cp -a "${BASE_CFG}/skills" "${DSH_DIR}/skills" 2>/dev/null || true
fi

# Trust mitmproxy CA inside Chromium NSS database (~/.pki/nssdb)
if [[ -r /etc/dsh-sandbox/mitm-ca.pem ]] && command -v certutil >/dev/null 2>&1; then
  if [[ ! -f "${HOME}/.pki/nssdb/cert9.db" ]]; then
    certutil -d "sql:${HOME}/.pki/nssdb" -N --empty-password >/dev/null 2>&1 || true
  fi
  certutil -d "sql:${HOME}/.pki/nssdb" -D -n "dsh-sandbox-mitmproxy" >/dev/null 2>&1 || true
  certutil -d "sql:${HOME}/.pki/nssdb" -A -t "CT,C,C" -n "dsh-sandbox-mitmproxy" -i /etc/dsh-sandbox/mitm-ca.pem >/dev/null 2>&1 || true
fi

if [[ $# -gt 0 ]]; then
  exec "$@"
fi

CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
PORT="${DSH_SANDBOX_PORT:-19100}"
PUB_HOST="${DSH_SANDBOX_HOST:-}"
declare -a EXTRA_WEB_ARGS=()
if [[ -n "$PUB_HOST" ]]; then
  EXTRA_WEB_ARGS+=(
    --public-url "http://${PUB_HOST}:${PORT}"
    --trusted-host "${PUB_HOST}:${PORT}"
    --trusted-host "${PUB_HOST}"
  )
fi
exec dsh web --host "${CONTAINER_IP:-127.0.0.1}" --port "${PORT}" --no-open "${EXTRA_WEB_ARGS[@]}"

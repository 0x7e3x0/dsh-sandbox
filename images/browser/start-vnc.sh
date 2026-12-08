#!/usr/bin/env bash
set -euo pipefail

BIND_IP="${1:-0.0.0.0}"
VNC_PORT="${2:-19100}"
VNC_PASS="${3:-}"
LAUNCH_BROWSER="${4:-1}"
SCREEN_W="${DSH_VNC_WIDTH:-1440}"
SCREEN_H="${DSH_VNC_HEIGHT:-900}"

if [[ -z "$VNC_PASS" ]]; then
  VNC_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
fi

export DISPLAY=:99
mkdir -p "${HOME}/.local/share/browser-profile" /tmp/.X11-unix

# Pure framebuffer (no desktop environment, no window manager)
Xvfb :99 -screen 0 "${SCREEN_W}x${SCREEN_H}x24" -ac -nolisten tcp >/tmp/xvfb.log 2>&1 &
sleep 0.5

if [[ "$LAUNCH_BROWSER" == "1" ]]; then
  # Launch Chromium edge-to-edge filling the entire VNC viewport; auto-relaunch if closed
  (
    while true; do
      chromium \
        --user-data-dir="${HOME}/.local/share/browser-profile" \
        --no-first-run \
        --no-default-browser-check \
        --window-position=0,0 \
        --window-size="${SCREEN_W},${SCREEN_H}" \
        "about:blank" >>/tmp/chromium.log 2>&1 || true
      sleep 1
    done
  ) &
fi

x11vnc \
  -display :99 \
  -rfbport 5900 \
  -listen 127.0.0.1 \
  -passwd "$VNC_PASS" \
  -forever \
  -shared \
  -noxdamage \
  -quiet >/tmp/x11vnc.log 2>&1 &
sleep 0.4

exec websockify --web /usr/share/novnc "${BIND_IP}:${VNC_PORT}" 127.0.0.1:5900

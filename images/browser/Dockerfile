ARG BASE_IMAGE=dsh-sandbox-base:latest
FROM ${BASE_IMAGE}

USER root

# Chromium + NSS CA tools + CJK fonts + Xvfb + fluxbox + x11vnc + noVNC (browser Web VNC)
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium \
    fluxbox \
    fonts-liberation \
    fonts-noto-color-emoji \
    fonts-wqy-zenhei \
    libnss3-tools \
    novnc \
    websockify \
    x11vnc \
    xvfb \
  && rm -rf /var/lib/apt/lists/*

# Wrap chromium with --no-sandbox --disable-dev-shm-usage for --cap-drop=ALL / gVisor runsc
RUN printf '#!/bin/sh\nexec /usr/bin/chromium --no-sandbox --disable-dev-shm-usage "$@"\n' > /usr/local/bin/chromium \
  && chmod +x /usr/local/bin/chromium \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/google-chrome \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/chromium-browser

COPY images/browser/start-vnc.sh /usr/local/bin/sandbox-start-vnc.sh
COPY images/browser/hook.sh /etc/sandbox-profile.d/05-browser.sh
RUN chmod +x /usr/local/bin/sandbox-start-vnc.sh /etc/sandbox-profile.d/05-browser.sh

USER node
WORKDIR /workspace
ENV DISPLAY=:99 \
    EGO_LINUX_CHROME=/usr/local/bin/chromium

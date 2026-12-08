FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Common hardened base: Chromium + NSS tools (mitmproxy CA) + CJK fonts + Python 3 + security/dev CLI
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    chromium \
    curl \
    dnsutils \
    fonts-liberation \
    fonts-noto-color-emoji \
    fonts-wqy-zenhei \
    git \
    iputils-ping \
    jq \
    libnss3-tools \
    netcat-openbsd \
    procps \
    python3 \
    python3-pip \
    ripgrep \
    tini \
    tmux \
  && rm -rf /var/lib/apt/lists/*

# Install static ttyd Web Terminal (for browser Web UI on codex / unsafe / CLI profiles)
ARG TTYD_VERSION=1.7.7
RUN ARCH="$(uname -m)" \
  && curl -fsSL -o /usr/local/bin/ttyd "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/ttyd.${ARCH}" \
  && chmod +x /usr/local/bin/ttyd

# Wrap chromium with --no-sandbox --disable-dev-shm-usage for --cap-drop=ALL / gVisor runsc
RUN printf '#!/bin/sh\nexec /usr/bin/chromium --no-sandbox --disable-dev-shm-usage "$@"\n' > /usr/local/bin/chromium \
  && chmod +x /usr/local/bin/chromium \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/google-chrome \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/chromium-browser

# Generic profile entrypoint + hook drop-in directory
COPY images/base/entrypoint.sh /usr/local/bin/sandbox-entrypoint.sh
RUN chmod +x /usr/local/bin/sandbox-entrypoint.sh \
  && mkdir -p /etc/sandbox-profile.d /workspace /home/node/.pki/nssdb \
  && chown -R node:node /workspace /home/node

USER node
WORKDIR /workspace
ENV HOME=/home/node \
    SHELL=/bin/bash \
    TERM=xterm-256color \
    LANG=C.UTF-8 \
    EGO_LINUX_CHROME=/usr/local/bin/chromium

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/sandbox-entrypoint.sh"]

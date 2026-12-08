FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Install Chromium, NSS tools (for mitmproxy CA trust in Chromium), CJK fonts, and security-testing CLI essentials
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
  && rm -rf /var/lib/apt/lists/*

# Wrap chromium with --no-sandbox --disable-dev-shm-usage so it runs cleanly under --cap-drop=ALL
RUN printf '#!/bin/sh\nexec /usr/bin/chromium --no-sandbox --disable-dev-shm-usage "$@"\n' > /usr/local/bin/chromium \
  && chmod +x /usr/local/bin/chromium \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/google-chrome \
  && ln -sf /usr/local/bin/chromium /usr/local/bin/chromium-browser

# Install @deepseek-ai/dsh (exact pinned version) into /opt/dsh
ARG DSH_VERSION=0.2.3-alpha.4
WORKDIR /opt/dsh
RUN npm init -y >/dev/null \
  && npm install --no-audit --no-fund "@deepseek-ai/dsh@${DSH_VERSION}" \
  && ln -sf /opt/dsh/node_modules/.bin/dsh /usr/local/bin/dsh \
  && npm cache clean --force

# Pre-install clean web profile plugins (Agent Browser + core tools) under /opt/dsh/profile-web
# (nested under /opt/dsh so Node ESM resolution automatically finds @deepseek-ai/* peer packages in /opt/dsh/node_modules)
WORKDIR /opt/dsh/profile-web
COPY docker/profile-web-package.json /opt/dsh/profile-web/package.json
RUN printf '[]\n' > /opt/dsh/profile-web/cordis.yml \
  && npm install --legacy-peer-deps --no-audit --no-fund \
  && npm cache clean --force

# Prepare entrypoint & directories owned by node (uid=1000, gid=1000)
COPY docker/entrypoint.sh /usr/local/bin/dsh-container-entrypoint.sh
RUN chmod +x /usr/local/bin/dsh-container-entrypoint.sh \
  && mkdir -p /workspace /home/node/.dsh /home/node/.pki/nssdb \
  && chown -R node:node /workspace /home/node

USER node
WORKDIR /workspace
ENV HOME=/home/node \
    SHELL=/bin/bash \
    TERM=xterm-256color \
    LANG=C.UTF-8 \
    EGO_LINUX_CHROME=/usr/local/bin/chromium

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/dsh-container-entrypoint.sh"]

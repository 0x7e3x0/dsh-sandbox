FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Lean hardened base (NO browser): Node 22 + Python 3 + ttyd + tmux + security/dev CLI
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    dnsutils \
    git \
    iputils-ping \
    jq \
    netcat-openbsd \
    procps \
    python3 \
    python3-pip \
    ripgrep \
    tini \
    tmux \
  && rm -rf /var/lib/apt/lists/*

# Static ttyd Web Terminal (browser Web UI for codex / CLI profiles)
ARG TTYD_VERSION=1.7.7
RUN ARCH="$(uname -m)" \
  && curl -fsSL -o /usr/local/bin/ttyd "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/ttyd.${ARCH}" \
  && chmod +x /usr/local/bin/ttyd

COPY images/base/entrypoint.sh /usr/local/bin/sandbox-entrypoint.sh
RUN chmod +x /usr/local/bin/sandbox-entrypoint.sh \
  && mkdir -p /etc/sandbox-profile.d /workspace /home/node/.pki/nssdb \
  && chown -R node:node /workspace /home/node

USER node
WORKDIR /workspace
ENV HOME=/home/node \
    SHELL=/bin/bash \
    TERM=xterm-256color \
    LANG=C.UTF-8

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/sandbox-entrypoint.sh"]

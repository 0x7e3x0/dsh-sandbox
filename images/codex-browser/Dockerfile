ARG BASE_IMAGE=dsh-sandbox-browser:latest
FROM ${BASE_IMAGE}

USER root

ARG CODEX_VERSION=latest
WORKDIR /opt/codex
RUN npm init -y >/dev/null \
  && npm install --no-audit --no-fund "@openai/codex@${CODEX_VERSION}" \
  && ln -sf /opt/codex/node_modules/.bin/codex /usr/local/bin/codex \
  && npm cache clean --force

COPY images/codex-browser/hook.sh /etc/sandbox-profile.d/10-codex-browser.sh
RUN chmod +x /etc/sandbox-profile.d/10-codex-browser.sh

USER node
WORKDIR /workspace

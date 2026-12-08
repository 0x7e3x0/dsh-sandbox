ARG BASE_IMAGE=dsh-sandbox-browser:latest
FROM ${BASE_IMAGE}

USER root

ARG CODEX_VERSION=latest
WORKDIR /opt/codex
RUN npm init -y >/dev/null \
  && for i in 1 2 3; do \
       npm install --include=optional --fetch-retries=5 --no-audit --no-fund "@openai/codex@${CODEX_VERSION}" \
       && ln -sf /opt/codex/node_modules/.bin/codex /usr/local/bin/codex \
       && /usr/local/bin/codex --version && break; \
       echo "Retrying @openai/codex install (attempt $i)..." >&2; \
       rm -rf /opt/codex/node_modules /opt/codex/package-lock.json; \
       sleep 2; \
     done \
  && /usr/local/bin/codex --version \
  && npm cache clean --force

COPY images/codex-browser/hook.sh /etc/sandbox-profile.d/10-codex-browser.sh
RUN chmod +x /etc/sandbox-profile.d/10-codex-browser.sh

USER node
WORKDIR /workspace

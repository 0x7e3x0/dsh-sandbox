ARG BASE_IMAGE=dsh-sandbox-browser:latest
FROM ${BASE_IMAGE}

USER root

ARG DSH_VERSION=0.2.3-alpha.4
WORKDIR /opt/dsh
RUN npm init -y >/dev/null \
  && npm install --no-audit --no-fund "@deepseek-ai/dsh@${DSH_VERSION}" \
  && ln -sf /opt/dsh/node_modules/.bin/dsh /usr/local/bin/dsh \
  && npm cache clean --force

WORKDIR /opt/dsh/profile-web
COPY images/dsh-browser/profile-web-package.json /opt/dsh/profile-web/package.json
RUN printf '[]\n' > /opt/dsh/profile-web/cordis.yml \
  && npm install --legacy-peer-deps --no-audit --no-fund \
  && npm cache clean --force

COPY images/dsh/hook.sh /etc/sandbox-profile.d/10-dsh.sh
COPY images/dsh/skills /opt/dsh/skills
RUN chmod +x /etc/sandbox-profile.d/10-dsh.sh \
  && mkdir -p /home/node/.dsh \
  && chown -R node:node /home/node

USER node
WORKDIR /workspace

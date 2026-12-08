ARG BASE_IMAGE=dsh-sandbox-base:latest
FROM ${BASE_IMAGE}

USER root

# Lightweight general-purpose security testing & untrusted execution tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    socat \
    tcpdump \
    tmux \
    vim-tiny \
    whois \
  && rm -rf /var/lib/apt/lists/*

COPY images/unsafe/hook.sh /etc/sandbox-profile.d/10-unsafe.sh
RUN chmod +x /etc/sandbox-profile.d/10-unsafe.sh

USER node
WORKDIR /workspace

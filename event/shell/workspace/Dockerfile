FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    netcat-openbsd \
    curl \
    binutils \
    file \
    libimage-exiftool-perl \
    python3 \
    python3-pil \
    nmap \
    openssh-client \
    git \
    unzip \
    less \
    bash \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN arch="$(uname -m)" \
    && curl -fsSLo /usr/local/bin/ttyd "https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.${arch}" \
    && chmod +x /usr/local/bin/ttyd \
    && ttyd --version

RUN useradd -m -u 1000 -s /bin/bash player

COPY webapp/static/challenges /challenges
RUN chmod -R a-w /challenges \
    && printf '%s\n' \
       'export USER="${CTF_USER:-player}"' \
       'export LOGNAME="${CTF_USER:-player}"' \
       'export PS1="${USER}@\h:\w\$ "' \
       'echo "TinkerHub CTF Workspace | Recon target: 10.10.10.10 | Operations corp host: 10.10.10.20 | Challenge files: /challenges"' \
       > /etc/profile.d/ctf.sh

USER player
WORKDIR /home/player
EXPOSE 7681

CMD ["ttyd", "-p", "7681", "-W", "-q", "bash", "-l"]

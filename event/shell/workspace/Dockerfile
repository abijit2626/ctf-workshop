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
       'echo "TinkerHub CTF Workspace | Recon target: recon | Challenge files: /challenges"' \
       'echo "Use: nmap -sT -p 2000-9300 recon   or   nc recon <port>"' \
       > /etc/profile.d/ctf.sh

USER player
WORKDIR /home/player
EXPOSE 7681

CMD ["ttyd", "-p", "7681", "-W", "-q", "bash", "-l"]

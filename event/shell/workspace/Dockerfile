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
    bash \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN arch="$(uname -m)" \
    && case "${arch}" in \
        x86_64) sha="8a217c968aba172e0dbf3f34447218dc015bc4d5e59bf51db2f2cd12b7be4f55" ;; \
        aarch64) sha="b38acadd89d1d396a0f5649aa52c539edbad07f4bc7348b27b4f4b7219dd4165" ;; \
        *) echo "Unsupported arch: ${arch}" >&2; exit 1 ;; \
    esac \
    && curl -fsSLo /usr/local/bin/ttyd "https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.${arch}" \
    && echo "${sha}  /usr/local/bin/ttyd" | sha256sum -c - \
    && chmod +x /usr/local/bin/ttyd \
    && ttyd --version

RUN useradd -m -u 1000 -s /bin/bash player

COPY webapp/static/challenges /challenges
RUN chmod -R a-w /challenges \
    && printf '%s\n' \
       'export USER="${CTF_USER:-player}"' \
       'export LOGNAME="${CTF_USER:-player}"' \
       'export PS1="${USER}@\h:\w\$ "' \
       'echo "TinkerHub CTF Workspace | Recon: 10.10.10.10 | Corp Ops: 10.10.10.13-16 | Files: /challenges"' \
       > /etc/profile.d/ctf.sh

USER player
WORKDIR /home/player
EXPOSE 7681

CMD ["ttyd", "-p", "7681", "-W", "-q", "bash", "-l"]

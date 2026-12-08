# Operations Set 2: the TinkerCorp ops server. One shared, read-only SSH box.
# Files come from corp/generate_corp.py (rootfs/ and build/).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server git zip unzip less \
 && rm -rf /var/lib/apt/lists/*
COPY rootfs/ /
COPY build/ /build/
COPY sshd_ctf.conf /etc/ssh/sshd_config.d/ctf.conf
COPY start-ops.sh /usr/local/bin/start-ops
# setup.sh builds the git history and the briefcase, then the plain memo is
# deleted in the same layer, so it never exists in the final image.
RUN sh /build/setup.sh && rm -rf /build \
 && printf 'nightjar hard nproc 256\nnightjar soft nproc 128\n' > /etc/security/limits.d/nightjar.conf \
 && printf '[safe]\n\tdirectory = *\n' > /etc/gitconfig \
 && ssh-keygen -A \
 && rm -f /etc/update-motd.d/* \
 && chmod 755 /usr/local/bin/start-ops
EXPOSE 10022
CMD ["/usr/local/bin/start-ops"]

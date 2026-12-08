#!/bin/sh
# The container root is read-only; /run is a small tmpfs (docker-compose.yml).
mkdir -p /run/sshd && chmod 755 /run/sshd
exec /usr/sbin/sshd -D -e

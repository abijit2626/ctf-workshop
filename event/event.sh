#!/usr/bin/env bash
# One-command event control: prepare offline images, start stack, self-test,
# interactively set up/sync CTFd, and print the participant cheat sheet.
set -euo pipefail
cd "$(dirname "$0")"

CMD="${1:-up}"

start_podman_socket_if_needed() {
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl --user list-unit-files podman.socket >/dev/null 2>&1; then
            systemctl --user start podman.socket 2>/dev/null || true
        fi
    fi
}

lan_ip() {
    local ip
    ip="$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' || true)"
    if [ -z "$ip" ]; then
        ip="$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}' || true)"
    fi
    echo "${ip:-127.0.0.1}"
}

ensure_env() {
    if [ ! -f .env ]; then
        local secret db_pass
        secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
        db_pass="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
        umask 077
        cat > .env <<EOF
CTFD_SECRET_KEY=${secret}
CTFD_DB_PASSWORD=${db_pass}
EOF
        chmod 600 .env
        echo "==> Generated event/.env with fresh CTFd secrets."
    fi
}

print_cheatsheet() {
    local ip
    ip="$(lan_ip)"
    echo ""
    echo "=================================================================="
    echo " EVENT READY - give participants this:"
    echo "=================================================================="
    echo " CTFd scoreboard:               http://${ip}:8000"
    echo " Web portal + stego downloads:  http://${ip}:5000"
    echo " Browser terminal (CLI):        http://${ip}:7681/shell/"
    echo " Network Recon target:          ${ip}"
    echo "   ports: 2121, 9200, 7331, 2100, 4444, 8080"
    echo "=================================================================="
    echo ""
}

cleanup_student_shells() {
    docker ps -aq --filter label=ctf.role=student-shell | xargs -r docker rm -f >/dev/null 2>&1 || true
}

prepare() {
    start_podman_socket_if_needed
    ensure_env
    echo "==> Pulling CTFd, MariaDB, and Redis images..."
    docker compose pull ctfd db cache
    echo "==> Building recon, webapp, shell-launcher, and shell-spawner images..."
    docker compose build recon webapp shell-launcher shell-spawner
    echo "==> Building per-student CLI workspace image..."
    docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    echo "Offline cache ready. Run './event.sh up' on event day."
}

up() {
    local ip
    ip="$(lan_ip)"
    start_podman_socket_if_needed
    ensure_env
    if ! docker image inspect ctf-student-shell:latest >/dev/null 2>&1; then
        echo "==> Building per-student CLI workspace image..."
        docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    fi
    echo "==> Starting containers (using cached/built images)..."
    docker compose up -d
    echo "==> Running self-test (18 flags across 3 rounds + CTFd)..."
    if ! python3 selftest.py; then
        echo ""
        echo "Self-test FAILED - do not run the event yet. See failures above."
        echo "Try: docker compose logs, then './event.sh down && ./event.sh up'"
        exit 1
    fi
    echo "==> Setting up / syncing CTFd challenges for ${ip}..."
    python3 ctfd-import/import_ctfd.py "$ip" "http://localhost:8000"
    print_cheatsheet
}

down() {
    echo "==> Stopping containers..."
    cleanup_student_shells
    docker compose down
}

reset() {
    echo "==> Restarting recon and webapp (preserving CTFd scores)..."
    docker compose restart recon webapp
    python3 selftest.py
    print_cheatsheet
}

wipe() {
    read -r -p "Wipe ALL CTFd scores, accounts, uploads, and .env? [y/N] " reply
    case "$reply" in
        [yY]|[yY][eE][sS])
            cleanup_student_shells
            docker compose down -v
            rm -f .env
            echo "Wiped cleanly."
            ;;
        *)
            echo "Cancelled."
            ;;
    esac
}

status() {
    docker compose ps
    echo ""
    print_cheatsheet
}

case "$CMD" in
    prepare) prepare ;;
    up) up ;;
    down) down ;;
    reset) reset ;;
    wipe) wipe ;;
    status) status ;;
    test) python3 selftest.py ;;
    *)
        echo "Usage: $0 {prepare|up|down|reset|wipe|status|test}"
        exit 1
        ;;
esac

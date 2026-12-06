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

db_dir() {
    local dir="${CTFD_DB_DIR:-}"
    if [ -z "$dir" ] && [ -f .env ]; then
        dir="$(grep -E '^CTFD_DB_DIR=' .env | tail -n1 | cut -d= -f2- || true)"
    fi
    echo "${dir:-./.data/mysql}"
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
    echo " Network Recon target:          10.10.10.10 (browser CLI) / ${ip} (LAN)"
    echo "   ports: 2121, 9200, 7331, 2100, 4444, 8080"
    echo "=================================================================="
    echo ""
}

cleanup_student_shells() {
    docker ps -aq --filter label=ctf.role=student-shell | xargs -r docker rm -f >/dev/null 2>&1 || true
}

lab_firewall() {
    local action="$1"
    if [ "$(uname -s)" != "Linux" ]; then
        echo "Warning: host firewall isolation only runs on Linux; skipping." >&2
        return 0
    fi
    if [ "$action" = "remove" ] && ! ip link show br-ctf-lab >/dev/null 2>&1; then
        return 0
    fi
    local runner=(sudo bash -s -- "$action")
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        runner=(bash -s -- "$action")
    else
        echo "==> Applying/removing ctf-lab-net firewall isolation (may prompt for sudo)..."
    fi
    "${runner[@]}" <<'EOF'
set -euo pipefail
action="$1"
IPT=""
for bin in /usr/bin/iptables-nft /usr/bin/iptables-legacy /usr/bin/iptables iptables; do
    if command -v "$bin" >/dev/null 2>&1 && "$bin" -L DOCKER-USER -n >/dev/null 2>&1; then
        IPT="$bin"
        break
    fi
done
if [ -z "$IPT" ]; then
    echo "ERROR: Could not find iptables backend with DOCKER-USER chain." >&2
    exit 1
fi
if [ "$action" = "apply" ]; then
    modprobe br_netfilter 2>/dev/null || true
    sysctl -qw net.bridge.bridge-nf-call-iptables=1 2>/dev/null || true
    if [ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo 0)" != "1" ]; then
        echo "ERROR: net.bridge.bridge-nf-call-iptables must be 1 for student isolation." >&2
        exit 1
    fi
    "$IPT" -N CTF-LAB-ISOLATION 2>/dev/null || true
    "$IPT" -F CTF-LAB-ISOLATION
    "$IPT" -A CTF-LAB-ISOLATION -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.10 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.11 -p tcp --dport 5000 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.12 -d 10.10.10.128/25 -p tcp --dport 7681 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -j DROP
    if ! "$IPT" -C DOCKER-USER -i br-ctf-lab -o br-ctf-lab -j CTF-LAB-ISOLATION 2>/dev/null; then
        "$IPT" -I DOCKER-USER 1 -i br-ctf-lab -o br-ctf-lab -j CTF-LAB-ISOLATION
    fi
elif [ "$action" = "remove" ]; then
    while "$IPT" -D DOCKER-USER -i br-ctf-lab -o br-ctf-lab -j CTF-LAB-ISOLATION 2>/dev/null; do :; done
    "$IPT" -F CTF-LAB-ISOLATION 2>/dev/null || true
    "$IPT" -X CTF-LAB-ISOLATION 2>/dev/null || true
fi
EOF
}

prepare() {
    start_podman_socket_if_needed
    ensure_env
    mkdir -p "$(db_dir)"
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
    mkdir -p "$(db_dir)"
    if ! docker image inspect ctf-student-shell:latest >/dev/null 2>&1; then
        echo "==> Building per-student CLI workspace image..."
        docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    fi
    echo "==> Starting containers (using cached/built images)..."
    docker compose up -d
    lab_firewall apply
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
    lab_firewall remove
    docker compose down
}

reset() {
    echo "==> Restarting recon and webapp (preserving CTFd scores)..."
    docker compose restart recon webapp
    python3 selftest.py
    print_cheatsheet
}

wipe() {
    local target
    target="$(db_dir)"
    read -r -p "Wipe ALL CTFd scores, accounts, uploads, DB folder (${target}), and .env? [y/N] " reply
    case "$reply" in
        [yY]|[yY][eE][sS])
            cleanup_student_shells
            lab_firewall remove
            docker compose down -v
            if [ -e "$target" ]; then
                if [ -z "$target" ] || [ "$target" = "/" ] || [ "$target" = "." ] || [ "$target" = ".." ]; then
                    echo "Refusing to remove unsafe DB path: ${target}" >&2
                    exit 1
                fi
                rm -rf "$target" 2>/dev/null || {
                    echo "Could not remove ${target} (likely owned by MariaDB UID 999); run: sudo rm -rf ${target}" >&2
                    exit 1
                }
            fi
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
    dashboard) python3 dashboard.py "${@:2}" ;;
    *)
        echo "Usage: $0 {prepare|up|down|reset|wipe|status|test|dashboard}"
        exit 1
        ;;
esac

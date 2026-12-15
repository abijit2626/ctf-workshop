#!/usr/bin/env bash
# One-command event control: prepare offline images, start stack, self-test,
# interactively set up/sync CTFd, and print the participant cheat sheet.
set -euo pipefail
cd "$(dirname "$0")"

CMD="${1:-up}"
DASHBOARD_DIR="${XDG_RUNTIME_DIR:-./.data}"
DASHBOARD_PID_FILE="${DASHBOARD_DIR}/tinkerhub-ctf-dashboard.pid"
DASHBOARD_LOG_FILE="${DASHBOARD_DIR}/tinkerhub-ctf-dashboard.log"

start_podman_socket_if_needed() {
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl --user list-unit-files podman.socket >/dev/null 2>&1; then
            systemctl --user start podman.socket 2>/dev/null || true
        fi
    fi
}

lan_ip() {
    local ip
    # PUBLIC_HOST (env or .env) overrides auto-detection, e.g. a cloud server's
    # public IP or DNS name, or a WSL2 host's Windows LAN IP.
    ip="$(env_val PUBLIC_HOST)"
    if [ -n "$ip" ]; then
        echo "$ip"
        return 0
    fi
    ip="$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' || true)"
    if [ -z "$ip" ]; then
        ip="$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}' || true)"
    fi
    echo "${ip:-127.0.0.1}"
}

env_val() {
    local key="$1"
    local val="${!key:-}"
    if [ -z "$val" ] && [ -f .env ]; then
        val="$(grep -E "^${key}=" .env | tail -n1 | cut -d= -f2- || true)"
    fi
    echo "$val"
}

db_dir() {
    local dir
    dir="$(env_val CTFD_DB_DIR)"
    echo "${dir:-./.data/mysql}"
}

dc() {
    if [ -n "$(env_val CLOUDFLARE_TUNNEL_TOKEN)" ]; then
        docker compose -f docker-compose.yml -f docker-compose.tunnel.yml "$@"
    else
        docker compose "$@"
    fi
}

ensure_env() {
    if [ ! -f .env ]; then
        local data_dir
        data_dir="$(db_dir)"
        if [ -e "${data_dir}/ibdata1" ] || [ -d "${data_dir}/mysql" ]; then
            echo "ERROR: ${data_dir} already contains MariaDB data, but event/.env is missing." >&2
            echo "Restore event/.env or run './event.sh wipe' before starting fresh." >&2
            exit 1
        fi
        local secret db_pass db_root_pass spawner_secret
        secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
        db_pass="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
        db_root_pass="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
        spawner_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
        (
            umask 077
            cat > .env <<EOF
CTFD_SECRET_KEY=${secret}
CTFD_DB_PASSWORD=${db_pass}
CTFD_DB_ROOT_PASSWORD=${db_root_pass}
SPAWNER_SECRET=${spawner_secret}
EOF
        )
        chmod 600 .env
        echo "==> Generated event/.env with fresh CTFd and spawner secrets."
    elif ! grep -q '^SPAWNER_SECRET=' .env; then
        local spawner_secret
        spawner_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
        (
            umask 077
            printf 'SPAWNER_SECRET=%s\n' "$spawner_secret" >> .env
        )
        chmod 600 .env
        echo "==> Added SPAWNER_SECRET to existing event/.env."
    fi
}

print_cheatsheet() {
    local ip ctfd_pub portal_pub shell_pub intranet_pub nightingale_pub
    ip="$(lan_ip)"
    ctfd_pub="$(env_val CTFD_PUBLIC_URL)"
    portal_pub="$(env_val PORTAL_PUBLIC_URL)"
    shell_pub="$(env_val SHELL_PUBLIC_URL)"
    intranet_pub="$(env_val INTRANET_PUBLIC_URL)"
    nightingale_pub="$(env_val NIGHTINGALE_PUBLIC_URL)"
    echo ""
    echo "=================================================================="
    echo " EVENT READY - give participants this:"
    echo "=================================================================="
    echo " CTFd scoreboard:               http://${ip}:8000"
    echo " Operations board (Set 1 & 2):  http://${ip}:8001/operations"
    echo " Web portal + stego downloads:  http://${ip}:5000"
    echo " Browser terminal (CLI):        http://${ip}:7681/shell/"
    echo " Network Recon target:          10.10.10.10 (browser CLI) / ${ip} (LAN)"
    echo "   ports: 2121, 9200, 7331, 2100, 4444, 8080, 5151"
    echo " Operations targets:            10.10.10.13..16 (CLI) / ${ip}"
    echo "   corp file share (nc):        10.10.10.13:10021 / ${ip}:10021 (Set 1)"
    echo "   corp intranet (web):         http://${ip}:10080  (CLI: 10.10.10.14:10080)"
    echo "   ops server (ssh):            10.10.10.15:10022 / ${ip}:10022 (Set 2)"
    echo "   Nightingale portal (web):    http://${ip}:10090  (CLI: 10.10.10.16:10090)"
    echo " Ops dashboard (local-only):    http://127.0.0.1:9090"
    if [ -n "$ctfd_pub" ] || [ -n "$portal_pub" ]; then
        echo "------------------------------------------------------------------"
        [ -n "$ctfd_pub" ] && echo " Public CTFd (Cloudflare):      ${ctfd_pub%/}"
        [ -n "$portal_pub" ] && echo " Public Portal (Cloudflare):    ${portal_pub%/}"
        [ -n "$intranet_pub" ] && echo " Public Intranet (Cloudflare):  ${intranet_pub%/}"
        [ -n "$nightingale_pub" ] && echo " Public Nightingale (Cloudflare): ${nightingale_pub%/}"
        if [ -n "$shell_pub" ]; then
            echo " Public Terminal (Cloudflare):  ${shell_pub%/}/"
        elif [ -n "$ctfd_pub" ]; then
            echo " Public Terminal (Cloudflare):  ${ctfd_pub%/}/shell/"
        fi
    fi
    echo "=================================================================="
    echo ""
}

cleanup_student_shells() {
    docker ps -aq --filter label=ctf.role=student-shell | xargs -r docker rm -f >/dev/null 2>&1 || true
}

open_url() {
    local url="$1"
    if command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        if [ "${EUID:-$(id -u)}" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
            sudo -u "$SUDO_USER" DISPLAY="${DISPLAY:-}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
                nohup xdg-open "$url" >/dev/null 2>&1 &
        else
            nohup xdg-open "$url" >/dev/null 2>&1 &
        fi
    elif command -v open >/dev/null 2>&1; then
        open "$url" >/dev/null 2>&1 &
    fi
}

start_dashboard_bg() {
    local url="http://127.0.0.1:9090"
    if ! python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:9090/", timeout=1)' >/dev/null 2>&1; then
        mkdir -p "$DASHBOARD_DIR"
        nohup python3 dashboard.py >"$DASHBOARD_LOG_FILE" 2>&1 </dev/null &
        echo "$!" > "$DASHBOARD_PID_FILE"
        for _ in $(seq 1 15); do
            if python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:9090/", timeout=1)' >/dev/null 2>&1; then
                break
            fi
            sleep 0.2
        done
    fi
    open_url "$url"
}

stop_dashboard_bg() {
    if [ -f "$DASHBOARD_PID_FILE" ]; then
        local pid
        pid="$(cat "$DASHBOARD_PID_FILE" 2>/dev/null || true)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            if ps -p "$pid" -o args= 2>/dev/null | grep -q "dashboard.py"; then
                kill "$pid" 2>/dev/null || true
            fi
        fi
        rm -f "$DASHBOARD_PID_FILE"
    fi
}

lab_firewall() {
    local action="$1"
    if [ "$(uname -s)" != "Linux" ]; then
        echo "Warning: ctf-lab-net sets enable_icc=false; without Linux DOCKER-USER rules, browser terminals will time out." >&2
        return 0
    fi
    if [ "$action" = "remove" ] && ! ip link show br-ctf-lab >/dev/null 2>&1 && ! ip link show br-corp-ops >/dev/null 2>&1; then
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
    sysctl -qw net.ipv6.conf.br-ctf-lab.disable_ipv6=1 2>/dev/null || true
    "$IPT" -N CTF-LAB-ISOLATION 2>/dev/null || true
    "$IPT" -F CTF-LAB-ISOLATION
    "$IPT" -A CTF-LAB-ISOLATION -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.10 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.11 -p tcp --dport 5000 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.13 -p tcp --dport 10021 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.14 -p tcp --dport 10080 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.15 -p tcp --dport 10022 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.128/25 -d 10.10.10.16 -p tcp --dport 10090 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -s 10.10.10.12 -d 10.10.10.128/25 -p tcp --dport 7681 -j ACCEPT
    "$IPT" -A CTF-LAB-ISOLATION -j DROP
    if ! "$IPT" -C DOCKER-USER -i br-ctf-lab -o br-ctf-lab -j CTF-LAB-ISOLATION 2>/dev/null; then
        "$IPT" -I DOCKER-USER 1 -i br-ctf-lab -o br-ctf-lab -j CTF-LAB-ISOLATION
    fi
    if ! "$IPT" -C DOCKER-USER -i br-ctf-lab ! -o br-ctf-lab -s 10.10.10.128/25 -j DROP 2>/dev/null; then
        "$IPT" -I DOCKER-USER 2 -i br-ctf-lab ! -o br-ctf-lab -s 10.10.10.128/25 -j DROP
    fi
    "$IPT" -N CTF-LAB-INPUT 2>/dev/null || true
    "$IPT" -F CTF-LAB-INPUT
    "$IPT" -A CTF-LAB-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -A CTF-LAB-INPUT -s 10.10.10.128/25 -j DROP
    if ! "$IPT" -C INPUT -i br-ctf-lab -j CTF-LAB-INPUT 2>/dev/null; then
        "$IPT" -I INPUT 1 -i br-ctf-lab -j CTF-LAB-INPUT
    fi
    sysctl -qw net.ipv6.conf.br-corp-ops.disable_ipv6=1 2>/dev/null || true
    "$IPT" -N CTF-OPS-EGRESS 2>/dev/null || true
    "$IPT" -F CTF-OPS-EGRESS
    "$IPT" -A CTF-OPS-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$IPT" -A CTF-OPS-EGRESS -j DROP
    if ! "$IPT" -C DOCKER-USER -i br-corp-ops -j CTF-OPS-EGRESS 2>/dev/null; then
        "$IPT" -I DOCKER-USER 3 -i br-corp-ops -j CTF-OPS-EGRESS
    fi
    if ! "$IPT" -C INPUT -i br-corp-ops -j CTF-OPS-EGRESS 2>/dev/null; then
        "$IPT" -I INPUT 2 -i br-corp-ops -j CTF-OPS-EGRESS
    fi
elif [ "$action" = "remove" ]; then
    while "$IPT" -D INPUT -i br-corp-ops -j CTF-OPS-EGRESS 2>/dev/null; do :; done
    while "$IPT" -D DOCKER-USER -i br-corp-ops -j CTF-OPS-EGRESS 2>/dev/null; do :; done
    "$IPT" -F CTF-OPS-EGRESS 2>/dev/null || true
    "$IPT" -X CTF-OPS-EGRESS 2>/dev/null || true
    while "$IPT" -D INPUT -i br-ctf-lab -j CTF-LAB-INPUT 2>/dev/null; do :; done
    "$IPT" -F CTF-LAB-INPUT 2>/dev/null || true
    "$IPT" -X CTF-LAB-INPUT 2>/dev/null || true
    while "$IPT" -D DOCKER-USER -i br-ctf-lab ! -o br-ctf-lab -s 10.10.10.128/25 -j DROP 2>/dev/null; do :; done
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
    if [ -n "$(env_val CLOUDFLARE_TUNNEL_TOKEN)" ]; then
        echo "==> Pulling CTFd, MariaDB, Redis, and Cloudflared images..."
        dc pull ctfd db cache cloudflared
    else
        echo "==> Pulling CTFd, MariaDB, and Redis images..."
        dc pull ctfd db cache
    fi
    echo "==> Building recon, webapp, board, corp targets, shell-launcher, and shell-spawner images..."
    dc build recon webapp board corp-fileshare corp-intranet corp-ops corp-portal shell-launcher shell-spawner
    echo "==> Building per-student CLI workspace image..."
    docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    echo "Offline cache ready. Run './event.sh up' on event day."
}

up() {
    local ip ctfd_pub portal_pub shell_pub
    ip="$(lan_ip)"
    start_podman_socket_if_needed
    ensure_env
    mkdir -p "$(db_dir)"
    if ! docker image inspect ctf-student-shell:latest >/dev/null 2>&1; then
        echo "==> Building per-student CLI workspace image..."
        docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    fi
    echo "==> Starting containers (using cached/built images)..."
    dc up -d --remove-orphans
    lab_firewall apply
    # Import before the self-test: the importer waits for CTFd and does its
    # first-time setup, and the self-test's shell login check needs a set-up CTFd.
    echo "==> Setting up / syncing CTFd challenges for ${ip}..."
    ctfd_pub="$(env_val CTFD_PUBLIC_URL)"
    portal_pub="$(env_val PORTAL_PUBLIC_URL)"
    shell_pub="$(env_val SHELL_PUBLIC_URL)"
    CTFD_PUBLIC_URL="$ctfd_pub" PORTAL_PUBLIC_URL="$portal_pub" SHELL_PUBLIC_URL="$shell_pub" \
    INTRANET_PUBLIC_URL="$(env_val INTRANET_PUBLIC_URL)" NIGHTINGALE_PUBLIC_URL="$(env_val NIGHTINGALE_PUBLIC_URL)" \
        python3 ctfd-import/import_ctfd.py "$ip" "http://localhost:8000"
    echo "==> Running self-test (33 challenges + Operations + CTFd)..."
    if ! python3 selftest.py; then
        echo ""
        echo "Self-test FAILED - do not run the event yet. See failures above."
        echo "Try: docker compose logs, then './event.sh down && ./event.sh up'"
        exit 1
    fi
    start_dashboard_bg
    print_cheatsheet
}

wait_quick_tunnel_url() {
    local service="$1"
    local url=""
    for _ in $(seq 1 30); do
        url="$(docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml logs --no-color "$service" 2>&1 \
            | grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -n1 || true)"
        if [ -n "$url" ]; then
            echo "$url"
            return 0
        fi
        sleep 1
    done
    return 1
}

quick_tunnel() {
    local ip ctf_url portal_url intranet_url nightingale_url
    ip="$(lan_ip)"
    start_podman_socket_if_needed
    ensure_env
    mkdir -p "$(db_dir)"
    if ! docker image inspect ctf-student-shell:latest >/dev/null 2>&1; then
        echo "==> Building per-student CLI workspace image..."
        docker build -t ctf-student-shell:latest -f shell/workspace/Dockerfile .
    fi
    echo "==> Starting stack with Cloudflare Quick Tunnels (no domain needed)..."
    docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml up -d
    lab_firewall apply
    echo "==> Waiting for trycloudflare.com URLs..."
    ctf_url="$(wait_quick_tunnel_url tunnel-ctf)" || {
        echo "ERROR: Could not read URL from tunnel-ctf logs. Check: docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml logs tunnel-ctf" >&2
        exit 1
    }
    portal_url="$(wait_quick_tunnel_url tunnel-portal)" || {
        echo "ERROR: Could not read URL from tunnel-portal logs. Check: docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml logs tunnel-portal" >&2
        exit 1
    }
    intranet_url="$(wait_quick_tunnel_url tunnel-intranet)" || {
        echo "ERROR: Could not read URL from tunnel-intranet logs. Check: docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml logs tunnel-intranet" >&2
        exit 1
    }
    nightingale_url="$(wait_quick_tunnel_url tunnel-nightingale)" || {
        echo "ERROR: Could not read URL from tunnel-nightingale logs. Check: docker compose -f docker-compose.yml -f docker-compose.quick-tunnel.yml logs tunnel-nightingale" >&2
        exit 1
    }
    echo "==> Setting up / syncing CTFd challenges for ${ctf_url}..."
    CTFD_PUBLIC_URL="$ctf_url" PORTAL_PUBLIC_URL="$portal_url" \
    INTRANET_PUBLIC_URL="$intranet_url" NIGHTINGALE_PUBLIC_URL="$nightingale_url" \
        python3 ctfd-import/import_ctfd.py "$ip" "http://localhost:8000"
    echo "==> Running self-test (33 challenges + Operations + CTFd)..."
    if ! python3 selftest.py; then
        echo ""
        echo "Self-test FAILED - do not run the event yet. See failures above."
        echo "Try: docker compose logs, then './event.sh down && ./event.sh quick-tunnel'"
        exit 1
    fi
    start_dashboard_bg
    CTFD_PUBLIC_URL="$ctf_url" PORTAL_PUBLIC_URL="$portal_url" \
    INTRANET_PUBLIC_URL="$intranet_url" NIGHTINGALE_PUBLIC_URL="$nightingale_url" print_cheatsheet
}

down() {
    echo "==> Stopping containers..."
    cleanup_student_shells
    stop_dashboard_bg
    lab_firewall remove
    dc down --remove-orphans
}

reset() {
    echo "==> Restarting recon, webapp, and corp targets (preserving CTFd scores)..."
    dc restart recon webapp corp-fileshare corp-intranet corp-ops corp-portal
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
            stop_dashboard_bg
            lab_firewall remove
            dc down -v --remove-orphans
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
    dc ps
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
    dashboard) python3 dashboard.py --open "${@:2}" ;;
    quick-tunnel) quick_tunnel ;;
    *)
        echo "Usage: $0 {prepare|up|down|reset|wipe|status|test|dashboard|quick-tunnel}"
        exit 1
        ;;
esac

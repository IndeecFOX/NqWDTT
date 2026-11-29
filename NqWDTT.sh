#!/usr/bin/env bash
# WDTT two-VPS WireGuard exit setup for Debian 13
# Usage: bash wdtt-chain-setup.sh keygen | entry | exit
set -Eeuo pipefail

SCRIPT_VERSION="1.2"
WG_IF="wg-exit"
WG_PORT_DEFAULT="51820"
WG_KEY="/etc/wireguard/wg-exit.key"
WG_CONF="/etc/wireguard/${WG_IF}.conf"
TABLE="200"
PREF_A="10000"
PREF_B="10001"

log() { printf '\n[+] %s\n' "$*"; }
warn() { printf '\n[!] %s\n' "$*" >&2; }
die() { printf '\n[ОШИБКА] %s\n' "$*" >&2; exit 1; }

need_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || die "Запусти от root: sudo bash $0 ..."; }

ask() {
    local prompt="$1" default="${2:-}" value
    if [[ -n "$default" ]]; then
        read -r -p "$prompt [$default]: " value
        printf '%s' "${value:-$default}"
    else
        read -r -p "$prompt: " value
        printf '%s' "$value"
    fi
}

valid_ipv4() {
    local ip="$1" IFS=.
    local -a octets
    read -r -a octets <<< "$ip"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    local o
    for o in "${octets[@]}"; do
        [[ "$o" =~ ^[0-9]{1,3}$ ]] || return 1
        ((10#$o <= 255)) || return 1
    done
}

install_packages() {
    log "Установка WireGuard и iptables"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y wireguard-tools iptables iproute2 ca-certificates
    command -v wg >/dev/null || die "Не найден wg после установки"
    command -v iptables >/dev/null || die "Не найден iptables после установки"
}

ensure_key() {
    install -d -m 700 /etc/wireguard
    if [[ ! -s "$WG_KEY" ]]; then
        umask 077
        wg genkey > "$WG_KEY"
        chmod 600 "$WG_KEY"
        log "Создан новый приватный ключ: $WG_KEY"
    else
        log "Используется уже существующий ключ: $WG_KEY"
    fi
    local pub
    pub="$(wg pubkey < "$WG_KEY")"
    printf '\nПУБЛИЧНЫЙ КЛЮЧ ЭТОГО СЕРВЕРА:\n%s\n\n' "$pub"
}

backup_file() {
    local f="$1"
    if [[ -e "$f" ]]; then
        cp -a "$f" "${f}.backup.$(date +%Y%m%d-%H%M%S)"
    fi
}

write_entry_routing_script() {
    local if_a="$1" if_b="$2" net_a="$3" net_b="$4"
    cat > /usr/local/sbin/wdtt-routing-firewall <<EOF2
#!/usr/bin/env bash
set -Eeuo pipefail
WG_IF="${WG_IF}"
IF_A="${if_a}"
IF_B="${if_b}"
NET_A="${net_a}"
NET_B="${net_b}"
TABLE="${TABLE}"
PREF_A="${PREF_A}"
PREF_B="${PREF_B}"

# qWDTT creates its TUN devices asynchronously; wait for both TUNs and WireGuard.
ready=0
for ((i=1; i<=90; i++)); do
    if ip link show "\$WG_IF" >/dev/null 2>&1 &&
       ip link show "\$IF_A" >/dev/null 2>&1 &&
       ip link show "\$IF_B" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
(( ready == 1 )) || { echo "Timed out waiting for \$WG_IF, \$IF_A, \$IF_B" >&2; exit 1; }

# Client-only policy routing. Main table/default route of this VPS is untouched.
ip route replace "\$NET_A" dev "\$IF_A" table "\$TABLE"
ip route replace "\$NET_B" dev "\$IF_B" table "\$TABLE"
ip route replace default dev "\$WG_IF" metric 10 table "\$TABLE"
ip route replace unreachable default metric 42760 table "\$TABLE"

while ip rule del priority "\$PREF_A" 2>/dev/null; do :; done
while ip rule del priority "\$PREF_B" 2>/dev/null; do :; done
ip rule add priority "\$PREF_A" from "\$NET_A" table "\$TABLE"
ip rule add priority "\$PREF_B" from "\$NET_B" table "\$TABLE"

# Strict kill switch: packets from client subnets may leave only via WireGuard.
iptables -N WDTT_WG_GUARD 2>/dev/null || true
iptables -F WDTT_WG_GUARD
iptables -A WDTT_WG_GUARD -s "\$NET_A" ! -o "\$WG_IF" -j DROP
iptables -A WDTT_WG_GUARD -s "\$NET_B" ! -o "\$WG_IF" -j DROP
iptables -A WDTT_WG_GUARD -j RETURN
while iptables -C FORWARD -j WDTT_WG_GUARD 2>/dev/null; do
    iptables -D FORWARD -j WDTT_WG_GUARD
done
iptables -I FORWARD 1 -j WDTT_WG_GUARD

# Explicitly allow client traffic into the tunnel and established return traffic.
for NET in "\$NET_A" "\$NET_B"; do
    iptables -C FORWARD -s "\$NET" -o "\$WG_IF" -j ACCEPT 2>/dev/null ||
        iptables -I FORWARD 2 -s "\$NET" -o "\$WG_IF" -j ACCEPT
    iptables -C FORWARD -i "\$WG_IF" -d "\$NET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null ||
        iptables -I FORWARD 2 -i "\$WG_IF" -d "\$NET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done

# IPv6 forwarding from qWDTT client interfaces is intentionally blocked.
for IFACE in "\$IF_A" "\$IF_B"; do
    ip6tables -C FORWARD -i "\$IFACE" -j DROP 2>/dev/null ||
        ip6tables -I FORWARD 1 -i "\$IFACE" -j DROP
done
EOF2
    chmod 700 /usr/local/sbin/wdtt-routing-firewall
}

setup_keygen() {
    need_root
    install_packages
    ensure_key
    cat <<'EOF2'
Скопируй публичный ключ этого сервера.
На втором VPS выполни ту же команду keygen, чтобы получить его публичный ключ.
Приватный ключ никому не отправляй.
EOF2
}

setup_entry() {
    need_root
    [[ -f /etc/systemd/system/wdtt.service ]] || die "Не найден /etc/systemd/system/wdtt.service. Сначала установи и запусти qWDTT на этом сервере."
    install_packages
    ensure_key

    local exit_ip exit_pub port if_a if_b net_a net_b
    exit_ip="$(ask 'Публичный IPv4 выходного VPS')"
    valid_ipv4 "$exit_ip" || die "Некорректный IPv4: $exit_ip"
    exit_pub="$(ask 'Публичный ключ выходного VPS (Enter, если ещё не получил)')"
    if [[ -z "$exit_pub" ]]; then
        cat <<EOF2

Ключ этого ENTRY уже создан и сохранён.
Скопируй показанный выше ПУБЛИЧНЫЙ КЛЮЧ ENTRY.
Теперь настрой EXIT, вставив туда ключ ENTRY. Затем снова запусти этот скрипт,
выбери ENTRY и введи публичный ключ EXIT — настройка завершится.
EOF2
        return 0
    fi
    [[ "$exit_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "Похоже, публичный ключ WireGuard введён неверно"
    port="$(ask 'UDP-порт WireGuard на выходном VPS' "$WG_PORT_DEFAULT")"
    [[ "$port" =~ ^[0-9]+$ ]] && ((port > 0 && port < 65536)) || die "Некорректный порт"

    if_a="$(ask 'Имя первого интерфейса qWDTT' 'wdtt0')"
    net_a="$(ask 'Подсеть первого интерфейса' '10.66.0.0/16')"
    if_b="$(ask 'Имя RAW-интерфейса qWDTT' 'wdttraw0')"
    net_b="$(ask 'Подсеть RAW-интерфейса' '10.70.0.0/16')"
    [[ "$if_a" =~ ^[a-zA-Z0-9_.-]+$ && "$if_b" =~ ^[a-zA-Z0-9_.-]+$ ]] || die "Некорректное имя интерфейса"

    local entry_pub
    entry_pub="$(wg pubkey < "$WG_KEY")"
    backup_file "$WG_CONF"
    cat > "$WG_CONF" <<EOF2
[Interface]
Address = 10.200.0.1/30
PrivateKey = $(cat "$WG_KEY")
MTU = 1380
Table = off

[Peer]
PublicKey = $exit_pub
Endpoint = $exit_ip:$port
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF2
    chmod 600 "$WG_CONF"

    write_entry_routing_script "$if_a" "$if_b" "$net_a" "$net_b"

    backup_file /etc/systemd/system/wdtt-routing-firewall.service
    cat > /etc/systemd/system/wdtt-routing-firewall.service <<'EOF2'
[Unit]
Description=WDTT client routing through WireGuard exit
Wants=network-online.target wg-quick@wg-exit.service wdtt.service
After=network-online.target wg-quick@wg-exit.service wdtt.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wdtt-routing-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF2

    install -d /etc/systemd/system/wdtt.service.d /etc/systemd/system/wg-quick@wg-exit.service.d
    backup_file /etc/systemd/system/wdtt.service.d/routing-firewall.conf
    cat > /etc/systemd/system/wdtt.service.d/routing-firewall.conf <<'EOF2'
[Service]
ExecStartPost=-/usr/local/sbin/wdtt-routing-firewall
EOF2
    backup_file /etc/systemd/system/wg-quick@wg-exit.service.d/routing-firewall.conf
    cat > /etc/systemd/system/wg-quick@wg-exit.service.d/routing-firewall.conf <<'EOF2'
[Service]
ExecStartPost=/usr/local/sbin/wdtt-routing-firewall
EOF2

    systemctl daemon-reload
    systemctl enable wg-quick@wg-exit.service wdtt-routing-firewall.service
    # Bring up WireGuard first so qWDTT ExecStartPost can apply routes immediately.
    systemctl restart wg-quick@wg-exit.service
    systemctl restart wdtt.service
    systemctl start wdtt-routing-firewall.service || true

    printf '\n=== ENTRY VPS ГОТОВ ===\n'
    printf 'Публичный ключ ENTRY (передай его на EXIT):\n%s\n' "$entry_pub"
    printf '\nПроверь, что UDP-порт %s открыт во внешнем firewall выходного VPS.\n' "$port"
    printf 'Проверка: ip route show table %s\n' "$TABLE"
}

setup_exit() {
    need_root
    install_packages
    ensure_key

    local entry_pub port wan_if net_a net_b
    entry_pub="$(ask 'Публичный ключ входного VPS (ENTRY); Enter, если ещё не получил')"
    if [[ -z "$entry_pub" ]]; then
        cat <<EOF2

Ключ этого EXIT уже создан и сохранён.
Скопируй показанный выше ПУБЛИЧНЫЙ КЛЮЧ EXIT.
Теперь настрой ENTRY, вставив туда ключ EXIT. Затем снова запусти этот скрипт,
выбери EXIT и введи публичный ключ ENTRY — настройка завершится.
EOF2
        return 0
    fi
    [[ "$entry_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "Похоже, публичный ключ WireGuard введён неверно"
    port="$(ask 'UDP-порт WireGuard' "$WG_PORT_DEFAULT")"
    [[ "$port" =~ ^[0-9]+$ ]] && ((port > 0 && port < 65536)) || die "Некорректный порт"
    wan_if="$(ip -4 route show default | awk 'NR==1 {print $5}')"
    [[ -n "$wan_if" ]] || die "Не удалось определить внешний интерфейс по default route"
    wan_if="$(ask 'Внешний интерфейс для выхода в интернет' "$wan_if")"
    net_a="$(ask 'Подсеть первого интерфейса qWDTT' '10.66.0.0/16')"
    net_b="$(ask 'Подсеть RAW-интерфейса qWDTT' '10.70.0.0/16')"

    backup_file "$WG_CONF"
    cat > "$WG_CONF" <<EOF2
[Interface]
Address = 10.200.0.2/30
ListenPort = $port
PrivateKey = $(cat "$WG_KEY")
MTU = 1380

[Peer]
PublicKey = $entry_pub
AllowedIPs = 10.200.0.1/32, $net_a, $net_b
EOF2
    chmod 600 "$WG_CONF"

    backup_file /etc/sysctl.d/99-wg-exit.conf
    cat > /etc/sysctl.d/99-wg-exit.conf <<'EOF2'
net.ipv4.ip_forward = 1
EOF2
    sysctl --system >/dev/null

    cat > /usr/local/sbin/wg-exit-firewall <<EOF2
#!/usr/bin/env bash
set -Eeuo pipefail
WG_IF="${WG_IF}"
WAN_IF="${wan_if}"
WG_PORT="${port}"
NET_A="${net_a}"
NET_B="${net_b}"

sysctl -w net.ipv4.ip_forward=1 >/dev/null
iptables -C INPUT -p udp --dport "\$WG_PORT" -j ACCEPT 2>/dev/null ||
    iptables -I INPUT 1 -p udp --dport "\$WG_PORT" -j ACCEPT
for NET in "\$NET_A" "\$NET_B"; do
    iptables -C FORWARD -i "\$WG_IF" -o "\$WAN_IF" -s "\$NET" -j ACCEPT 2>/dev/null ||
        iptables -I FORWARD 1 -i "\$WG_IF" -o "\$WAN_IF" -s "\$NET" -j ACCEPT
    iptables -t nat -C POSTROUTING -s "\$NET" -o "\$WAN_IF" -j MASQUERADE 2>/dev/null ||
        iptables -t nat -A POSTROUTING -s "\$NET" -o "\$WAN_IF" -j MASQUERADE
done
iptables -C FORWARD -i "\$WAN_IF" -o "\$WG_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null ||
    iptables -I FORWARD 1 -i "\$WAN_IF" -o "\$WG_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
EOF2
    chmod 700 /usr/local/sbin/wg-exit-firewall

    backup_file /etc/systemd/system/wg-exit-firewall.service
    cat > /etc/systemd/system/wg-exit-firewall.service <<'EOF2'
[Unit]
Description=WireGuard exit node firewall and NAT
Wants=network-online.target wg-quick@wg-exit.service
After=network-online.target wg-quick@wg-exit.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wg-exit-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF2

    systemctl daemon-reload
    systemctl enable wg-quick@wg-exit.service wg-exit-firewall.service
    systemctl restart wg-quick@wg-exit.service
    systemctl restart wg-exit-firewall.service

    printf '\n=== EXIT VPS ГОТОВ ===\n'
    printf 'UDP-порт: %s\nВнешний интерфейс: %s\n' "$port" "$wan_if"
    printf 'Не забудь разрешить UDP/%s в панели firewall хостинг-провайдера.\n' "$port"
    printf 'Проверка: wg show %s\n' "$WG_IF"
}

setup_check() {
    need_root
    printf '\n========== ОБЩЕЕ СОСТОЯНИЕ ==========\n'
    echo "Хост: $(hostname)"
    echo "IPv4 default route:"
    ip -4 route show default || true
    printf '\nWireGuard interface:\n'
    if ip link show "$WG_IF" >/dev/null 2>&1; then
        wg show "$WG_IF" || true
    else
        echo "$WG_IF не создан"
    fi
    printf '\nWDTT interfaces:\n'
    for i in wdtt0 wdttraw0; do
        ip -brief address show "$i" 2>/dev/null || echo "$i не найден"
    done
    printf '\nRouting table %s:\n' "$TABLE"
    ip route show table "$TABLE" 2>/dev/null || true
    printf '\nPolicy rules:\n'
    ip rule show | grep -E "($PREF_A|$PREF_B)" || echo "Правила WDTT не найдены"
    printf '\nKill Switch chain:\n'
    iptables -S WDTT_WG_GUARD 2>/dev/null || echo "Цепочка WDTT_WG_GUARD отсутствует (это нормально на EXIT)"
    printf '\nСервисы:\n'
    systemctl --no-pager --full status wg-quick@wg-exit.service 2>/dev/null | sed -n '1,5p' || true
    systemctl --no-pager --full status wdtt.service 2>/dev/null | sed -n '1,5p' || true
    systemctl --no-pager --full status wg-exit-firewall.service 2>/dev/null | sed -n '1,5p' || true
}

usage() {
    cat <<EOF2
WDTT two-VPS setup v${SCRIPT_VERSION}

Запусти без параметров для интерактивного меню:
  bash $0

Также доступны команды:
  bash $0 entry    — настроить входной сервер с qWDTT
  bash $0 exit     — настроить выходной сервер
  bash $0 check    — проверить состояние конфигурации

Ключ WireGuard создаётся автоматически при выборе ENTRY или EXIT.
Если ключ второго сервера ещё неизвестен, нажми Enter на запросе ключа:
скрипт сохранит локальный ключ и подскажет следующий шаг.

Переноси между серверами только публичные ключи. Приватные ключи не копируй.
EOF2
}

interactive_menu() {
    echo
    echo "=========================================="
    echo "       WDTT — настройка двух VPS"
    echo "=========================================="
    echo "На каком сервере запущен скрипт?"
    echo "  1) ENTRY — входной сервер (на нём установлен qWDTT)"
    echo "  2) EXIT  — выходной сервер (через него клиенты выходят в интернет)"
    echo "  3) Проверить текущую конфигурацию"
    echo "  0) Выход"
    echo
    local choice
    read -r -p "Выбери пункт [0-3]: " choice
    case "$choice" in
        1) setup_entry ;;
        2) setup_exit ;;
        3) setup_check ;;
        0) echo "Выход." ;;
        *) die "Неизвестный пункт меню" ;;
    esac
}

case "${1:-}" in
    keygen) setup_keygen ;;
    entry) setup_entry ;;
    exit) setup_exit ;;
    check) setup_check ;;
    help|-h|--help) usage ;;
    "") interactive_menu ;;
    *) usage; exit 2 ;;
esac

#!/usr/bin/env bash
# WDTT routing setup for Debian 13: WireGuard EXIT or local Xray TPROXY
# Usage: bash wdtt-chain-setup.sh keygen | entry | exit
set -Eeuo pipefail

SCRIPT_VERSION="2.9.2"
WG_IF="wg-exit"
WG_PORT_DEFAULT="51820"
WG_KEY="/etc/wireguard/wg-exit.key"
WG_CONF="/etc/wireguard/${WG_IF}.conf"
TABLE="200"
KEY_CREATED=0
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
    apt-get install -y wireguard-tools iptables iproute2 ca-certificates python3
    command -v wg >/dev/null || die "Не найден wg после установки"
    command -v iptables >/dev/null || die "Не найден iptables после установки"
}

ensure_key() {
    install -d -m 700 /etc/wireguard
    if [[ ! -s "$WG_KEY" ]]; then
        umask 077
        wg genkey > "$WG_KEY"
        chmod 600 "$WG_KEY"
        KEY_CREATED=1
        log "Создан новый приватный ключ: $WG_KEY"
    else
        log "Используется уже существующий ключ: $WG_KEY"
    fi
}

backup_file() {
    local f="$1"
    if [[ -e "$f" ]]; then
        cp -a "$f" "${f}.backup.$(date +%Y%m%d-%H%M%S)"
    fi
}

restore_or_remove() {
    local f="$1" latest
    latest="$(ls -1t "${f}.backup."* 2>/dev/null | head -n1 || true)"
    if [[ -n "$latest" ]]; then
        rm -rf "$f"
        mkdir -p "$(dirname "$f")"
        cp -a "$latest" "$f"
        log "Восстановлен предыдущий файл: $f"
    else
        rm -rf "$f"
        log "Удалён созданный скриптом файл: $f"
    fi
}

wait_for_public_key() {
    local prompt="$1" value
    while true; do
        read -r -p "$prompt: " value
        if [[ "$value" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
            printf '%s' "$value"
            return 0
        fi
        warn "Неверный формат публичного ключа WireGuard. Попробуй ещё раз."
    done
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


# --- Local Xray TPROXY mode -------------------------------------------------
XRAY_DB="/etc/x-ui/x-ui.db"
XRAY_CONFIG="/usr/local/x-ui/bin/config.json"
XRAY_SERVICE="x-ui.service"
XRAY_HELPER="/usr/local/sbin/wdtt-xray-template.py"
XRAY_IN_TAG="in-12345-tcpudp"
XRAY_PORT="12345"
XRAY_MARK="0x100"
XRAY_MASK="0x100"
XRAY_TABLE="100"
XRAY_PREF="10990"

write_xray_template_helper() {
    cat > "$XRAY_HELPER" <<'PYXRAY'
#!/usr/bin/env python3
import json, os, shutil, sqlite3, sys, time

DB = os.environ.get("WDTT_XRAY_DB", "/etc/x-ui/x-ui.db")
CONFIG = os.environ.get("WDTT_XRAY_CONFIG", "/usr/local/x-ui/bin/config.json")
IN_TAG = os.environ.get("WDTT_XRAY_IN_TAG", "in-12345-tcpudp")
BACKUP_DIR = os.environ.get("WDTT_XRAY_BACKUP_DIR", "/var/backups/wdtt-chain-setup")


def fail(msg):
    print(msg, file=sys.stderr)
    raise SystemExit(1)


def load_runtime():
    try:
        with open(CONFIG, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        fail(f"Не удалось прочитать runtime config Xray: {e}")


def load_template(conn):
    rows = conn.execute('SELECT value FROM settings WHERE "key"=?', ("xrayTemplateConfig",)).fetchall()
    if len(rows) != 1 or not rows[0][0]:
        fail("В SQLite не найдено непустое значение settings.xrayTemplateConfig")
    try:
        obj = json.loads(rows[0][0])
    except Exception as e:
        fail(f"xrayTemplateConfig содержит некорректный JSON: {e}")
    if not isinstance(obj, dict):
        fail("xrayTemplateConfig должен быть JSON-объектом")
    return obj


def bootstrap_template(conn):
    """Seed or sanitize the 3x-ui template without duplicating DB-managed inbound.

    3x-ui generates inbounds from SQLite. Copying a generated runtime inbound
    into xrayTemplateConfig makes 3x-ui append the same inbound a second time.
    The qWDTT inbound is owned by this installer, so remove its tag from the
    template both on first bootstrap and on later runs.
    """
    columns = {r[1] for r in conn.execute("PRAGMA table_info(settings)")}
    if not {"key", "value"}.issubset(columns):
        fail("Структура таблицы settings не содержит поля key/value")

    rows = conn.execute('SELECT value FROM settings WHERE "key"=?', ("xrayTemplateConfig",)).fetchall()
    if len(rows) > 1:
        fail("В settings найдено несколько строк xrayTemplateConfig; автоматическая инициализация отменена")
    if len(rows) == 1 and rows[0][0]:
        # Preserve the user's template, but never let our DB-managed inbound
        # also live in the template: 3x-ui appends SQLite inbounds at runtime.
        try:
            existing = json.loads(rows[0][0])
        except Exception as e:
            fail(f"Существующий xrayTemplateConfig содержит некорректный JSON: {e}")
        if not isinstance(existing, dict):
            fail("Существующий xrayTemplateConfig должен быть JSON-объектом")
        inbounds = existing.get("inbounds", [])
        if inbounds is not None and not isinstance(inbounds, list):
            fail("Поле inbounds в xrayTemplateConfig должно быть массивом")
        before = len(inbounds or [])
        existing["inbounds"] = [x for x in (inbounds or [])
                                 if not (isinstance(x, dict) and x.get("tag") == IN_TAG)]
        removed = before - len(existing["inbounds"])
        if removed:
            payload = json.dumps(existing, ensure_ascii=False, indent=2)
            conn.execute('UPDATE settings SET value=? WHERE "key"=?', (payload, "xrayTemplateConfig"))
            conn.commit()
            print(f"[+] Из xrayTemplateConfig удалено дублирующееся описание inbound {IN_TAG}.", file=sys.stderr)
            return True
        return False

    runtime = load_runtime()
    if not isinstance(runtime, dict) or not isinstance(runtime.get("outbounds"), list) or not runtime["outbounds"]:
        fail("Нельзя создать xrayTemplateConfig: runtime config не содержит outbounds")
    if not any(isinstance(x, dict) and isinstance(x.get("tag"), str) and x.get("tag") for x in runtime["outbounds"]):
        fail("Нельзя создать xrayTemplateConfig: в runtime config нет outbound с tag")

    # Runtime inbounds backed by SQLite must not be copied into the template.
    # At minimum strip the dedicated qWDTT inbound that this script manages.
    runtime_inbounds = runtime.get("inbounds", [])
    if runtime_inbounds is not None and not isinstance(runtime_inbounds, list):
        fail("Нельзя создать xrayTemplateConfig: runtime inbounds должен быть массивом")
    # All inbounds persisted in 3x-ui's SQLite are generated from that table;
    # copying them into the template would duplicate them on the next launch.
    try:
        db_tags = {row[0] for row in conn.execute(
            "SELECT tag FROM inbounds WHERE tag IS NOT NULL AND tag != ''").fetchall()}
    except sqlite3.Error as e:
        fail(f"Не удалось получить теги inbound из SQLite: {e}")
    runtime["inbounds"] = [x for x in (runtime_inbounds or [])
                            if not (isinstance(x, dict) and x.get("tag") in db_tags)]
    payload = json.dumps(runtime, ensure_ascii=False, indent=2)
    if rows:
        conn.execute('UPDATE settings SET value=? WHERE "key"=?', (payload, "xrayTemplateConfig"))
    else:
        conn.execute('INSERT INTO settings ("key", value) VALUES (?, ?)', ("xrayTemplateConfig", payload))
    conn.commit()

    check = conn.execute('SELECT value FROM settings WHERE "key"=?', ("xrayTemplateConfig",)).fetchall()
    if len(check) != 1 or not check[0][0]:
        fail("Не удалось создать settings.xrayTemplateConfig из runtime config")
    try:
        seeded = json.loads(check[0][0])
    except Exception as e:
        fail(f"Созданный xrayTemplateConfig не читается как JSON: {e}")
    if not isinstance(seeded, dict) or not isinstance(seeded.get("outbounds"), list):
        fail("Созданный xrayTemplateConfig имеет неожиданную структуру")
    print("[+] В SQLite отсутствовал Xray-шаблон: создана начальная копия из runtime config.", file=sys.stderr)
    return True


def command_sanitize_template():
    """Remove only the installer-owned inbound from a saved custom template."""
    conn = sqlite3.connect(DB, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        rows = conn.execute('SELECT value FROM settings WHERE "key"=?', ("xrayTemplateConfig",)).fetchall()
        if len(rows) == 0 or (len(rows) == 1 and not rows[0][0]):
            print("UNCHANGED")
            return
        if len(rows) != 1:
            fail("В settings найдено несколько строк xrayTemplateConfig; исправление отменено")
        try:
            obj = json.loads(rows[0][0])
        except Exception as e:
            fail(f"xrayTemplateConfig содержит некорректный JSON: {e}")
        if not isinstance(obj, dict):
            fail("xrayTemplateConfig должен быть JSON-объектом")
        inbounds = obj.get("inbounds", [])
        if inbounds is not None and not isinstance(inbounds, list):
            fail("Поле inbounds в xrayTemplateConfig должно быть массивом")
        kept = [x for x in (inbounds or [])
                if not (isinstance(x, dict) and x.get("tag") == IN_TAG)]
        removed = len(inbounds or []) - len(kept)
        if removed:
            obj["inbounds"] = kept
            save_template(conn, obj)
            print(f"[+] Из шаблона удалено {removed} дублирующееся описание inbound {IN_TAG}.", file=sys.stderr)
        print("SANITIZED" if removed else "UNCHANGED")
    finally:
        conn.close()


def command_ensure_inbound():
    """Create or normalize the dedicated qWDTT tunnel inbound in 3x-ui SQLite."""
    if not os.path.isfile(DB):
        fail(f"Не найдена база 3x-ui: {DB}")
    conn = sqlite3.connect(DB, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        columns = {r[1] for r in conn.execute("PRAGMA table_info(inbounds)")}
        required = {"id", "user_id", "enable", "remark", "listen", "port", "protocol",
                    "settings", "stream_settings", "tag", "sniffing"}
        if not required.issubset(columns):
            fail("Структура таблицы inbounds не соответствует ожидаемой схеме 3x-ui")

        by_tag = conn.execute("SELECT id, port FROM inbounds WHERE tag=?", (IN_TAG,)).fetchall()
        by_port = conn.execute("SELECT id, tag FROM inbounds WHERE port=?", (12345,)).fetchall()
        if len(by_tag) > 1:
            fail(f"В базе найдено несколько inbound с tag={IN_TAG}; исправь дубликаты вручную")
        if by_tag and any(row[0] != by_tag[0][0] for row in by_port):
            fail("Порт 12345 занят другим inbound 3x-ui; автоматическое изменение отменено")
        if not by_tag and by_port:
            fail(f"Порт 12345 уже занят inbound tag={by_port[0][1]!r}; другой inbound не изменён")

        values = {
            "enable": 1,
            "remark": IN_TAG,
            "listen": "",
            "port": 12345,
            "protocol": "tunnel",
            "settings": json.dumps({"portMap": {}, "allowedNetwork": "tcp,udp", "followRedirect": True}, separators=(",", ":")),
            "stream_settings": json.dumps({"security": "none", "sockopt": {"tproxy": "tproxy", "tcpcongestion": "bbr"}}, separators=(",", ":")),
            "tag": IN_TAG,
            "sniffing": json.dumps({"enabled": False}, separators=(",", ":")),
        }
        if by_tag:
            inbound_id = by_tag[0][0]
            current = conn.execute("SELECT " + ",".join(values) + " FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
            if current and all(current[i] == values[k] for i, k in enumerate(values)):
                print("UNCHANGED")
                return
        backup = backup_db(conn)
        conn.execute("BEGIN IMMEDIATE")
        if by_tag:
            assignments = ",".join(f"{key}=?" for key in values)
            conn.execute(f"UPDATE inbounds SET {assignments} WHERE id=?", (*values.values(), inbound_id))
            action = f"обновлён существующий inbound id={inbound_id}"
        else:
            user_row = conn.execute("SELECT user_id FROM inbounds ORDER BY id LIMIT 1").fetchone()
            user_id = user_row[0] if user_row and user_row[0] is not None else 1
            insert_values = {"user_id": user_id, "up": 0, "down": 0, "total": 0,
                             "expiry_time": 0, "traffic_reset": "never", "traffic_reset_day": 1,
                             "last_traffic_reset_time": 0}
            insert_values.update(values)
            insert_values = {k: v for k, v in insert_values.items() if k in columns}
            keys = list(insert_values)
            cur = conn.execute(f"INSERT INTO inbounds ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})",
                               tuple(insert_values[k] for k in keys))
            inbound_id = cur.lastrowid
            action = f"создан inbound id={inbound_id}"
        conn.commit()
        check = conn.execute("SELECT protocol, port, tag, settings, stream_settings, sniffing, enable FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
        if not check or check[0] != "tunnel" or check[1] != 12345 or check[2] != IN_TAG or check[6] != 1:
            fail("Проверка созданного inbound в SQLite не прошла")
        print(backup)
        print(action, file=sys.stderr)
    except Exception:
        try: conn.rollback()
        except Exception: pass
        raise
    finally:
        conn.close()


def validate_inbound():
    cfg = load_runtime()
    matches = [item for item in cfg.get("inbounds", []) if isinstance(item, dict) and item.get("tag") == IN_TAG]
    if len(matches) != 1:
        fail(f"В runtime config ожидался ровно один inbound {IN_TAG}, найдено: {len(matches)}")
    found = matches[0]
    if found.get("protocol") != "tunnel" or int(found.get("port", 0)) != 12345:
        fail(f"Inbound {IN_TAG} должен быть protocol=tunnel, port=12345")
    settings = found.get("settings", {})
    sockopt = found.get("streamSettings", {}).get("sockopt", {})
    if settings.get("followRedirect") is not True or sockopt.get("tproxy") != "tproxy":
        fail(f"Inbound {IN_TAG}: требуются settings.followRedirect=true и streamSettings.sockopt.tproxy=tproxy")
    allowed = str(settings.get("allowedNetwork", "")).lower()
    if "tcp" not in allowed or "udp" not in allowed:
        fail(f"Inbound {IN_TAG}: allowedNetwork должен включать tcp и udp")
    return found


def backup_db(conn):
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(BACKUP_DIR, f"x-ui-{stamp}-{os.getpid()}.db")
    target = sqlite3.connect(path)
    try:
        conn.backup(target)
    finally:
        target.close()
    os.chmod(path, 0o600)
    return path


def remove_managed_rule(obj):
    routing = obj.setdefault("routing", {})
    if not isinstance(routing, dict):
        fail("Поле routing в xrayTemplateConfig имеет неожиданный формат")
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        fail("Поле routing.rules в xrayTemplateConfig должно быть массивом")
    kept = []
    changed = False
    for rule in rules:
        if not isinstance(rule, dict):
            kept.append(rule)
            continue
        tags = rule.get("inboundTag")
        if isinstance(tags, list) and IN_TAG in tags:
            new_tags = [x for x in tags if x != IN_TAG]
            changed = True
            if new_tags:
                rule = dict(rule)
                rule["inboundTag"] = new_tags
                kept.append(rule)
            # If it was the only inbound, drop this managed conflict rule.
        elif tags == IN_TAG:
            changed = True
        else:
            kept.append(rule)
    routing["rules"] = kept
    return changed


def save_template(conn, obj):
    payload = json.dumps(obj, ensure_ascii=False, indent=2)
    cur = conn.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (payload,))
    if cur.rowcount != 1:
        fail("Не удалось обновить ровно одну строку xrayTemplateConfig")
    conn.commit()


def command_list():
    validate_inbound()
    # Writable connection is intentional: on a clean 3x-ui install the
    # xrayTemplateConfig setting can be absent/blank. Seed it once from the
    # generated config; an existing non-empty custom template is never replaced.
    conn = sqlite3.connect(DB, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        bootstrap_template(conn)
        obj = load_template(conn)
    finally:
        conn.close()
    seen = set()
    for item in obj.get("outbounds", []):
        if not isinstance(item, dict):
            continue
        tag = item.get("tag")
        proto = item.get("protocol", "unknown")
        if isinstance(tag, str) and tag and tag not in seen:
            seen.add(tag)
            print(f"{tag}|{proto}")
    if not seen:
        fail("В xrayTemplateConfig не найдены outbounds с тегами")


def command_apply(selected):
    validate_inbound()
    conn = sqlite3.connect(DB, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        obj = load_template(conn)
        outbounds = {x.get("tag") for x in obj.get("outbounds", []) if isinstance(x, dict)}
        if selected not in outbounds:
            fail(f"В шаблоне Xray отсутствует outbound tag: {selected}")
        backup = backup_db(conn)
        remove_managed_rule(obj)
        routing = obj.setdefault("routing", {})
        rules = routing.setdefault("rules", [])
        # Preserve every existing rule. Put the qWDTT route immediately after
        # explicit block/blackhole rules, but before generic catch-all routing.
        blackhole_tags = {
            x.get("tag") for x in obj.get("outbounds", [])
            if isinstance(x, dict) and x.get("protocol") == "blackhole" and x.get("tag")
        }
        insert_at = 0
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            if rule.get("outboundTag") in blackhole_tags or rule.get("action") in ("block", "reject"):
                insert_at = index + 1
        rules.insert(insert_at, {
            "type": "field",
            "inboundTag": [IN_TAG],
            "outboundTag": selected
        })
        save_template(conn, obj)
        # Read back the committed value before allowing the caller to restart Xray.
        saved = load_template(conn)
        matches = [
            r for r in saved.get("routing", {}).get("rules", [])
            if isinstance(r, dict)
            and IN_TAG in (r.get("inboundTag", []) if isinstance(r.get("inboundTag", []), list)
                           else [r.get("inboundTag")])
        ]
        if len(matches) != 1 or matches[0].get("outboundTag") != selected:
            fail(f"Проверка SQLite после записи не прошла: ожидалось ровно одно правило {IN_TAG} -> {selected}")
        print(backup)
    finally:
        conn.close()


def command_remove():
    conn = sqlite3.connect(DB, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        obj = load_template(conn)
        changed = remove_managed_rule(obj)
        if not changed:
            print("UNCHANGED")
            return
        backup = backup_db(conn)
        save_template(conn, obj)
        print(backup)
    finally:
        conn.close()


def command_verify(selected):
    cfg = load_runtime()
    runtime_outbounds = {
        x.get("tag") for x in cfg.get("outbounds", [])
        if isinstance(x, dict) and isinstance(x.get("tag"), str)
    }
    if selected not in runtime_outbounds:
        fail(f"В runtime config Xray отсутствует выбранный outbound: {selected}")

    matches = []
    for rule in cfg.get("routing", {}).get("rules", []):
        if not isinstance(rule, dict):
            continue
        tags = rule.get("inboundTag", [])
        if isinstance(tags, str):
            tags = [tags]
        if IN_TAG in tags:
            matches.append(rule)

    if len(matches) != 1:
        fail(f"В runtime config ожидалось ровно одно правило для {IN_TAG}, найдено: {len(matches)}")
    if matches[0].get("outboundTag") != selected:
        fail(f"Неверный outbound в runtime config: {matches[0].get('outboundTag')!r}; ожидался {selected!r}")
    print("OK")


def command_check_template(selected=None):
    conn = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        obj = load_template(conn)
        if selected is not None:
            matches = []
            for rule in obj.get("routing", {}).get("rules", []):
                if not isinstance(rule, dict):
                    continue
                tags = rule.get("inboundTag", [])
                if isinstance(tags, str): tags = [tags]
                if IN_TAG in tags: matches.append(rule)
            if len(matches) != 1 or matches[0].get("outboundTag") != selected:
                fail(f"SQLite template: ожидалось ровно одно правило {IN_TAG} -> {selected}; найдено {len(matches)}")
        print("OK")
    finally:
        conn.close()


def command_check_runtime():
    # On rollback the previous template may legitimately predate the managed inbound.
    # Here we verify only that x-ui regenerated a readable, structurally valid JSON config.
    cfg = load_runtime()
    if not isinstance(cfg, dict) or not isinstance(cfg.get("outbounds", []), list):
        fail("Runtime config Xray не имеет ожидаемой структуры JSON")
    print("OK")


def command_restore(path):
    if not path or path == "UNCHANGED" or not os.path.isfile(path):
        fail(f"Файл резервной копии не найден или некорректен: {path!r}")
    # Caller must stop x-ui before restoring. SQLite backup files are self-contained.
    check = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    try:
        result = check.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            fail(f"Резервная копия SQLite повреждена: {result!r}")
        # A pre-bootstrap backup is valid even when xrayTemplateConfig did not
        # exist yet. Rollback validates SQLite integrity, not optional settings.
        check.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='inbounds'").fetchone()
    finally:
        check.close()
    # x-ui must be stopped by the caller. Remove stale sidecars before replacing
    # the main database so an old WAL cannot be replayed against the restored DB.
    for suffix in ("-wal", "-shm"):
        try:
            os.remove(DB + suffix)
        except FileNotFoundError:
            pass
    shutil.copy2(path, DB)
    restored = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        result = restored.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            fail(f"Восстановленная SQLite не прошла integrity_check: {result!r}")
        table = restored.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='inbounds'").fetchone()
        if not table:
            fail("Восстановленная SQLite не содержит таблицу inbounds")
    finally:
        restored.close()
    print("RESTORED")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        fail("Usage: ensure-inbound | check-inbound | list | apply TAG | remove | verify TAG | check-template [TAG] | check-runtime | restore BACKUP")
    cmd = sys.argv[1]
    if cmd == "ensure-inbound": command_ensure_inbound()
    elif cmd == "sanitize-template": command_sanitize_template()
    elif cmd == "check-inbound": validate_inbound(); print("OK")
    elif cmd == "list": command_list()
    elif cmd == "apply" and len(sys.argv) == 3: command_apply(sys.argv[2])
    elif cmd == "remove": command_remove()
    elif cmd == "verify" and len(sys.argv) == 3: command_verify(sys.argv[2])
    elif cmd == "check-template" and len(sys.argv) == 2: command_check_template()
    elif cmd == "check-template" and len(sys.argv) == 3: command_check_template(sys.argv[2])
    elif cmd == "check-runtime" and len(sys.argv) == 2: command_check_runtime()
    elif cmd == "restore" and len(sys.argv) == 3: command_restore(sys.argv[2])
    else: fail("Неверные аргументы wdtt-xray-template.py")
PYXRAY
    chmod 700 "$XRAY_HELPER"
}

write_xray_routing_script() {
    local if_a="$1" if_b="$2"
    cat > /usr/local/sbin/wdtt-xray-routing <<EOF2
#!/usr/bin/env bash
set -Eeuo pipefail
trap 'rc=\$?; echo "ERROR line \$LINENO: \$BASH_COMMAND (rc=\$rc)" >&2; exit "\$rc"' ERR
IF_A="$if_a"
IF_B="$if_b"
PORT="$XRAY_PORT"
MARK="$XRAY_MARK"
MASK="$XRAY_MASK"
TABLE="$XRAY_TABLE"
PREF="$XRAY_PREF"
STATE_DIR="/var/lib/wdtt-chain-setup"

# Install forwarding guards before waiting for Xray. If Xray is down or the
# TPROXY target later fails, client packets are dropped instead of going direct.
iptables -N WDTT_XRAY_GUARD 2>/dev/null || true
iptables -F WDTT_XRAY_GUARD
iptables -A WDTT_XRAY_GUARD -j DROP
ip6tables -N WDTT_XRAY_V6_GUARD 2>/dev/null || true
ip6tables -F WDTT_XRAY_V6_GUARD
ip6tables -A WDTT_XRAY_V6_GUARD -j DROP
for IFACE in "\$IF_A" "\$IF_B"; do
    iptables -C INPUT -i "\$IFACE" -m mark --mark "\$MARK/\$MASK" -j ACCEPT 2>/dev/null ||
        iptables -I INPUT 1 -i "\$IFACE" -m mark --mark "\$MARK/\$MASK" -j ACCEPT
    iptables -C FORWARD -i "\$IFACE" -j WDTT_XRAY_GUARD 2>/dev/null ||
        iptables -I FORWARD 1 -i "\$IFACE" -j WDTT_XRAY_GUARD
    ip6tables -C FORWARD -i "\$IFACE" -j WDTT_XRAY_V6_GUARD 2>/dev/null ||
        ip6tables -I FORWARD 1 -i "\$IFACE" -j WDTT_XRAY_V6_GUARD
done

ready=0
for ((i=1; i<=90; i++)); do
    if ip link show "\$IF_A" >/dev/null 2>&1 &&
       ip link show "\$IF_B" >/dev/null 2>&1 &&
       ss -H -lnt 2>/dev/null | grep -Eq ':'"\$PORT"'([[:space:]]|$)' &&
       ss -H -lnu 2>/dev/null | grep -Eq ':'"\$PORT"'([[:space:]]|$)'; then
        ready=1
        break
    fi
    sleep 1
done
(( ready == 1 )) || { echo "Timed out waiting for \$IF_A, \$IF_B and Xray TCP/UDP port \$PORT" >&2; exit 1; }

# TPROXY depends on transparent local delivery. Disable reverse-path filtering
# only on the two qWDTT interfaces, preserving their previous values for rollback.
for IFACE in "\$IF_A" "\$IF_B"; do
    install -d -m 700 "\$STATE_DIR"
    SAVE="\$STATE_DIR/rpf.\$IFACE"
    if [[ ! -e "\$SAVE" ]]; then
        sysctl -n "net.ipv4.conf.\$IFACE.rp_filter" > "\$SAVE" 2>/dev/null || echo 0 > "\$SAVE"
        chmod 600 "\$SAVE"
    fi
    sysctl -w "net.ipv4.conf.\$IFACE.rp_filter=0" >/dev/null
 done

# Do not overwrite another application's routes or policy rule.
ROUTES="\$(ip -4 route show table "\$TABLE" 2>/dev/null | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//' || true)"
if [[ -n "\$ROUTES" ]] && ! awk '
    NF >= 5 && \$1 == "local" && \$2 == "default" && \$3 == "dev" && \$4 == "lo" { ok++; next }
    { bad++ }
    END { exit !(ok == 1 && bad == 0) }
' <<< "\$ROUTES"; then
    echo "Routing table \$TABLE is already used by another configuration:" >&2
    echo "\$ROUTES" >&2
    exit 1
fi
ip route replace local 0.0.0.0/0 dev lo table "\$TABLE"
RULE="\$(ip -4 rule show | awk -F: -v p="\$PREF" '\$1+0==p {print; exit}')"
if [[ -n "\$RULE" ]]; then
    if ! grep -Eq "fwmark \$MARK/\$MASK.*lookup \$TABLE" <<< "\$RULE"; then
        echo "Policy priority \$PREF is already occupied: \$RULE" >&2
        exit 1
    fi
else
    ip rule add priority "\$PREF" fwmark "\$MARK/\$MASK" lookup "\$TABLE"
fi

# Dedicated interception chain; never touch the host's other NAT/mangle rules.
iptables -t mangle -N WDTT_XRAY_TPROXY 2>/dev/null || true
iptables -t mangle -F WDTT_XRAY_TPROXY
iptables -t mangle -A WDTT_XRAY_TPROXY -m addrtype --dst-type LOCAL -j RETURN
for NET in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4; do
    iptables -t mangle -A WDTT_XRAY_TPROXY -d "\$NET" -j RETURN
done
iptables -t mangle -A WDTT_XRAY_TPROXY -p tcp -j TPROXY --on-port "\$PORT" --tproxy-mark "\$MARK/\$MASK"
iptables -t mangle -A WDTT_XRAY_TPROXY -p udp -j TPROXY --on-port "\$PORT" --tproxy-mark "\$MARK/\$MASK"

for IFACE in "\$IF_A" "\$IF_B"; do
    while iptables -t mangle -C PREROUTING -i "\$IFACE" -j WDTT_XRAY_TPROXY 2>/dev/null; do
        iptables -t mangle -D PREROUTING -i "\$IFACE" -j WDTT_XRAY_TPROXY
    done
    iptables -t mangle -I PREROUTING 1 -i "\$IFACE" -j WDTT_XRAY_TPROXY
done

EOF2
    chmod 700 /usr/local/sbin/wdtt-xray-routing
}

cleanup_xray_packet_path() {
    local if_a="${1:-wdtt0}" if_b="${2:-wdttraw0}" iface saved
    for iface in "$if_a" "$if_b"; do
        while iptables -t mangle -C PREROUTING -i "$iface" -j WDTT_XRAY_TPROXY 2>/dev/null; do
            iptables -t mangle -D PREROUTING -i "$iface" -j WDTT_XRAY_TPROXY
        done
        while iptables -C INPUT -i "$iface" -m mark --mark "$XRAY_MARK/$XRAY_MASK" -j ACCEPT 2>/dev/null; do
            iptables -D INPUT -i "$iface" -m mark --mark "$XRAY_MARK/$XRAY_MASK" -j ACCEPT
        done
        while iptables -C FORWARD -i "$iface" -j WDTT_XRAY_GUARD 2>/dev/null; do
            iptables -D FORWARD -i "$iface" -j WDTT_XRAY_GUARD
        done
        while ip6tables -C FORWARD -i "$iface" -j WDTT_XRAY_V6_GUARD 2>/dev/null; do
            ip6tables -D FORWARD -i "$iface" -j WDTT_XRAY_V6_GUARD
        done
        saved="/var/lib/wdtt-chain-setup/rpf.$iface"
        if [[ -r "$saved" && "$(cat "$saved")" =~ ^[0-2]$ ]] && [[ -e "/proc/sys/net/ipv4/conf/$iface/rp_filter" ]]; then
            sysctl -w "net.ipv4.conf.$iface.rp_filter=$(cat "$saved")" >/dev/null 2>&1 || true
        fi
        rm -f "$saved"
    done
    iptables -t mangle -F WDTT_XRAY_TPROXY 2>/dev/null || true
    iptables -t mangle -X WDTT_XRAY_TPROXY 2>/dev/null || true
    iptables -F WDTT_XRAY_GUARD 2>/dev/null || true
    iptables -X WDTT_XRAY_GUARD 2>/dev/null || true
    ip6tables -F WDTT_XRAY_V6_GUARD 2>/dev/null || true
    ip6tables -X WDTT_XRAY_V6_GUARD 2>/dev/null || true
    while ip rule del priority "$XRAY_PREF" fwmark "$XRAY_MARK/$XRAY_MASK" lookup "$XRAY_TABLE" 2>/dev/null; do :; done
    ip route del local 0.0.0.0/0 dev lo table "$XRAY_TABLE" 2>/dev/null || true
    systemctl disable --now wdtt-xray-routing.service 2>/dev/null || true
    restore_or_remove /etc/systemd/system/wdtt.service.d/xray-routing.conf
    restore_or_remove /etc/systemd/system/wdtt-xray-routing.service
    restore_or_remove /usr/local/sbin/wdtt-xray-routing
    rmdir /etc/systemd/system/wdtt.service.d 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
}

xray_template_remove_route() {
    [[ -x "$XRAY_HELPER" ]] || return 0
    local was_active=0 result
    systemctl is-active --quiet "$XRAY_SERVICE" && was_active=1 || true
    (( was_active == 0 )) || systemctl stop "$XRAY_SERVICE"
    result="$(python3 "$XRAY_HELPER" remove)" || {
        (( was_active == 0 )) || systemctl start "$XRAY_SERVICE" || true
        return 1
    }
    if (( was_active == 1 )); then
        systemctl start "$XRAY_SERVICE" || return 1
    fi
    return 0
}

cleanup_wg_entry_mode() {
    local if_a="${1:-wdtt0}" if_b="${2:-wdttraw0}" net_a="${3:-10.66.0.0/16}" net_b="${4:-10.70.0.0/16}" net iface
    while ip rule del priority "$PREF_A" 2>/dev/null; do :; done
    while ip rule del priority "$PREF_B" 2>/dev/null; do :; done
    ip route flush table "$TABLE" 2>/dev/null || true
    if iptables -nL WDTT_WG_GUARD >/dev/null 2>&1; then
        while iptables -C FORWARD -j WDTT_WG_GUARD 2>/dev/null; do iptables -D FORWARD -j WDTT_WG_GUARD; done
        iptables -F WDTT_WG_GUARD 2>/dev/null || true
        iptables -X WDTT_WG_GUARD 2>/dev/null || true
    fi
    for net in "$net_a" "$net_b"; do
        while iptables -C FORWARD -s "$net" ! -o "$WG_IF" -j DROP 2>/dev/null; do iptables -D FORWARD -s "$net" ! -o "$WG_IF" -j DROP; done
        while iptables -C FORWARD -s "$net" -o "$WG_IF" -j ACCEPT 2>/dev/null; do iptables -D FORWARD -s "$net" -o "$WG_IF" -j ACCEPT; done
        while iptables -C FORWARD -i "$WG_IF" -d "$net" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i "$WG_IF" -d "$net" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; done
    done
    for iface in "$if_a" "$if_b"; do
        while ip6tables -C FORWARD -i "$iface" -j DROP 2>/dev/null; do ip6tables -D FORWARD -i "$iface" -j DROP; done
    done
    systemctl disable --now wg-quick@wg-exit.service wdtt-routing-firewall.service 2>/dev/null || true
    restore_or_remove /etc/systemd/system/wdtt.service.d/routing-firewall.conf
    restore_or_remove /etc/systemd/system/wg-quick@wg-exit.service.d/routing-firewall.conf
    restore_or_remove /etc/systemd/system/wdtt-routing-firewall.service
    restore_or_remove /usr/local/sbin/wdtt-routing-firewall
    rmdir /etc/systemd/system/wdtt.service.d 2>/dev/null || true
    rmdir /etc/systemd/system/wg-quick@wg-exit.service.d 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
}

rollback_xray_database() {
    local db_path="$1" reason="$2" restored=0 started=0
    echo "[!] Откат Xray: $reason" >&2
    systemctl stop "$XRAY_SERVICE" 2>/dev/null || true
    if [[ -n "$db_path" && "$db_path" != "UNCHANGED" && -f "$db_path" ]]; then
        if python3 "$XRAY_HELPER" restore "$db_path"; then
            restored=1
        else
            echo "[КРИТИЧЕСКАЯ ОШИБКА] Не удалось восстановить SQLite из $db_path" >&2
        fi
    else
        echo "[!] База не изменялась либо пригодный бэкап отсутствует; восстановление SQLite не требуется/невозможно." >&2
        restored=1
    fi
    if systemctl start "$XRAY_SERVICE"; then
        for ((rb_i=1; rb_i<=45; rb_i++)); do
            if systemctl is-active --quiet "$XRAY_SERVICE" && python3 "$XRAY_HELPER" check-runtime >/dev/null 2>&1; then
                started=1; break
            fi
            sleep 1
        done
    fi
    # Restore the helper that was present before this installation attempt.
    # The current helper is no longer needed after the DB restore check above.
    restore_or_remove "$XRAY_HELPER" || true
    if (( restored == 1 && started == 1 )); then
        echo "[+] Откат SQLite подтверждён; x-ui запущен, runtime config читается." >&2
        return 0
    fi
    echo "[КРИТИЧЕСКАЯ ОШИБКА] Откат не подтверждён: restored=$restored x-ui_runtime_ok=$started" >&2
    echo "Проверь: systemctl status $XRAY_SERVICE; journalctl -u $XRAY_SERVICE -n 80" >&2
    return 1
}

setup_entry_xray() {
    need_root
    [[ -f /etc/systemd/system/wdtt.service ]] || die "Не найден /etc/systemd/system/wdtt.service. Сначала установи и запусти qWDTT на этом сервере."
    [[ -f "$XRAY_DB" && -f "$XRAY_CONFIG" ]] || die "Не найдены база или runtime config 3x-ui ($XRAY_DB / $XRAY_CONFIG)."
    systemctl is-active --quiet "$XRAY_SERVICE" || die "Сервис $XRAY_SERVICE не запущен. Сначала запусти 3x-ui/Xray."
    install_packages

    # OLD_* describes the immediately preceding setup. ROLLBACK_* preserves
    # the original script-managed EXIT role across repeated Xray reconfigures.
    local OLD_ROLE="" OLD_MODE="" OLD_IF_A="wdtt0" OLD_IF_B="wdttraw0"
    local OLD_NET_A="10.66.0.0/16" OLD_NET_B="10.70.0.0/16"
    local OLD_WAN_IF="" OLD_PORT="$WG_PORT_DEFAULT" OLD_IP_FORWARD_BEFORE="" OLD_KEY_CREATED="0"
    local ROLLBACK_ROLE="" ROLLBACK_MODE="" ROLLBACK_WAN_IF="" ROLLBACK_PORT="$WG_PORT_DEFAULT"
    local ROLLBACK_IP_FORWARD_BEFORE="" ROLLBACK_KEY_CREATED="0"
    if [[ -r /var/lib/wdtt-chain-setup/state ]]; then
        local ROLE="" MODE="" IF_A="wdtt0" IF_B="wdttraw0" NET_A="10.66.0.0/16" NET_B="10.70.0.0/16"
        local WAN_IF="" PORT="$WG_PORT_DEFAULT" IP_FORWARD_BEFORE="" KEY_CREATED="0"
        local PREVIOUS_ROLE="" PREVIOUS_MODE="" PREVIOUS_WAN_IF="" PREVIOUS_PORT="$WG_PORT_DEFAULT"
        local PREVIOUS_IP_FORWARD_BEFORE="" PREVIOUS_KEY_CREATED="0"
        source /var/lib/wdtt-chain-setup/state
        OLD_ROLE="${ROLE:-}"; OLD_MODE="${MODE:-}"
        OLD_IF_A="${IF_A:-wdtt0}"; OLD_IF_B="${IF_B:-wdttraw0}"
        OLD_NET_A="${NET_A:-10.66.0.0/16}"; OLD_NET_B="${NET_B:-10.70.0.0/16}"
        OLD_WAN_IF="${WAN_IF:-}"; OLD_PORT="${PORT:-$WG_PORT_DEFAULT}"
        OLD_IP_FORWARD_BEFORE="${IP_FORWARD_BEFORE:-}"; OLD_KEY_CREATED="${KEY_CREATED:-0}"
        if [[ "$OLD_MODE" == "xray" && -n "$PREVIOUS_ROLE" ]]; then
            ROLLBACK_ROLE="$PREVIOUS_ROLE"; ROLLBACK_MODE="$PREVIOUS_MODE"
            ROLLBACK_WAN_IF="$PREVIOUS_WAN_IF"; ROLLBACK_PORT="${PREVIOUS_PORT:-$WG_PORT_DEFAULT}"
            ROLLBACK_IP_FORWARD_BEFORE="$PREVIOUS_IP_FORWARD_BEFORE"
            ROLLBACK_KEY_CREATED="${PREVIOUS_KEY_CREATED:-0}"
        else
            ROLLBACK_ROLE="$OLD_ROLE"; ROLLBACK_MODE="$OLD_MODE"
            ROLLBACK_WAN_IF="$OLD_WAN_IF"; ROLLBACK_PORT="$OLD_PORT"
            ROLLBACK_IP_FORWARD_BEFORE="$OLD_IP_FORWARD_BEFORE"
            ROLLBACK_KEY_CREATED="$OLD_KEY_CREATED"
        fi
    fi

    local if_a if_b selected backup_path line n=0 choice outbound_raw i
    if_a="$(ask 'Имя первого интерфейса qWDTT' 'wdtt0')"
    if_b="$(ask 'Имя RAW-интерфейса qWDTT' 'wdttraw0')"
    [[ "$if_a" =~ ^[a-zA-Z0-9_.-]+$ && "$if_b" =~ ^[a-zA-Z0-9_.-]+$ && "$if_a" != "$if_b" ]] || die "Некорректные имена интерфейсов"

    backup_file "$XRAY_HELPER"
    write_xray_template_helper

    # Create or normalize the inbound through the 3x-ui database, not the generated runtime JSON.
    local inbound_backup_path=""
    log "Проверка и автоматическое создание inbound $XRAY_IN_TAG"
    systemctl stop "$XRAY_SERVICE"
    if ! inbound_backup_path="$(python3 "$XRAY_HELPER" ensure-inbound)"; then
        systemctl start "$XRAY_SERVICE" || true
        die "Не удалось создать/проверить inbound в SQLite 3x-ui. Существующие подключения не изменены."
    fi
    # Repair an old template that already contains the DB-managed qWDTT inbound
    # before starting Xray; otherwise the duplicate prevents Xray from starting
    # and the later runtime validation cannot be reached.
    if ! python3 "$XRAY_HELPER" sanitize-template; then
        [[ -n "$inbound_backup_path" && "$inbound_backup_path" != UNCHANGED ]] && python3 "$XRAY_HELPER" restore "$inbound_backup_path" || true
        systemctl start "$XRAY_SERVICE" || true
        die "Не удалось удалить дублирующий inbound из xrayTemplateConfig."
    fi
    if ! systemctl start "$XRAY_SERVICE"; then
        systemctl stop "$XRAY_SERVICE" 2>/dev/null || true
        [[ -n "$inbound_backup_path" && "$inbound_backup_path" != UNCHANGED ]] && python3 "$XRAY_HELPER" restore "$inbound_backup_path" || true
        systemctl start "$XRAY_SERVICE" || true
        die "3x-ui не запустился после создания inbound; база восстановлена из резервной копии."
    fi
    local inbound_ready=0
    for ((n=1; n<=45; n++)); do
        if systemctl is-active --quiet "$XRAY_SERVICE" && python3 "$XRAY_HELPER" check-inbound >/dev/null 2>&1; then
            inbound_ready=1; break
        fi
        sleep 1
    done
    if (( inbound_ready == 0 )); then
        systemctl stop "$XRAY_SERVICE" 2>/dev/null || true
        [[ -n "$inbound_backup_path" && "$inbound_backup_path" != UNCHANGED ]] && python3 "$XRAY_HELPER" restore "$inbound_backup_path" || true
        systemctl start "$XRAY_SERVICE" || true
        die "3x-ui не сформировал корректный runtime inbound. База восстановлена из резервной копии."
    fi

    local -a OUTBOUND_LINES=() OUTBOUND_TAGS=() OUTBOUND_PROTOS=()
    if ! outbound_raw="$(python3 "$XRAY_HELPER" list)"; then
        systemctl stop "$XRAY_SERVICE" 2>/dev/null || true
        [[ -n "$inbound_backup_path" && "$inbound_backup_path" != UNCHANGED ]] && python3 "$XRAY_HELPER" restore "$inbound_backup_path" || true
        systemctl start "$XRAY_SERVICE" || true
        die "Не удалось получить список исходящих Xray; база восстановлена из резервной копии."
    fi
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        local display_tag display_proto
        IFS='|' read -r display_tag display_proto <<< "$line"
        [[ -n "$display_tag" ]] || continue
        OUTBOUND_TAGS+=("$display_tag")
        OUTBOUND_PROTOS+=("$display_proto")
    done <<< "$outbound_raw"
    n=${#OUTBOUND_TAGS[@]}
    if (( n == 0 )); then
        systemctl start "$XRAY_SERVICE" || true
        die "В шаблоне Xray нет доступных outbound."
    fi
    printf '\nДоступные исходящие подключения Xray:\n'
    for ((i=0; i<n; i++)); do
        printf '  %d) %-16s (%s)\n' "$((i+1))" "${OUTBOUND_TAGS[$i]}" "${OUTBOUND_PROTOS[$i]}"
    done
    read -r -p "Выбери outbound [1-$n]: " choice
    [[ "$choice" =~ ^[0-9]+$ ]] && ((10#$choice >= 1 && 10#$choice <= n)) || die "Некорректный номер outbound"
    selected="${OUTBOUND_TAGS[$((10#$choice-1))]}"

    log "Резервирование SQLite и сохранение правила $XRAY_IN_TAG → $selected"
    systemctl stop "$XRAY_SERVICE"
    if ! backup_path="$(python3 "$XRAY_HELPER" apply "$selected")"; then
        [[ -n "$inbound_backup_path" && "$inbound_backup_path" != UNCHANGED ]] && python3 "$XRAY_HELPER" restore "$inbound_backup_path" || true
        systemctl start "$XRAY_SERVICE" || true
        die "Не удалось изменить xrayTemplateConfig. База восстановлена к исходному состоянию."
    fi
    # If ensure-inbound did not modify the DB, its result is the sentinel UNCHANGED,
    # not a filename. In that case roll back only to the backup made by apply.
    local db_rollback_path="$backup_path"
    if [[ -n "$inbound_backup_path" && "$inbound_backup_path" != "UNCHANGED" && -f "$inbound_backup_path" ]]; then
        db_rollback_path="$inbound_backup_path"
    fi
    if ! python3 "$XRAY_HELPER" check-template "$selected" >/dev/null; then
        rollback_xray_database "$db_rollback_path" "SQLite template не содержит выбранного правила" || true
        die "Проверка сохранённого xrayTemplateConfig не пройдена."
    fi
    if ! systemctl start "$XRAY_SERVICE"; then
        rollback_xray_database "$db_rollback_path" "3x-ui не запустился после изменения шаблона" || true
        die "3x-ui не запустился после изменения шаблона; выполнена попытка проверенного отката."
    fi
    local verified=0
    for ((n=1; n<=45; n++)); do
        if systemctl is-active --quiet "$XRAY_SERVICE" && python3 "$XRAY_HELPER" verify "$selected" >/dev/null 2>&1; then
            verified=1; break
        fi
        sleep 1
    done
    if (( verified == 0 )); then
        rollback_xray_database "$db_rollback_path" "runtime config не подтвердил правило $XRAY_IN_TAG -> $selected" || true
        die "Runtime config Xray не подтвердил выбранное правило. Выполнена попытка отката с проверкой."
    fi

    # Create fail-closed TPROXY first. Then remove any old source-based WG rule
    # (priority 10000/10001), otherwise it would shadow the fwmark policy rule.
    backup_file /usr/local/sbin/wdtt-xray-routing
    write_xray_routing_script "$if_a" "$if_b"
    backup_file /etc/systemd/system/wdtt-xray-routing.service
    cat > /etc/systemd/system/wdtt-xray-routing.service <<'EOF2'
[Unit]
Description=WDTT client traffic through local Xray TPROXY
Wants=network-online.target x-ui.service wdtt.service
After=network-online.target x-ui.service wdtt.service
PartOf=x-ui.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wdtt-xray-routing
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF2
    install -d /etc/systemd/system/wdtt.service.d
    backup_file /etc/systemd/system/wdtt.service.d/xray-routing.conf
    cat > /etc/systemd/system/wdtt.service.d/xray-routing.conf <<'EOF2'
[Service]
ExecStartPost=-/usr/local/sbin/wdtt-xray-routing
EOF2
    systemctl daemon-reload
    systemctl enable wdtt-xray-routing.service
    if ! systemctl restart wdtt-xray-routing.service; then
        cleanup_xray_packet_path "$if_a" "$if_b"
        rollback_xray_database "$db_rollback_path" "служба wdtt-xray-routing.service не запустилась" || true
        die "Не удалось установить TPROXY-маршрутизацию. Проверь journalctl -u wdtt-xray-routing.service -n 80; результат отката указан выше."
    fi

    if [[ "$OLD_ROLE" == "entry" && "$OLD_MODE" == "wireguard" ]]; then
        cleanup_wg_entry_mode "$OLD_IF_A" "$OLD_IF_B" "$OLD_NET_A" "$OLD_NET_B"
    elif [[ "$OLD_ROLE" == "exit" && "$OLD_MODE" == "wireguard-exit" ]]; then
        # EXIT-mode wg-quick installs AllowedIPs routes for the qWDTT pools.
        # Stop only the script-managed unit recorded by the prior state. This
        # removes those routes while keeping its config available for rollback.
        log "Отключение прежнего режима EXIT WireGuard: удаляем его маршруты, сохраняя конфиг для отката"
        systemctl disable --now wg-exit-firewall.service wg-quick@wg-exit.service 2>/dev/null || true
    fi
    install -d -m 700 /var/lib/wdtt-chain-setup
    printf 'ROLE=entry\nMODE=xray\nIF_A=%q\nIF_B=%q\nNET_A=%q\nNET_B=%q\nPORT=%q\nOUTBOUND=%q\nKEY_CREATED=0\nPREVIOUS_ROLE=%q\nPREVIOUS_MODE=%q\nPREVIOUS_WAN_IF=%q\nPREVIOUS_PORT=%q\nPREVIOUS_IP_FORWARD_BEFORE=%q\nPREVIOUS_KEY_CREATED=%q\n' \
        "$if_a" "$if_b" "$OLD_NET_A" "$OLD_NET_B" "$XRAY_PORT" "$selected" \
        "$ROLLBACK_ROLE" "$ROLLBACK_MODE" "$ROLLBACK_WAN_IF" "$ROLLBACK_PORT" \
        "$ROLLBACK_IP_FORWARD_BEFORE" "$ROLLBACK_KEY_CREATED" > /var/lib/wdtt-chain-setup/state
    chmod 600 /var/lib/wdtt-chain-setup/state

    # Re-run after removing WG's higher-priority source policy rules.
    if ! systemctl restart wdtt-xray-routing.service; then
        cleanup_xray_packet_path "$if_a" "$if_b"
        rollback_xray_database "$db_rollback_path" "повторный запуск TPROXY после переключения с WG завершился ошибкой" || true
        die "Повторный запуск TPROXY не удался. Конфигурация Xray возвращена насколько возможно; проверь журнал службы."
    fi
    # Final acceptance gate. Report the exact failed check before rollback.
    local final_failed=0 route_state rule_state
    if ! python3 "$XRAY_HELPER" check-template "$selected"; then
        echo "[ОШИБКА] Не прошло: SQLite template -> $selected" >&2
        final_failed=1
    fi
    if ! python3 "$XRAY_HELPER" verify "$selected"; then
        echo "[ОШИБКА] Не прошло: runtime Xray -> $selected" >&2
        final_failed=1
    fi
    rule_state="$(ip -4 rule show | awk -F: -v p="$XRAY_PREF" -v m="$XRAY_MARK" -v mask="$XRAY_MASK" -v t="$XRAY_TABLE" '
        $1+0 == p && index($0, "fwmark " m "/" mask) && $0 ~ ("lookup " t "([[:space:]]|$)") { found=1 }
        END { if (found) print "OK"; else print "MISSING" }
    ')"
    if [[ "$rule_state" != "OK" ]]; then
        echo "[ОШИБКА] Не найдено policy rule priority=$XRAY_PREF fwmark=$XRAY_MARK/$XRAY_MASK lookup=$XRAY_TABLE" >&2
        ip -4 rule show >&2
        final_failed=1
    fi
    route_state="$(ip -4 route show table "$XRAY_TABLE" 2>/dev/null | awk '
        $1 == "local" && $2 == "default" && $3 == "dev" && $4 == "lo" {
            for (i=5; i<=NF; i++) if ($i == "scope" && $(i+1) == "host") found=1
        }
        END { if (found) print "OK"; else print "MISSING" }
    ')"
    if [[ "$route_state" != "OK" ]]; then
        echo "[ОШИБКА] Не найден local default dev lo scope host в таблице $XRAY_TABLE" >&2
        ip -4 route show table "$XRAY_TABLE" >&2
        final_failed=1
    fi
    if ! iptables -t mangle -C PREROUTING -i "$if_a" -j WDTT_XRAY_TPROXY 2>/dev/null; then
        echo "[ОШИБКА] Нет PREROUTING TPROXY jump для интерфейса $if_a" >&2
        final_failed=1
    fi
    if ! iptables -t mangle -C PREROUTING -i "$if_b" -j WDTT_XRAY_TPROXY 2>/dev/null; then
        echo "[ОШИБКА] Нет PREROUTING TPROXY jump для интерфейса $if_b" >&2
        final_failed=1
    fi
    if (( final_failed )); then
        cleanup_xray_packet_path "$if_a" "$if_b"
        rollback_xray_database "$db_rollback_path" "финальная проверка Xray/TPROXY не пройдена" || true
        die "Финальная проверка не пройдена. Установка НЕ объявлена успешной; выполнена попытка отката."
    fi

    printf '\n=== ENTRY VPS ГОТОВ: ЛОКАЛЬНЫЙ XRAY ===\n'
    printf 'qWDTT inbound: %s, TCP+UDP, порт %s\n' "$XRAY_IN_TAG" "$XRAY_PORT"
    printf 'Xray outbound: %s\n' "$selected"
    printf 'SQLite backup (inbound before setup): %s\n' "${inbound_backup_path:-UNCHANGED}"
    printf 'SQLite backup (routing before apply): %s\n' "$backup_path"
    printf 'Проверка TPROXY: ip rule show; iptables -t mangle -S WDTT_XRAY_TPROXY\n'
    printf 'Проверка SQLite template: OK\n'
    printf 'Проверка runtime Xray: OK\n'
    printf 'Проверка TPROXY policy и обеих точек перехвата: OK\n'
}

setup_entry() {
    echo
    echo "Как направлять трафик клиентов qWDTT с этого ENTRY?"
    echo "  1) Через WireGuard на отдельный EXIT VPS (классическая схема)"
    echo "  2) Через локальный Xray/3x-ui на этом ENTRY"
    local mode
    read -r -p "Выбери режим [1-2]: " mode
    case "$mode" in
        1) setup_entry_wireguard ;;
        2) setup_entry_xray ;;
        *) die "Неизвестный режим ENTRY" ;;
    esac
}

setup_keygen() {
    need_root
    install_packages
    ensure_key
    printf '\nПУБЛИЧНЫЙ КЛЮЧ ЭТОГО СЕРВЕРА:\n%s\n' "$(wg pubkey < "$WG_KEY")"
    cat <<'EOF2'
Скопируй публичный ключ этого сервера. Приватный ключ никому не отправляй.
EOF2
}

setup_entry_wireguard() {
    need_root
    local PREV_MODE="" PREV_IF_A="wdtt0" PREV_IF_B="wdttraw0" PREV_NET_A="10.66.0.0/16" PREV_NET_B="10.70.0.0/16"
    if [[ -r /var/lib/wdtt-chain-setup/state ]]; then
        local ROLE="" MODE="" IF_A="wdtt0" IF_B="wdttraw0" NET_A="10.66.0.0/16" NET_B="10.70.0.0/16"
        source /var/lib/wdtt-chain-setup/state
        PREV_MODE="${MODE:-wireguard}"; PREV_IF_A="${IF_A:-wdtt0}"; PREV_IF_B="${IF_B:-wdttraw0}"
        PREV_NET_A="${NET_A:-10.66.0.0/16}"; PREV_NET_B="${NET_B:-10.70.0.0/16}"
    fi
    [[ -f /etc/systemd/system/wdtt.service ]] || die "Не найден /etc/systemd/system/wdtt.service. Сначала установи и запусти qWDTT на этом сервере."
    install_packages
    ensure_key

    local exit_ip exit_pub port if_a if_b net_a net_b entry_pub
    exit_ip="$(ask 'Публичный IPv4 выходного VPS')"
    valid_ipv4 "$exit_ip" || die "Некорректный IPv4: $exit_ip"
    port="$(ask 'UDP-порт WireGuard на выходном VPS' "$WG_PORT_DEFAULT")"
    [[ "$port" =~ ^[0-9]+$ ]] && ((port > 0 && port < 65536)) || die "Некорректный порт"

    if_a="$(ask 'Имя первого интерфейса qWDTT' 'wdtt0')"
    net_a="$(ask 'Подсеть первого интерфейса' '10.66.0.0/16')"
    if_b="$(ask 'Имя RAW-интерфейса qWDTT' 'wdttraw0')"
    net_b="$(ask 'Подсеть RAW-интерфейса qWDTT' '10.70.0.0/16')"
    [[ "$if_a" =~ ^[a-zA-Z0-9_.-]+$ && "$if_b" =~ ^[a-zA-Z0-9_.-]+$ ]] || die "Некорректное имя интерфейса"

    entry_pub="$(wg pubkey < "$WG_KEY")"
    printf '\nПУБЛИЧНЫЙ КЛЮЧ ENTRY (его нужно вставить на EXIT):\n%s\n' "$entry_pub"
    install -d -m 700 /var/lib/wdtt-chain-setup
    printf 'ROLE=entry\nMODE=wireguard\nIF_A=%q\nIF_B=%q\nNET_A=%q\nNET_B=%q\nPORT=%q\nKEY_CREATED=%q\n' \
        "$if_a" "$if_b" "$net_a" "$net_b" "$port" "$KEY_CREATED" > /var/lib/wdtt-chain-setup/state
    chmod 600 /var/lib/wdtt-chain-setup/state
    cat <<'EOF2'

Теперь настрой EXIT в другом SSH-окне/сеансе:
  1. Запусти этот же скрипт на EXIT и выбери пункт 2.
  2. Вставь туда публичный ключ ENTRY, показанный выше.
  3. EXIT завершит настройку и покажет свой публичный ключ.

ЭТО ОКНО ENTRY НЕ ЗАКРЫВАЙ. После настройки EXIT вернись сюда
и вставь его публичный ключ. Скрипт продолжит настройку без повторного
запроса IP, порта и параметров qWDTT.
EOF2
    exit_pub="$(wait_for_public_key 'Вставь публичный ключ EXIT')"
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

    backup_file /usr/local/sbin/wdtt-routing-firewall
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

    # When switching from local Xray to the classic WG exit, remove the old
    # TPROXY interception only after WG policy routing and its kill switch exist.
    if [[ "$PREV_MODE" == "xray" ]]; then
        cleanup_xray_packet_path "$PREV_IF_A" "$PREV_IF_B"
        xray_template_remove_route || warn "Не удалось удалить старое правило qWDTT из шаблона Xray; проверь xrayTemplateConfig вручную."
        restore_or_remove "$XRAY_HELPER"
    fi

    printf '\n=== ENTRY VPS ГОТОВ ===\n'
    printf 'Публичный ключ ENTRY (передай его на EXIT):\n%s\n' "$entry_pub"
    printf '\nПроверь, что UDP-порт %s открыт во внешнем firewall выходного VPS.\n' "$port"
    printf 'Проверка: ip route show table %s\n' "$TABLE"
}

setup_exit() {
    need_root
    install_packages
    ensure_key

    local entry_pub port wan_if net_a net_b exit_pub
    exit_pub="$(wg pubkey < "$WG_KEY")"
    printf '\nПУБЛИЧНЫЙ КЛЮЧ EXIT (его нужно будет вставить в ожидающее окно ENTRY):\n%s\n' "$exit_pub"
    entry_pub="$(wait_for_public_key 'Вставь публичный ключ ENTRY')"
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

    local old_ip_forward
    old_ip_forward="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
    backup_file /etc/sysctl.d/99-wg-exit.conf
    cat > /etc/sysctl.d/99-wg-exit.conf <<'EOF2'
net.ipv4.ip_forward = 1
EOF2
    sysctl --system >/dev/null

    backup_file /usr/local/sbin/wg-exit-firewall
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
    install -d -m 700 /var/lib/wdtt-chain-setup
    printf 'ROLE=exit\nMODE=wireguard-exit\nWAN_IF=%q\nNET_A=%q\nNET_B=%q\nPORT=%q\nIP_FORWARD_BEFORE=%q\nKEY_CREATED=%q\n' \
        "$wan_if" "$net_a" "$net_b" "$port" "$old_ip_forward" "$KEY_CREATED" > /var/lib/wdtt-chain-setup/state
    chmod 600 /var/lib/wdtt-chain-setup/state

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

rollback_setup() {
    need_root
    echo
    warn "Будут удалены настройки WDTT/WireGuard/Xray, созданные этим скриптом на ЭТОМ сервере."
    warn "На втором VPS откат нужно выполнить отдельно. qWDTT сам по себе удаляться не будет."
    read -r -p "Для подтверждения введи REMOVE: " confirm
    [[ "$confirm" == "REMOVE" ]] || { echo "Отменено."; return 0; }

    # Load the role/mode before touching WireGuard: local-Xray mode must not
    # disable a user-managed wg-exit unit just because its config file exists.
    local ROLE="" MODE="" IF_A="wdtt0" IF_B="wdttraw0" NET_A="10.66.0.0/16" NET_B="10.70.0.0/16" WAN_IF="" PORT="$WG_PORT_DEFAULT" IP_FORWARD_BEFORE="" KEY_CREATED="0"
    local PREVIOUS_ROLE="" PREVIOUS_MODE="" PREVIOUS_WAN_IF="" PREVIOUS_PORT="$WG_PORT_DEFAULT"
    local PREVIOUS_IP_FORWARD_BEFORE="" PREVIOUS_KEY_CREATED="0" RESTORE_PREVIOUS_EXIT=0
    if [[ -r /var/lib/wdtt-chain-setup/state ]]; then
        source /var/lib/wdtt-chain-setup/state
    fi
    if [[ "$MODE" == "xray" && "$PREVIOUS_ROLE" == "exit" && "$PREVIOUS_MODE" == "wireguard-exit" && -s "$WG_CONF" ]]; then
        RESTORE_PREVIOUS_EXIT=1
        # Use the actual EXIT WAN interface when cleaning its old forwarding rules.
        WAN_IF="${PREVIOUS_WAN_IF:-$WAN_IF}"
        PORT="${PREVIOUS_PORT:-$PORT}"
    fi
    if [[ "$MODE" != "xray" && -f "$WG_CONF" ]]; then
        systemctl disable --now "wg-quick@${WG_IF}.service" 2>/dev/null || true
    fi

    # Load exact parameters saved during setup, so custom subnets/interfaces/port roll back correctly.
    [[ -n "$WAN_IF" ]] || WAN_IF="$(ip -4 route show default | awk 'NR==1 {print $5}')"

    if [[ "$MODE" == "xray" ]]; then
        xray_template_remove_route || warn "Не удалось удалить правило qWDTT из xrayTemplateConfig."
        cleanup_xray_packet_path "$IF_A" "$IF_B"
        restore_or_remove "$XRAY_HELPER"
    fi

    # Remove only rules/chains installed for this setup; unrelated firewall rules remain.
    if iptables -nL WDTT_WG_GUARD >/dev/null 2>&1; then
        while iptables -C FORWARD -j WDTT_WG_GUARD 2>/dev/null; do iptables -D FORWARD -j WDTT_WG_GUARD; done
        iptables -F WDTT_WG_GUARD 2>/dev/null || true
        iptables -X WDTT_WG_GUARD 2>/dev/null || true
    fi
    for net in "$NET_A" "$NET_B"; do
        while iptables -C FORWARD -s "$net" ! -o "$WG_IF" -j DROP 2>/dev/null; do iptables -D FORWARD -s "$net" ! -o "$WG_IF" -j DROP; done
        while iptables -C FORWARD -s "$net" -o "$WG_IF" -j ACCEPT 2>/dev/null; do iptables -D FORWARD -s "$net" -o "$WG_IF" -j ACCEPT; done
        while iptables -C FORWARD -i "$WG_IF" -d "$net" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i "$WG_IF" -d "$net" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; done
        if [[ -n "$WAN_IF" ]]; then
            while iptables -C FORWARD -i "$WG_IF" -o "$WAN_IF" -s "$net" -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i "$WG_IF" -o "$WAN_IF" -s "$net" -j ACCEPT; done
            while iptables -t nat -C POSTROUTING -s "$net" -o "$WAN_IF" -j MASQUERADE 2>/dev/null; do iptables -t nat -D POSTROUTING -s "$net" -o "$WAN_IF" -j MASQUERADE; done
        fi
    done
    if [[ -n "$WAN_IF" ]]; then
        while iptables -C FORWARD -i "$WAN_IF" -o "$WG_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i "$WAN_IF" -o "$WG_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; done
    fi
    for iface in "$IF_A" "$IF_B"; do
        while ip6tables -C FORWARD -i "$iface" -j DROP 2>/dev/null; do ip6tables -D FORWARD -i "$iface" -j DROP; done
    done
    if [[ "$MODE" != "xray" ]]; then
        while iptables -C INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null; do iptables -D INPUT -p udp --dport "$PORT" -j ACCEPT; done
    fi

    while ip rule del priority "$PREF_A" 2>/dev/null; do :; done
    while ip rule del priority "$PREF_B" 2>/dev/null; do :; done
    ip route flush table "$TABLE" 2>/dev/null || true

    systemctl disable --now wdtt-routing-firewall.service wg-exit-firewall.service 2>/dev/null || true
    systemctl daemon-reload

    if [[ "$MODE" != "xray" ]]; then
        restore_or_remove /etc/systemd/system/wdtt.service.d/routing-firewall.conf
        restore_or_remove /etc/systemd/system/wg-quick@wg-exit.service.d/routing-firewall.conf
        restore_or_remove /etc/systemd/system/wdtt-routing-firewall.service
        restore_or_remove /etc/systemd/system/wg-exit-firewall.service
        restore_or_remove /usr/local/sbin/wdtt-routing-firewall
        restore_or_remove /usr/local/sbin/wg-exit-firewall
        restore_or_remove /etc/sysctl.d/99-wg-exit.conf
        restore_or_remove "$WG_CONF"
    fi
    if [[ "$KEY_CREATED" == "1" ]]; then
        rm -f "$WG_KEY"
        log "Удалён приватный ключ, созданный этим скриптом."
    fi

    if (( RESTORE_PREVIOUS_EXIT )); then
        # The Xray conversion only stopped these units; the old EXIT config and
        # service files were deliberately retained so an explicit rollback can
        # restore the previous role without reconstructing private-key material.
        systemctl daemon-reload
        if systemctl enable wg-quick@wg-exit.service wg-exit-firewall.service \
            && systemctl restart wg-quick@wg-exit.service \
            && systemctl restart wg-exit-firewall.service; then
            printf 'ROLE=exit\nMODE=wireguard-exit\nWAN_IF=%q\nNET_A=%q\nNET_B=%q\nPORT=%q\nIP_FORWARD_BEFORE=%q\nKEY_CREATED=%q\n' \
                "$PREVIOUS_WAN_IF" "$NET_A" "$NET_B" "$PREVIOUS_PORT" \
                "$PREVIOUS_IP_FORWARD_BEFORE" "$PREVIOUS_KEY_CREATED" > /var/lib/wdtt-chain-setup/state
            chmod 600 /var/lib/wdtt-chain-setup/state
            log "Предыдущий режим EXIT WireGuard восстановлен."
        else
            warn "Не удалось полностью восстановить прежний EXIT WireGuard. Проверь wg-quick@wg-exit и wg-exit-firewall."
            rm -rf /var/lib/wdtt-chain-setup
        fi
    else
        rm -rf /var/lib/wdtt-chain-setup
    fi

    rmdir /etc/systemd/system/wdtt.service.d 2>/dev/null || true
    rmdir /etc/systemd/system/wg-quick@wg-exit.service.d 2>/dev/null || true
    systemctl daemon-reload
    sysctl --system >/dev/null 2>&1 || true
    if [[ "$ROLE" == "exit" && "$IP_FORWARD_BEFORE" =~ ^[01]$ ]]; then
        sysctl -w "net.ipv4.ip_forward=$IP_FORWARD_BEFORE" >/dev/null 2>&1 || true
    fi
    log "Откат завершён. qWDTT и его исходные настройки не удалялись."
    warn "Откат выполнен только на этом VPS. Для полного возврата исходной схемы повтори пункт 4 на втором сервере."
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
    printf '\nXray TPROXY:\n'
    iptables -t mangle -S WDTT_XRAY_TPROXY 2>/dev/null || echo "Цепочка WDTT_XRAY_TPROXY отсутствует"
    ip rule show | grep -E "($XRAY_PREF)" || true
    if [[ -x "$XRAY_HELPER" ]]; then
        echo "Xray route helper: установлен"
    fi
    printf '\nKill Switch chain:\n'
    iptables -S WDTT_WG_GUARD 2>/dev/null || echo "Цепочка WDTT_WG_GUARD отсутствует (это нормально без режима WG)"
    printf '\nСервисы:\n'
    systemctl --no-pager --full status wdtt-xray-routing.service 2>/dev/null | sed -n '1,5p' || true
    systemctl --no-pager --full status wg-quick@wg-exit.service 2>/dev/null | sed -n '1,5p' || true
    systemctl --no-pager --full status wdtt.service 2>/dev/null | sed -n '1,5p' || true
    systemctl --no-pager --full status wg-exit-firewall.service 2>/dev/null | sed -n '1,5p' || true
}

usage() {
    cat <<EOF2
WDTT setup v${SCRIPT_VERSION} — WireGuard EXIT или локальный Xray на ENTRY

Запусти без параметров для интерактивного меню:
  bash $0

Также доступны команды:
  bash $0 entry       — выбрать режим ENTRY (WireGuard или локальный Xray)
  bash $0 entry-wg    — настроить ENTRY через WireGuard EXIT
  bash $0 entry-xray  — настроить ENTRY через локальный Xray/3x-ui
  bash $0 exit        — настроить выходной WireGuard VPS
  bash $0 check    — проверить состояние конфигурации
  bash $0 rollback — удалить настройки этого скрипта на текущем сервере

Ключ WireGuard создаётся автоматически только для режима WireGuard на ENTRY/EXIT.
Для локального Xray режим WireGuard и второй VPS не требуются.
Переноси между серверами только публичные ключи. Приватные ключи не копируй.
EOF2
}

interactive_menu() {
    echo
    echo "=========================================="
    echo "       WDTT — настройка маршрутизации"
    echo "=========================================="
    echo "На каком сервере запущен скрипт?"
    echo "  1) ENTRY — входной сервер (выбор режима WireGuard или локальный Xray)"
    echo "  2) EXIT  — выходной сервер (через него клиенты выходят в интернет)"
    echo "  3) Проверить текущую конфигурацию"
    echo "  4) Удалить настройки этого скрипта (откат)"
    echo "  0) Выход"
    echo
    local choice
    read -r -p "Выбери пункт [0-4]: " choice
    case "$choice" in
        1) setup_entry ;;
        2) setup_exit ;;
        3) setup_check ;;
        4) rollback_setup ;;
        0) echo "Выход." ;;
        *) die "Неизвестный пункт меню" ;;
    esac
}

case "${1:-}" in
    keygen) setup_keygen ;;
    entry) setup_entry ;;
    entry-wg) setup_entry_wireguard ;;
    entry-xray) setup_entry_xray ;;
    exit) setup_exit ;;
    check) setup_check ;;
    rollback) rollback_setup ;;
    help|-h|--help) usage ;;
    "") interactive_menu ;;
    *) usage; exit 2 ;;
esac

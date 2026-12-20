#!/bin/bash
# ============================================================
#  kyt-node-ensure — pastikan agent node KYT benar-benar hidup
#  dan bisa dihubungi web utama (Admin -> Multi-Server).
#
#  Dipakai setelah restore / pindah VPS:
#     kyt-node-ensure            # perbaiki yang kurang (default)
#     kyt-node-ensure --check    # hanya cek, tidak mengubah apa pun
#     kyt-node-ensure --dry-run  # tampilkan rencana perbaikan
#     kyt-node-ensure --quiet    # ringkas (dipakai skrip restore)
#
#  Aman dijalankan berulang (idempoten): kalau semua sudah benar,
#  tidak ada file yang ditulis ulang dan agent tidak di-restart.
#
#  Yang diurus:
#    - config /etc/kyt-node/agent.json (valid JSON, secret, cert)
#    - binary /usr/local/sbin/kyt-node-agent (unduh kalau hilang)
#    - unit systemd kyt-node-agent.service (dibuat ulang kalau hilang)
#    - enable + start (atau restart kalau config/unit berubah)
#    - firewall: 127.0.0.1 boleh, port agent dari luar DROP
#    - cek snippet nginx /tp-node (tidak diubah, hanya dilaporkan)
#    - self-test lokal dan publik
#
#  Exit code: 0 = sehat, 1 = masih ada masalah.
# ============================================================
set -uo pipefail

CONF="${KYT_NODE_CONF:-/etc/kyt-node/agent.json}"
AGENT="${KYT_NODE_BIN:-/usr/local/sbin/kyt-node-agent}"
UNIT="${KYT_NODE_UNIT:-/etc/systemd/system/kyt-node-agent.service}"
SVC="${KYT_NODE_SERVICE:-kyt-node-agent}"
NGINX_DIR="${KYT_NGINX_CONF:-/etc/nginx/conf.d}"
REPO="${KYT_REPO:-victor3232/xhttp}"

MODE="fix"
QUIET=0
PUBLIC_CHECK=1

for arg in "$@"; do
    case "$arg" in
        --check|--verify) MODE="check" ;;
        --fix)            MODE="fix" ;;
        --dry-run)        MODE="dry" ;;
        --quiet|-q)       QUIET=1 ;;
        --no-public)      PUBLIC_CHECK=0 ;;
        -h|--help)
            sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Argumen tidak dikenal: $arg" >&2
            echo "Pakai: kyt-node-ensure [--check|--dry-run|--quiet|--no-public]" >&2
            exit 64
            ;;
    esac
done

C_RED='\033[0;31m'; C_GRN='\033[0;32m'; C_YEL='\033[0;33m'; C_CYN='\033[0;36m'; C_NC='\033[0m'
[ -t 1 ] || { C_RED=''; C_GRN=''; C_YEL=''; C_CYN=''; C_NC=''; }

N_OK=0; N_FIX=0; N_SKIP=0; N_FAIL=0
FAILED_THINGS=""

say()   { [ "$QUIET" = 1 ] || printf ' %b\n' "$*"; }
ok()    { N_OK=$((N_OK+1));   [ "$QUIET" = 1 ] || printf '   %b[OK]%b   %s\n' "$C_GRN" "$C_NC" "$*"; }
fixed() { N_FIX=$((N_FIX+1)); printf '   %b[FIX]%b  %s\n' "$C_CYN" "$C_NC" "$*"; }
skip()  { N_SKIP=$((N_SKIP+1)); [ "$QUIET" = 1 ] || printf '   %b[--]%b   %s\n' "$C_YEL" "$C_NC" "$*"; }
fail()  { N_FAIL=$((N_FAIL+1)); FAILED_THINGS="$FAILED_THINGS $2"; printf '   %b[FAIL]%b %s\n' "$C_RED" "$C_NC" "$*"; }

head1() { [ "$QUIET" = 1 ] || printf '\n %b%s%b\n' "$C_CYN" "$*" "$C_NC"; }

[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root." >&2; exit 64; }

cand_fix() { [ "$MODE" = "fix" ]; }
PY_CHK='import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")'

head1 "KYT NODE ENSURE — mode: $MODE"

# ------------------------------------------------------------
# 1. Config
# ------------------------------------------------------------
if [ ! -s "$CONF" ]; then
    fail "config tidak ditemukan: $CONF" "config"
    say "   Agent belum pernah dipasang di VPS ini."
    say "   Pasang dulu lewat: menu Utility -> 28 (Add Server)"
    say "   atau: bash <(curl -fsSL https://raw.githubusercontent.com/$REPO/main/node/install-node.sh)"
    echo
    say "Hasil: gagal — agent belum terpasang."
    exit 1
fi

if ! python3 -c 'import json,sys;json.load(open(sys.argv[1]))' "$CONF" 2>/dev/null; then
    fail "config bukan JSON valid: $CONF" "config"
    say "   Perbaiki file atau jalankan ulang Add Server."
    echo
    say "Hasil: gagal."
    exit 1
fi
ok "config ada & valid ($CONF)"

unset CF; declare -A CF=()
while IFS='=' read -r _k _v; do CF["$_k"]="$_v"; done < <(python3 - "$CONF" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def s(k, default=""):
    v = d.get(k, default)
    return "" if v is None else str(v)
print("NODE=%s" % s("node"))
print("PORT=%s" % s("port", 8787))
print("BIND=%s" % s("bind", "0.0.0.0"))
print("APIKEY=%s" % s("api_key"))
print("SECRETLEN=%s" % len(s("secret") or s("token")))
print("CERT=%s" % s("cert"))
print("KEY=%s" % s("key"))
print("DOMAIN=%s" % s("domain"))
print("REVOKED=%s" % (1 if d.get("revoked") else 0))
PY
)

NODE="${CF[NODE]:-}"; PORT="${CF[PORT]:-8787}"; BIND="${CF[BIND]:-0.0.0.0}"
SECRETLEN="${CF[SECRETLEN]:-0}"; CERT="${CF[CERT]:-/etc/xray/xray.crt}"
KEY="${CF[KEY]:-/etc/xray/xray.key}"; DOMAIN="${CF[DOMAIN]:-}"

[ -n "$NODE" ] && ok "node code: $NODE" || fail "node code kosong di config" "config"

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1024 ] || [ "$PORT" -gt 65535 ]; then
    fail "port agent tidak valid: $PORT" "config"
    PORT=8787
else
    ok "port agent: $PORT (bind $BIND)"
fi

if [ "$SECRETLEN" -lt 32 ]; then
    fail "secret/token di config kurang dari 32 karakter" "config"
else
    ok "secret tersimpan (HMAC siap)"
fi

if [ "${CF[REVOKED]:-0}" = "1" ]; then
    fail "credential node dicabut (revoked=true) -> web akan dapat 403" "revoked"
    say "   Aktifkan lagi: kyt-node enable"
else
    ok "credential aktif (tidak revoked)"
fi

if [ -z "$DOMAIN" ] && [ -s /etc/xray/domain ]; then
    DOMAIN=$(tr -d '\r\n' < /etc/xray/domain)
    say "   domain diambil dari /etc/xray/domain: $DOMAIN"
fi

# ------------------------------------------------------------
# 2. Binary agent
# ------------------------------------------------------------
if [ -s "$AGENT" ] && python3 -c "$PY_CHK" "$AGENT" 2>/dev/null; then
    ok "binary agent sehat: $AGENT"
elif [ -s "$AGENT" ]; then
    fail "binary agent korup: $AGENT" "agent"
    if cand_fix; then
        if curl -4 -fsSL --max-time 60 -o "$AGENT.new" \
            "https://raw.githubusercontent.com/$REPO/main/node/kyt-node-agent.py" \
            && python3 -c "$PY_CHK" "$AGENT.new" 2>/dev/null; then
            mv -f "$AGENT.new" "$AGENT" && chmod 755 "$AGENT"
            fixed "binary agent diunduh ulang"
        else
            rm -f "$AGENT.new"; fail "gagal mengunduh ulang binary agent" "agent"
        fi
    fi
else
    if cand_fix; then
        if curl -4 -fsSL --max-time 60 -o "$AGENT.new" \
            "https://raw.githubusercontent.com/$REPO/main/node/kyt-node-agent.py" \
            && python3 -c "$PY_CHK" "$AGENT.new" 2>/dev/null; then
            mv -f "$AGENT.new" "$AGENT" && chmod 755 "$AGENT"
            fixed "binary agent hilang -> diunduh ulang"
        else
            rm -f "$AGENT.new"; fail "binary agent hilang & gagal diunduh" "agent"
        fi
    else
        fail "binary agent hilang: $AGENT" "agent"
    fi
fi

# ------------------------------------------------------------
# 3. Sertifikat agent
# ------------------------------------------------------------
CONF_CHANGED=0
if [ -r "$CERT" ] && [ -r "$KEY" ]; then
    ok "sertifikat agent: $CERT"
else
    if [ -r /etc/xray/xray.crt ] && [ -r /etc/xray/xray.key ]; then
        if cand_fix; then
            cp -a "$CONF" "$CONF.bak-$(date +%Y%m%d-%H%M%S)"
            python3 - "$CONF" "/etc/xray/xray.crt" "/etc/xray/xray.key" <<'PY'
import json, sys
p, crt, key = sys.argv[1], sys.argv[2], sys.argv[3]
d = json.load(open(p))
d["cert"] = crt
d["key"] = key
tmp = p + ".tmp"
json.dump(d, open(tmp, "w"))
import os
os.chmod(tmp, 0o600)
os.replace(tmp, p)
PY
            CONF_CHANGED=1
            CERT=/etc/xray/xray.crt
            fixed "path sertifikat lama tidak ada -> dialihkan ke /etc/xray/xray.crt"
        else
            fail "sertifikat agent tidak ada: $CERT" "cert"
        fi
    else
        fail "sertifikat tidak ada ($CERT) dan /etc/xray/xray.crt juga tidak ada" "cert"
        say "   Terbitkan sertifikat dulu (menu Utility -> 7 Ganti Domain / fixcert)."
    fi
fi

# ------------------------------------------------------------
# 4. Unit systemd
# ------------------------------------------------------------
read -r -d '' UNIT_BODY <<'UNIT'
[Unit]
Description=KYT Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /usr/local/sbin/kyt-node-agent
Restart=always
RestartSec=3
TimeoutStopSec=10

[Install]
WantedBy=multi-user.target
UNIT

NEED_RELOAD=0
if [ ! -s "$UNIT" ]; then
    if cand_fix; then
        printf '%s\n' "$UNIT_BODY" > "$UNIT"
        chmod 644 "$UNIT"
        NEED_RELOAD=1
        fixed "unit systemd hilang -> dibuat ulang ($UNIT)"
    else
        fail "unit systemd hilang: $UNIT" "unit"
    fi
elif ! diff -q <(printf '%s\n' "$UNIT_BODY") "$UNIT" >/dev/null 2>&1; then
    if cand_fix; then
        cp -a "$UNIT" "$UNIT.bak-$(date +%Y%m%d-%H%M%S)"
        printf '%s\n' "$UNIT_BODY" > "$UNIT"
        chmod 644 "$UNIT"
        NEED_RELOAD=1
        fixed "unit systemd beda dari standar -> diseragamkan (backup .bak)"
    else
        fail "unit systemd tidak standar: $UNIT" "unit"
    fi
else
    ok "unit systemd sesuai standar"
fi

if ! command -v systemctl >/dev/null 2>&1; then
    fail "systemctl tidak tersedia (bukan systemd?)" "systemd"
else
    if [ "$NEED_RELOAD" = 1 ]; then
        cand_fix && { systemctl daemon-reload && fixed "systemd daemon-reload"; }
    fi

    if systemctl is-enabled --quiet "$SVC" 2>/dev/null; then
        ok "service $SVC enabled (hidup setelah reboot)"
    elif cand_fix; then
        systemctl enable "$SVC" >/dev/null 2>&1 && fixed "service $SVC di-enable" \
            || fail "gagal enable $SVC" "service"
    else
        fail "service $SVC belum enabled (mati setelah reboot)" "service"
    fi

    WAS_ACTIVE=0
    systemctl is-active --quiet "$SVC" 2>/dev/null && WAS_ACTIVE=1

    if [ "$WAS_ACTIVE" = 0 ]; then
        if cand_fix; then
            systemctl start "$SVC" >/dev/null 2>&1 && fixed "service $SVC dinyalakan" \
                || fail "service $SVC gagal start (cek: journalctl -u $SVC -n 50)" "service"
        else
            fail "service $SVC tidak berjalan" "service"
        fi
    elif [ "$NEED_RELOAD" = 1 ] || [ "$CONF_CHANGED" = 1 ]; then
        if cand_fix; then
            systemctl restart "$SVC" >/dev/null 2>&1 && fixed "service $SVC di-restart (config/unit berubah)" \
                || fail "service $SVC gagal restart" "service"
        fi
    else
        ok "service $SVC sedang berjalan"
    fi
fi

# ------------------------------------------------------------
# 5. Firewall port agent
# ------------------------------------------------------------
if command -v iptables >/dev/null 2>&1 && [ "$BIND" != "127.0.0.1" ] && [ "$BIND" != "::1" ]; then
    FW_CHANGED=0
    if ! iptables -C INPUT -p tcp -s 127.0.0.1 --dport "$PORT" -j ACCEPT 2>/dev/null; then
        if cand_fix; then
            iptables -I INPUT 1 -p tcp -s 127.0.0.1 --dport "$PORT" -j ACCEPT \
                && FW_CHANGED=1 && fixed "iptables: izinkan 127.0.0.1:$PORT"
        else
            fail "iptables: rule izin 127.0.0.1:$PORT belum ada" "firewall"
        fi
    fi
    if ! iptables -C INPUT -p tcp --dport "$PORT" -j DROP 2>/dev/null; then
        if cand_fix; then
            iptables -I INPUT 2 -p tcp --dport "$PORT" -j DROP \
                && FW_CHANGED=1 && fixed "iptables: DROP $PORT dari luar"
        else
            fail "iptables: port $PORT belum di-DROP dari luar" "firewall"
        fi
    fi
    if [ "$FW_CHANGED" = 1 ]; then
        netfilter-persistent save >/dev/null 2>&1 && fixed "rule firewall disimpan (netfilter-persistent)"
    elif [ "$MODE" != "check" ]; then
        ok "firewall port $PORT sudah benar"
    fi
else
    [ "$BIND" = "127.0.0.1" ] && ok "agent hanya listen di 127.0.0.1:$PORT (aman, lewat nginx)"
fi

# ------------------------------------------------------------
# 6. Snippet nginx /tp-node
# ------------------------------------------------------------
if [ -d "$NGINX_DIR" ]; then
    if grep -Rqs "location \^~ /tp-node/" "$NGINX_DIR"; then
        ok "snippet nginx /tp-node ada"
        if [ -n "$DOMAIN" ] && ! grep -Rqs "$DOMAIN" "$NGINX_DIR"; then
            skip "domain $DOMAIN belum muncul di config nginx (cek server_name)"
        fi
    else
        fail "snippet /tp-node tidak ada di $NGINX_DIR" "nginx"
        say "   Pasang lewat: curl -fsSL https://DOMAIN-WEB/tools/agent-443.sh | bash -s -- $DOMAIN"
    fi
else
    skip "folder nginx tidak ada, lewati cek /tp-node"
fi

# ------------------------------------------------------------
# 7. Self-test
# ------------------------------------------------------------
LOCAL_OK=0
if command -v curl >/dev/null 2>&1; then
    for _i in 1 2 3 4 5; do
        _out=$(curl -sk --max-time 5 "https://127.0.0.1:${PORT}/v1/ping" 2>/dev/null)
        case "$_out" in *'"ok": true'*|*'"ok":true'*) LOCAL_OK=1; break ;; esac
        sleep 1
    done
    if [ "$LOCAL_OK" = 1 ]; then
        ok "self-test lokal: https://127.0.0.1:$PORT/v1/ping -> 200"
    else
        fail "self-test lokal gagal (port $PORT tidak menjawab)" "self-test"
        say "   Cek: journalctl -u $SVC -n 50 --no-pager"
        say "   Cek: ss -tlnp | grep ':$PORT'"
    fi

    if [ "$PUBLIC_CHECK" = 1 ] && [ -n "$DOMAIN" ] && [ "$LOCAL_OK" = 1 ]; then
        if getent hosts "$DOMAIN" >/dev/null 2>&1; then
            _pub=$(curl -sk --max-time 15 "https://${DOMAIN}/tp-node/v1/ping" 2>/dev/null)
            case "$_pub" in
                *'"ok": true'*|*'"ok":true'*)
                    ok "self-test publik: https://$DOMAIN/tp-node/v1/ping -> 200" ;;
                *)
                    fail "self-test publik gagal: https://$DOMAIN/tp-node/v1/ping" "public"
                    say "   Cek DNS domain node, sertifikat TLS, dan snippet /tp-node di nginx."
                    ;;
            esac
        else
            skip "DNS $DOMAIN belum resolve, self-test publik dilewati"
        fi
    fi
else
    skip "curl tidak ada, self-test dilewati"
fi

# ------------------------------------------------------------
# Ringkasan
# ------------------------------------------------------------
echo
if [ "$QUIET" = 1 ]; then
    [ "$N_FAIL" -gt 0 ] && printf ' kyt-node-ensure: %s masalah (%s)\n' "$N_FAIL" "$FAILED_THINGS"
elif [ "$N_FAIL" = 0 ]; then
    printf ' %bHASIL: SEHAT%b — ok=%s, diperbaiki=%s, dilewati=%s\n' "$C_GRN" "$C_NC" "$N_OK" "$N_FIX" "$N_SKIP"
else
    printf ' %bHASIL: MASIH ADA MASALAH%b — ok=%s, diperbaiki=%s, gagal=%s (%s)\n' \
        "$C_RED" "$C_NC" "$N_OK" "$N_FIX" "$N_FAIL" "$FAILED_THINGS"
fi

if [ "$MODE" = "check" ] && [ "$N_FIX" = 0 ] && [ "$N_FAIL" -gt 0 ]; then
    say ""
    say "Jalankan tanpa --check untuk memperbaiki otomatis: kyt-node-ensure"
fi

[ "$N_FAIL" -eq 0 ]

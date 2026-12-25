#!/bin/bash
dateFromServer=$(curl -v --insecure --silent https://google.com/ 2>&1 | grep Date | sed -e 's/< Date: //')
biji=`date +"%Y-%m-%d" -d "$dateFromServer"`
red() { echo -e "\\033[32;1m${*}\\033[0m"; }
clear
fun_bar() {
    CMD[0]="$1"
    CMD[1]="$2"
    (
        [[ -e $HOME/fim ]] && rm $HOME/fim
        ${CMD[0]} -y >/dev/null 2>&1
        ${CMD[1]} -y >/dev/null 2>&1
        touch $HOME/fim
    ) >/dev/null 2>&1 &
    tput civis
    echo -ne "  \033[0;33mPlease Wait Loading \033[1;37m- \033[0;33m["
    while true; do
        for ((i = 0; i < 18; i++)); do
            echo -ne "\033[0;32m#"
            sleep 0.1s
        done
        [[ -e $HOME/fim ]] && rm $HOME/fim && break
        echo -e "\033[0;33m]"
        sleep 1s
        tput cuu1
        tput dl1
        echo -ne "  \033[0;33mPlease Wait Loading \033[1;37m- \033[0;33m["
    done
    echo -e "\033[0;33m]\033[1;37m -\033[1;32m OK !\033[1;37m"
    tput cnorm
}
res1() {
    wget -O menu.zip "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/menu-20261115f.zip?v=$(date +%s)"
    unzip menu.zip
    chmod +x menu/*
    mv menu/* /usr/local/sbin
    if [ -x /usr/local/sbin/kyt-akses-sniff ]; then
        /usr/local/sbin/kyt-akses-sniff /etc/xray/config.json >/dev/null 2>&1 || true
    fi
    if [ ! -f /etc/cron.d/xp_all ]; then
        printf 'SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n2 0 * * * root /usr/local/sbin/xp\n' > /etc/cron.d/xp_all
    fi
    if ! grep -q 'kyt-auto-delete' /etc/cron.d/xp_all 2>/dev/null; then
        printf '7 0 * * * root /usr/local/sbin/kyt-auto-delete\n' >> /etc/cron.d/xp_all
    fi
    chmod 644 /etc/cron.d/xp_all 2>/dev/null || true
    systemctl reload cron >/dev/null 2>&1 || service cron restart >/dev/null 2>&1 || true
    if [ -x /usr/local/sbin/trial-install.sh ]; then
        bash /usr/local/sbin/trial-install.sh
    fi
    rm -rf menu
    rm -rf menu.zip
    if [ ! -s /etc/kyt-onering.conf ]; then
        printf "# Onering bug SNI\nENABLED=1\nHOST=%s\nBUGS=support.zoom.us\n" "$(cat /etc/xray/domain 2>/dev/null)" > /etc/kyt-onering.conf
        chmod 644 /etc/kyt-onering.conf
    fi
    # pppd 2.5 (Debian 13) tidak mengenal crtscts/lock/modem.
    # Baris itu membuat L2TP gagal connect setelah restore/install.
    if [ -f /etc/ppp/options.xl2tpd ]; then
        sed -i -e '/^crtscts$/d' -e '/^lock$/d' -e '/^modem$/d' /etc/ppp/options.xl2tpd
        systemctl restart xl2tpd >/dev/null 2>&1 || true
    fi
    # Refresh limiter quota Xray: akun yang quota-nya habis TIDAK dihapus,
    # hanya dinonaktifkan supaya bisa diperpanjang.
    for _p in vmess vless trojan shadowsocks; do
        wget -q -O "/etc/xray/limit.$_p" "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/$_p?v=20261118quota1"
        chmod +x "/etc/xray/limit.$_p" 2>/dev/null
    done
    systemctl restart limitvmess limitvless limittrojan limitshadowsocks >/dev/null 2>&1 || true
    # Refresh enforcer IP limit: hitung per /24 agar IP seluler yang berputar
    # tidak dianggap multi-login.
    wget -q -O /usr/bin/limit-ip "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/limit-ip?v=20261118mullog"
    chmod +x /usr/bin/limit-ip 2>/dev/null
    wget -q -O /usr/local/sbin/limit-ip "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/limit-ip?v=20261118mullog"
    chmod +x /usr/local/sbin/limit-ip 2>/dev/null
    systemctl restart vmip vlip trip ssip >/dev/null 2>&1 || true
    # Timer Mullog: pasang/refresh engine + service + limiter suspend.
    wget -q -O /root/jeda-install.sh "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/jeda-install.sh?v=20261104"
    if [ -s /root/jeda-install.sh ]; then
        bash /root/jeda-install.sh https://raw.githubusercontent.com/victor3232/xhttp/main/ >/dev/null 2>&1 || \
          echo "Peringatan: Timer Mullog gagal dipasang."
        rm -f /root/jeda-install.sh
    fi
    rm -rf update.sh
}
netfilter-persistent
clear
echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
echo -e " \e[1;97;101m          UPDATE SCRIPT    \e[0m"
echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
echo -e ""
echo -e "  \033[1;91m update script service\033[1;37m"
fun_bar 'res1'
echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
echo -e ""
read -n 1 -s -r -p "Press [ Enter ] to back on menu"
menu

###########- COLOR CODE -##############

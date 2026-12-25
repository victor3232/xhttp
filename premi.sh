#!/bin/bash
# ==========================================
# FIX: Agar tidak muncul layar pink / needrestart (Ubuntu 22/24)
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export NEEDRESTART_SUSPEND=1
export APT_LISTCHANGES_FRONTEND=none

# Cegah prompt konflik config dpkg di semua apt-get.
if [ -d /etc/apt/apt.conf.d ]; then
    cat > /etc/apt/apt.conf.d/99kyt-noninteractive <<'EOF'
Dpkg::Options {
   "--force-confdef";
   "--force-confold";
};
EOF
fi

# Prompt Enter yang tidak menggantung saat ditinggal di tmux.
tunggu_enter() {
    local pesan="$1" detik="${2:-8}"
    if [ "${KYT_AUTO:-0}" = "1" ] || [ ! -t 0 ]; then
        return 0
    fi
    echo -e "$pesan"
    read -t "$detik" -r -p "(otomatis lanjut dalam ${detik} detik - tekan Enter untuk langsung) " _ || true
    echo ""
}

# Paksa IPv4 dan sediakan pengambil binary berbasis base64.
wget() { command wget -4 "$@"; }
curl() { command curl -4 "$@"; }
export -f wget curl 2>/dev/null || true

# Ambil binary lewat base64 supaya proxy/CDN tidak merusak byte non-teks.
get_b64() {
    local url="$1" out="$2" tmp="${2}.b64"
    wget -q --timeout=30 -O "$tmp" "$url" || curl -fsSL --max-time 60 -o "$tmp" "$url" || { rm -f "$tmp"; return 1; }
    [ -s "$tmp" ] || { rm -f "$tmp"; return 1; }
    # Tulis ke file sementara lalu rename: aman walau binary lama sedang berjalan.
    base64 -d "$tmp" > "${out}.new" || { rm -f "${out}.new" "$tmp"; return 1; }
    chmod 755 "${out}.new"
    mv -f "${out}.new" "$out" || { rm -f "${out}.new" "$tmp"; return 1; }
    rm -f "$tmp"
}

# ==== Sumber installer & lisensi (dapat dioverride) ====
# Installer/aset: KYT_REPO, argumen URL, atau default repo GitHub (raw).
KYT_RAW_DEFAULT="https://raw.githubusercontent.com/victor3232/xhttp/main"
REPO="${KYT_REPO:-$KYT_RAW_DEFAULT/}"
case "${1:-}" in
  http://*|https://*) REPO="$1" ;;
  *.*) REPO="https://$1" ;;
esac
case "$REPO" in http://*|https://*) ;; *) REPO="https://$REPO" ;; esac
# Wajib diakhiri tepat satu "/" karena semua aset memakai pola "${REPO}limit/..."
REPO="${REPO%/}/"
export KYT_REPO="$REPO"

# Menu/lisensi default ke repo GitHub (raw), terpisah dari domain installer.
LICENSE_URL="${KYT_LICENSE_URL:-$KYT_RAW_DEFAULT}"
LICENSE_URL="${LICENSE_URL%/}"
export KYT_LICENSE_URL="$LICENSE_URL"
# Selalu tulis ulang agar VPS lama yang masih memakai URL worker ikut pindah ke repo.
printf '%s\n' "$LICENSE_URL" > /etc/kyt-license.conf 2>/dev/null || true

# FIX: Agar tidak tanya restart service (Ubuntu 22/24)
if [ -f /etc/needrestart/needrestart.conf ]; then
    sed -i 's/#$nrconf{restart} = '"'"'i'"'"';/$nrconf{restart} = '"'"'a'"'"';/g' /etc/needrestart/needrestart.conf
    echo "\$nrconf{restart} = 'a';" >> /etc/needrestart/needrestart.conf
fi
# ==========================================

# ============================================================
#  apt_pasang: install paket dengan aman.
#  Kalau ada 1 paket yang sudah DIHAPUS di OS baru (mis. ntpdate,
#  libssl1.1, wondershaper di Debian 13 / Ubuntu 26), paket lain
#  TETAP terpasang. Tanpa ini, "apt install a b c" GAGAL TOTAL
#  hanya karena 1 paket tidak ada.
# ============================================================
apt_pasang() {
    # --force-confdef/confold + stdin /dev/null: cegah prompt konflik config
    # (penyebab paket seperti dropbear gagal terpasang di Ubuntu 26/Debian baru).
    local _opts=(-y --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
    DEBIAN_FRONTEND=noninteractive apt-get install "${_opts[@]}" "$@" </dev/null >/dev/null 2>&1 && return 0
    echo -e "  \033[0;33mSebagian paket tidak tersedia, memasang satu per satu...\033[0m"
    local _gagal=""
    for _p in "$@"; do
        DEBIAN_FRONTEND=noninteractive apt-get install "${_opts[@]}" "$_p" </dev/null >/dev/null 2>&1 \
            || _gagal="$_gagal $_p"
    done
    [ -n "$_gagal" ] && echo -e "  \033[0;33mDilewati (tidak ada di repo OS ini):$_gagal\033[0m"
    return 0
}

# ============================================================
#  PENGAMAN: JANGAN jalankan script ini di VPS yang ada
#  PANEL PTERODACTYL / hosting game panel.
#  Script ini menghentikan & menghapus nginx/apache dan memasang
#  haproxy di port 80/443 -> panel Pterodactyl akan MATI.
# ============================================================
PTERO=0
[ -d /var/www/pterodactyl ] && PTERO=1
[ -f /etc/pterodactyl/config.yml ] && PTERO=1
for u in pteroq wings pterodactyl; do
  systemctl list-unit-files 2>/dev/null | grep -q "^${u}\.service" && PTERO=1
done
if [ "$PTERO" = "1" ]; then
  echo ""
  echo "############################################################"
  echo "#  VPS INI TERDETEKSI MENJALANKAN PANEL PTERODACTYL        #"
  echo "#                                                          #"
  echo "#  Script ini akan:                                        #"
  echo "#    - STOP + HAPUS nginx / apache2                        #"
  echo "#    - MENIMPA /etc/nginx/nginx.conf                       #"
  echo "#    - memasang haproxy di port 80 / 443 / 8080            #"
  echo "#                                                          #"
  echo "#  Akibatnya PANEL PTERODACTYL kamu akan MATI              #"
  echo "#  (web tidak bisa dibuka, login gagal).                   #"
  echo "#                                                          #"
  echo "#  Pakai VPS LAIN yang khusus untuk VPN tunneling.         #"
  echo "############################################################"
  echo ""
  read -rp "Kalau kamu YAKIN mau lanjut, ketik YA : " paksa
  if [ "$paksa" != "YA" ]; then
    echo "Dibatalkan. Tidak ada yang diubah."
    exit 1
  fi
fi
# ============================================================

# ... lanjut ke kode script Anda di bawah ...
### Color
apt upgrade -y
apt update -y
apt_pasang lolcat
apt_pasang wondershaper
Green="\e[92;1m"
RED="\033[31m"
YELLOW="\033[33m"
BLUE="\033[36m"
FONT="\033[0m"
GREENBG="\033[42;37m"
REDBG="\033[41;37m"
OK="${Green}--->${FONT}"
ERROR="${RED}[ERROR]${FONT}"
GRAY="\e[1;30m"
NC='\e[0m'
red='\e[1;31m'
green='\e[0;32m'

# === TAMBAHAN FIX UBUNTU 22/24 (Letakkan di baris 21) ===

echo "Membersihkan Port & Service Konflik..."
systemctl stop apache2
systemctl disable apache2
apt-get purge apache2 -y
systemctl stop nginx
systemctl disable nginx
apt-get purge nginx -y
apt-get autoremove -y
# ========================================================

# ===================
clear
  # // Exporint IP AddressInformation
export IP=$( curl -sS icanhazip.com )

# // Clear Data
clear
clear && clear && clear
clear;clear;clear

  # // Banner
echo -e "${YELLOW}----------------------------------------------------------${NC}"
echo -e "  Welcome To Yass vpn Tunneling ${YELLOW}(${NC}${green} Stable Edition ${NC}${YELLOW})${NC}"
echo -e " This Will Quick Setup VPN Server On Your Server"
echo -e "  Auther : ${green}Yass vpn® ${NC}${YELLOW}(${NC} ${green} Yass vpn Tunneling ${NC}${YELLOW})${NC}"
echo -e " © Recode By My Self Dragon Tunneling${YELLOW}(${NC} 2023 ${YELLOW})${NC}"
echo -e "${YELLOW}----------------------------------------------------------${NC}"
echo ""
sleep 2
###### IZIN SC 

# // Checking Os Architecture
if [[ $( uname -m | awk '{print $1}' ) == "x86_64" ]]; then
    echo -e "${OK} Your Architecture Is Supported ( ${green}$( uname -m )${NC} )"
else
    echo -e "${EROR} Your Architecture Is Not Supported ( ${YELLOW}$( uname -m )${NC} )"
    exit 1
fi

# // Checking System
if [[ $( cat /etc/os-release | grep -w ID | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/ID//g' ) == "ubuntu" ]]; then
    echo -e "${OK} Your OS Is Supported ( ${green}$( cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g' )${NC} )"
elif [[ $( cat /etc/os-release | grep -w ID | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/ID//g' ) == "debian" ]]; then
    echo -e "${OK} Your OS Is Supported ( ${green}$( cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g' )${NC} )"
else
    echo -e "${EROR} Your OS Is Not Supported ( ${YELLOW}$( cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g' )${NC} )"
    exit 1
fi

# // IP Address Validating
if [[ $IP == "" ]]; then
    echo -e "${EROR} IP Address ( ${YELLOW}Not Detected${NC} )"
else
    echo -e "${OK} IP Address ( ${green}$IP${NC} )"
fi

# // Validate Successfull
echo ""
tunggu_enter "$( echo -e "Press ${GRAY}[ ${NC}${green}Enter${NC} ${GRAY}]${NC} For Starting Installation")" 8
clear
if [ "${EUID}" -ne 0 ]; then
		echo "You need to run this script as root"
		exit 1
fi
if [ "$(systemd-detect-virt)" == "openvz" ]; then
		echo "OpenVZ is not supported"
		exit 1
fi
red='\e[1;31m'
green='\e[0;32m'
NC='\e[0m'
#IZIN SCRIPT (sumber data: repo GitHub)
MYIP=$(curl -4 -sS --max-time 10 ipv4.icanhazip.com 2>/dev/null || wget -4 -qO- --timeout=10 ipv4.icanhazip.com 2>/dev/null)
if [ -z "$MYIP" ]; then
    MYIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
fi
echo -e "\e[32mloading...\e[0m"
clear
#########################
# USERNAME / EXPIRED (dari file izin di repo)
IZIN_TXT=$(curl -4 -fsSL --max-time 20 "$LICENSE_URL/izin" 2>/dev/null || wget -4 -qO- --timeout=20 "$LICENSE_URL/izin" 2>/dev/null)
rm -f /usr/bin/user /usr/bin/e
username=$(printf '%s\n' "$IZIN_TXT" | awk -v ip="$MYIP" '$NF==ip {print $2; exit}')
exp=$(printf '%s\n' "$IZIN_TXT" | awk -v ip="$MYIP" '$NF==ip {print $3; exit}')
[ -z "$username" ] && username="admin"
echo "$username" >/usr/bin/user
echo "$exp" >/usr/bin/e
today=$(date +%Y-%m-%d)
echo -e "\e[32mloading...\e[0m"
clear
echo -e "\e[32mloading...\e[0m"
clear
# REPO sudah diatur di bagian atas (KYT_REPO / argumen / repo GitHub raw)

####
start=$(date +%s)
secs_to_human() {
    echo "Installation time : $((${1} / 3600)) hours $(((${1} / 60) % 60)) minute's $((${1} % 60)) seconds"
}
### Status
function print_ok() {
    echo -e "${OK} ${BLUE} $1 ${FONT}"
}
function print_install() {
	echo -e "${green} =============================== ${FONT}"
    echo -e "${YELLOW} # $1 ${FONT}"
	echo -e "${green} =============================== ${FONT}"
    sleep 1
}

function print_error() {
    echo -e "${ERROR} ${REDBG} $1 ${FONT}"
}

function print_success() {
    if [[ 0 -eq $? ]]; then
		echo -e "${green} =============================== ${FONT}"
        echo -e "${Green} # $1 berhasil dipasang"
		echo -e "${green} =============================== ${FONT}"
        sleep 2
    fi
}

### Cek root
function is_root() {
    if [[ 0 == "$UID" ]]; then
        print_ok "Root user Start installation process"
    else
        print_error "The current user is not the root user, please switch to the root user and run the script again"
    fi

}

# Buat direktori xray
print_install "Membuat direktori xray"
    mkdir -p /etc/xray
    curl -s ifconfig.me > /etc/xray/ipvps
    touch /etc/xray/domain
    mkdir -p /var/log/xray
    chown www-data.www-data /var/log/xray
    chmod +x /var/log/xray
    touch /var/log/xray/access.log
    touch /var/log/xray/error.log
    mkdir -p /var/lib/kyt >/dev/null 2>&1
    # // Ram Information
    while IFS=":" read -r a b; do
    case $a in
        "MemTotal") ((mem_used+=${b/kB})); mem_total="${b/kB}" ;;
        "Shmem") ((mem_used+=${b/kB}))  ;;
        "MemFree" | "Buffers" | "Cached" | "SReclaimable")
        mem_used="$((mem_used-=${b/kB}))"
    ;;
    esac
    done < /proc/meminfo
    Ram_Usage="$((mem_used / 1024))"
    Ram_Total="$((mem_total / 1024))"
    export tanggal=`date -d "0 days" +"%d-%m-%Y - %X" `
    export OS_Name=$( cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/PRETTY_NAME//g' | sed 's/=//g' | sed 's/"//g' )
    export Kernel=$( uname -r )
    export Arch=$( uname -m )
    export IP=$( curl -s https://ipinfo.io/ip/ )

function first_setup(){
    timedatectl set-timezone Asia/Jakarta
    echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections
    echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections
    print_success "Directory Xray"
    
    # Deteksi Versi OS
    OS_ID=$(cat /etc/os-release | grep -w ID | head -n1 | sed 's/ID=//g' | sed 's/"//g')
    OS_VERSION=$(cat /etc/os-release | grep -w VERSION_ID | head -n1 | sed 's/VERSION_ID=//g' | sed 's/"//g')

    # === LOGIC UBUNTU ===
    if [[ "$OS_ID" == "ubuntu" ]]; then
        echo "Setup Dependencies Ubuntu $OS_VERSION..."
        apt update -y
        apt-get install --no-install-recommends software-properties-common -y
        
        if [[ "$OS_VERSION" == "22.04" ]] || [[ "$OS_VERSION" == "24.04" ]]; then
            echo "Terdeteksi Ubuntu $OS_VERSION..."
            # Install libssl1.1 dari repo legacy (dibutuhkan binary lama ftvpn).
            echo "deb http://security.ubuntu.com/ubuntu focal-security main" | tee /etc/apt/sources.list.d/focal-security.list
            apt-get update
            apt-get install libssl1.1 -y || echo "  libssl1.1 tidak tersedia, dilewati."
            # Jangan tinggalkan repo focal di sistem 22/24 agar apt tidak campur rilis.
            rm -f /etc/apt/sources.list.d/focal-security.list
            apt-get update -y >/dev/null 2>&1
            apt_pasang haproxy
        elif [[ "$OS_VERSION" == "20.04" ]] || [[ "$OS_VERSION" < "22.04" ]]; then
            # Ubuntu 20.04 kebawah
            add-apt-repository ppa:vbernat/haproxy-2.0 -y
            apt-get -y install haproxy=2.0.\*
        else
            # Ubuntu 24.10 / 25.xx / 26.xx dst
            # haproxy dari repo resmi sudah pakai OpenSSL 3 -> libssl1.1 tidak perlu
            echo "Terdeteksi Ubuntu Baru ($OS_VERSION) - pakai haproxy repo resmi"
            rm -f /etc/apt/sources.list.d/focal-security.list
            apt-get update -y
            apt_pasang haproxy
        fi

    # === LOGIC DEBIAN ===
    elif [[ "$OS_ID" == "debian" ]]; then
        echo "Setup Dependencies Debian $OS_VERSION..."
        
        # Hapus kunci gpg lama jika ada (bersih-bersih)
        rm -f /usr/share/keyrings/haproxy.debian.net.gpg
        rm -f /etc/apt/sources.list.d/haproxy.list
        
        if [[ "$OS_VERSION" == "11" ]] || [[ "$OS_VERSION" == "12" ]]; then
            echo "Terdeteksi Debian $OS_VERSION..."
            
            # Khusus Debian 12 Wajib Install libssl1.1 (OpenSSL 3 issue)
            if [[ "$OS_VERSION" == "12" ]]; then
                echo "deb http://security.debian.org/debian-security bullseye-security main" > /etc/apt/sources.list.d/bullseye-security.list
                apt-get update
                apt-get install libssl1.1 -y || echo "  libssl1.1 tidak tersedia di mirror, dilewati."
                # Jangan tinggalkan repo bullseye di sistem bookworm.
                rm -f /etc/apt/sources.list.d/bullseye-security.list
            fi
            
            # Debian 11 & 12 Install HAProxy langsung dari repo official (Stable)
            apt-get update
            apt_pasang haproxy
        elif [[ "$OS_VERSION" == "10" ]]; then
            # Debian 10 (Logic Lama)
            curl https://haproxy.debian.net/bernat.debian.org.gpg | \
                gpg --dearmor >/usr/share/keyrings/haproxy.debian.net.gpg
            echo deb "[signed-by=/usr/share/keyrings/haproxy.debian.net.gpg]" \
                http://haproxy.debian.net buster-backports-1.8 main \
                >/etc/apt/sources.list.d/haproxy.list
            apt-get update
            apt-get -y install haproxy=1.8.\*
        else
            # Debian 13 (trixie) dst
            # haproxy repo resmi sudah OpenSSL 3 -> libssl1.1 TIDAK ADA & tidak perlu
            echo "Terdeteksi Debian Baru ($OS_VERSION) - pakai haproxy repo resmi"
            rm -f /etc/apt/sources.list.d/bullseye-security.list
            apt-get update -y
            apt_pasang haproxy
        fi
    else
        echo -e " Your OS Is Not Supported ($OS_ID $OS_VERSION)"
        exit 1
    fi
}

# GEO PROJECT
clear
function nginx_install() {
    # // Checking System
    if [[ $(cat /etc/os-release | grep -w ID | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/ID//g') == "ubuntu" ]]; then
        print_install "Setup nginx For OS Is $(cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g')"
        # // sudo add-apt-repository ppa:nginx/stable -y 
        apt-get install nginx -y 
    elif [[ $(cat /etc/os-release | grep -w ID | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/ID//g') == "debian" ]]; then
        print_success "Setup nginx For OS Is $(cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g')"
        apt -y install nginx 
    else
        echo -e " Your OS Is Not Supported ( ${YELLOW}$(cat /etc/os-release | grep -w PRETTY_NAME | head -n1 | sed 's/=//g' | sed 's/"//g' | sed 's/PRETTY_NAME//g')${FONT} )"
        # // exit 1
    fi
}

# Update and remove packages
function base_package() {
    clear
    ########
    print_install "Menginstall Packet Yang Dibutuhkan"
    apt_pasang zip pwgen openssl netcat-openbsd socat cron bash-completion chrony
    apt_pasang figlet
    apt update -y
    apt upgrade -y
    apt dist-upgrade -y
    systemctl enable chronyd
    systemctl restart chronyd
    systemctl enable chrony
    systemctl restart chrony
    chronyc sourcestats -v
    chronyc tracking -v
    # ntpdate sudah DIHAPUS di Debian 13 & Ubuntu 26 -> pakai chrony/sistem
    apt_pasang ntpdate
    if command -v ntpdate >/dev/null 2>&1; then
        ntpdate pool.ntp.org 2>/dev/null || true
    else
        echo "  ntpdate tidak ada -> pakai chrony / systemd-timesyncd"
        systemctl enable --now chrony >/dev/null 2>&1 || \
        systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true
    fi
    apt_pasang sudo
    apt-get clean all
    apt-get autoremove -y
    apt-get install -y debconf-utils
    apt-get remove --purge exim4 -y
    apt-get remove --purge ufw firewalld -y
    apt-get install -y --no-install-recommends software-properties-common
    echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections
    echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections
    
    # PERBAIKAN DISINI:
    # 1. 'python' diganti 'python3' (Wajib untuk Debian 12 / Ubuntu 24)
    # 2. 'libcurl4-nss-dev' diganti 'libcurl4-openssl-dev' (NSS dev sudah dihapus di Debian 12)
    # Paket wajib. Yang sudah dihapus di OS baru (ntpdate, shc) otomatis dilewati.
    apt_pasang speedtest-cli vnstat libnss3-dev libnspr4-dev pkg-config libpam0g-dev libcap-ng-dev libcap-ng-utils libselinux1-dev libcurl4-openssl-dev flex bison make libnss3-tools libevent-dev bc rsyslog dos2unix zlib1g-dev libssl-dev libsqlite3-dev sed dirmngr libxml-parser-perl build-essential gcc g++ python3 htop lsof tar wget curl ruby zip unzip p7zip-full python3-pip libc6 util-linux msmtp-mta ca-certificates bsd-mailx iptables iptables-persistent netfilter-persistent net-tools openssl gnupg gnupg2 lsb-release shc cmake git screen socat xz-utils apt-transport-https gnupg1 dnsutils cron bash-completion ntpdate chrony jq openvpn easy-rsa
    # p7zip-full berubah nama jadi 7zip di Debian 13
    command -v 7z >/dev/null 2>&1 || apt_pasang 7zip
    
    print_success "Packet Yang Dibutuhkan"
}
clear
# Fungsi input domain
function pasang_domain() {
echo -e ""
clear
    echo -e "   .----------------------------------."
echo -e "   |\e[1;32mPlease Select a Domain Type Below \e[0m|"
echo -e "   '----------------------------------'"
echo -e "     \e[1;32m1)\e[0m Domain Sendiri"
#echo -e "     \e[1;32m2)\e[0m Gunakan Domain Random Khusus Digital ocean ISP LAIN ✖️ "
echo -e "   ------------------------------------"
read -p "   Please select numbers 1 or Any Button(Random) : " host
echo ""
if [[ $host == "1" ]]; then
echo -e "   \e[1;32mPlease Enter Your Subdomain $NC"
read -p "   Subdomain: " host1
echo "IP=" >> /var/lib/kyt/ipvps.conf
echo $host1 > /etc/xray/domain
echo $host1 > /root/domain
echo ""
elif [[ $host == "2" ]]; then
#install cf
wget ${REPO}limit/cf.sh && chmod +x cf.sh && ./cf.sh
rm -f /root/cf.sh
clear
else
print_install "Random Subdomain/Domain is Used"
clear
    fi
}

clear
#GANTI PASSWORD DEFAULT

clear
# Pasang SSL
function pasang_ssl() {
clear
print_install "Memasang SSL Pada Domain"
    domain=$(cat /root/domain 2>/dev/null)
    # Pakai ulang sertifikat yang masih valid agar instalasi ulang tidak kena limit Let's Encrypt.
    if [ -n "$domain" ] && [ -s /etc/xray/xray.crt ] && [ -s /etc/xray/xray.key ] \
       && openssl x509 -checkend 604800 -noout -in /etc/xray/xray.crt >/dev/null 2>&1 \
       && openssl x509 -noout -text -in /etc/xray/xray.crt 2>/dev/null | grep -q "DNS:$domain"; then
        print_success "SSL Certificate (masih valid)"
        return 0
    fi
    rm -rf /etc/xray/xray.key
    rm -rf /etc/xray/xray.crt
    domain=$(cat /root/domain)
    STOPWEBSERVER=$(lsof -i:80 | cut -d' ' -f1 | awk 'NR==2 {print $1}')
    rm -rf /root/.acme.sh
    mkdir /root/.acme.sh
    systemctl stop $STOPWEBSERVER
    systemctl stop nginx
    curl https://acme-install.netlify.app/acme.sh -o /root/.acme.sh/acme.sh
    chmod +x /root/.acme.sh/acme.sh
    /root/.acme.sh/acme.sh --upgrade --auto-upgrade
    /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
    /root/.acme.sh/acme.sh --issue -d $domain --standalone -k ec-256
    ~/.acme.sh/acme.sh --installcert -d $domain --fullchainpath /etc/xray/xray.crt --keypath /etc/xray/xray.key --ecc
    chmod 777 /etc/xray/xray.key
    print_success "SSL Certificate"
}

function make_folder_xray() {
rm -rf /etc/vmess/.vmess.db
    rm -rf /etc/vless/.vless.db
    rm -rf /etc/trojan/.trojan.db
    rm -rf /etc/shadowsocks/.shadowsocks.db
    rm -rf /etc/ssh/.ssh.db
    rm -rf /etc/bot/.bot.db
    mkdir -p /etc/bot
    mkdir -p /etc/xray
    mkdir -p /etc/vmess
    mkdir -p /etc/vless
    mkdir -p /etc/trojan
    mkdir -p /etc/shadowsocks
    mkdir -p /etc/ssh
    mkdir -p /usr/bin/xray/
    mkdir -p /var/log/xray/
    mkdir -p /var/www/html
    mkdir -p /etc/kyt/limit/vmess/ip
    mkdir -p /etc/kyt/limit/vless/ip
    mkdir -p /etc/kyt/limit/trojan/ip
    mkdir -p /etc/kyt/limit/ssh/ip
    mkdir -p /etc/limit/vmess
    mkdir -p /etc/limit/vless
    mkdir -p /etc/limit/trojan
    mkdir -p /etc/limit/ssh
    chmod +x /var/log/xray
    touch /etc/xray/domain
    touch /var/log/xray/access.log
    touch /var/log/xray/error.log
    touch /etc/vmess/.vmess.db
    touch /etc/vless/.vless.db
    touch /etc/trojan/.trojan.db
    touch /etc/shadowsocks/.shadowsocks.db
    touch /etc/ssh/.ssh.db
    touch /etc/bot/.bot.db
    echo "& plughin Account" >>/etc/vmess/.vmess.db
    echo "& plughin Account" >>/etc/vless/.vless.db
    echo "& plughin Account" >>/etc/trojan/.trojan.db
    echo "& plughin Account" >>/etc/shadowsocks/.shadowsocks.db
    echo "& plughin Account" >>/etc/ssh/.ssh.db
    }
#Instal Xray
function install_xray() {
    clear
    print_install "Core Xray v26.3.27 (Fix Root Permission | Support XHTTP/HTTPUpgrade/XTLS-Vision)"
    
    # 1. Buat Direktori Log & Config
    mkdir -p /etc/xray
    mkdir -p /var/log/xray
    mkdir -p /usr/local/share/xray
    # Tetap set permission folder, meski nanti dijalankan oleh root
    chmod +x /var/log/xray
    touch /var/log/xray/access.log
    touch /var/log/xray/error.log
    
    # 2. Download Xray Core v26.3.27 (Versi Stabil)
    ARCH=$(uname -m)
    if [[ $ARCH == "x86_64" ]]; then
        LINK="https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-linux-64.zip"
    elif [[ $ARCH == "aarch64" ]]; then
        LINK="https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-linux-arm64-v8a.zip"
    else
        print_error "Arsitektur tidak didukung!"
        exit 1
    fi

    echo "Downloading Xray Core v26.3.27..."
    wget -q -O /tmp/xray.zip "$LINK"
    
    # 3. Install & Cleanup
    unzip -o /tmp/xray.zip -d /tmp/xray_bin > /dev/null 2>&1
    mv /tmp/xray_bin/xray /usr/local/bin/xray
    chmod +x /usr/local/bin/xray
    rm -rf /tmp/xray.zip
    rm -rf /tmp/xray_bin
    
    # 4. Ambil Config & Helper
    wget -O /etc/xray/config.json "${REPO}limit/config.json" >/dev/null 2>&1
    # Kita tidak perlu download runn.service lagi karena akan kita buat manual di bawah
    
    # 5. GeoData (Wajib Update)
    wget -q -O /usr/local/share/xray/geosite.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
    wget -q -O /usr/local/share/xray/geoip.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"

    domain=$(cat /etc/xray/domain)
    
    # 6. Config Nginx & HAProxy
    clear
    curl -s ipinfo.io/city >>/etc/xray/city
    curl -s ipinfo.io/org | cut -d " " -f 2-10 >>/etc/xray/isp
    print_install "Memasang Konfigurasi Packet"
    wget -O /etc/haproxy/haproxy.cfg "${REPO}limit/haproxy.cfg" >/dev/null 2>&1
    wget -O /etc/nginx/conf.d/xray.conf "${REPO}limit/xray.conf" >/dev/null 2>&1
    sed -i "s/xxx/${domain}/g" /etc/haproxy/haproxy.cfg
    sed -i "s/xxx/${domain}/g" /etc/nginx/conf.d/xray.conf
    
    curl ${REPO}limit/nginx.conf > /etc/nginx/nginx.conf
    cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem 2>/dev/null
    haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1 && echo "HAProxy config OK" || echo "PERINGATAN: konfigurasi HAProxy perlu dicek"

    # 7. SETUP SERVICE XRAY (FIX: USER ROOT)
    # Ini bagian paling penting agar service tidak failed permission
    rm -rf /etc/systemd/system/xray.service.d
    cat >/etc/systemd/system/xray.service <<EOF
[Unit]
Description=Xray Service
Documentation=https://github.com/XTLS/Xray-core
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF

    # 8. NYALAKAN SERVICE (AUTO START)
    systemctl daemon-reload
    systemctl stop xray
    systemctl enable xray
    systemctl start xray
    systemctl restart xray
    
    print_success "Xray Core v26.3.27 Installed & Running"
}

function ssh(){
clear
print_install "Memasang Password SSH"
    wget -O /etc/pam.d/common-password "${REPO}limit/password"
chmod +x /etc/pam.d/common-password

    DEBIAN_FRONTEND=noninteractive dpkg-reconfigure keyboard-configuration
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/altgr select The default for the keyboard layout"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/compose select No compose key"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/ctrl_alt_bksp boolean false"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/layoutcode string de"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/layout select English"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/modelcode string pc105"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/model select Generic 105-key (Intl) PC"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/optionscode string "
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/store_defaults_in_debconf_db boolean true"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/switch select No temporary switch"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/toggle select No toggling"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/unsupported_config_layout boolean true"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/unsupported_config_options boolean true"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/unsupported_layout boolean true"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/unsupported_options boolean true"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/variantcode string "
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/variant select English"
    debconf-set-selections <<<"keyboard-configuration keyboard-configuration/xkb-keymap select "

# go to root
cd

# Edit file /etc/systemd/system/rc-local.service
cat > /etc/systemd/system/rc-local.service <<-END
[Unit]
Description=/etc/rc.local
ConditionPathExists=/etc/rc.local
[Service]
Type=forking
ExecStart=/etc/rc.local start
TimeoutSec=0
StandardOutput=tty
RemainAfterExit=yes
SysVStartPriority=99
[Install]
WantedBy=multi-user.target
END

# nano /etc/rc.local
cat > /etc/rc.local <<-END
#!/bin/sh -e
# rc.local
# By default this script does nothing.
exit 0
END

# Ubah izin akses
chmod +x /etc/rc.local

# enable rc local
systemctl enable rc-local
systemctl start rc-local.service

# disable ipv6
echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6
sed -i '$ i\echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6' /etc/rc.local

#update
# set time GMT +7
ln -fs /usr/share/zoneinfo/Asia/Jakarta /etc/localtime

# set locale
sed -i 's/AcceptEnv/#AcceptEnv/g' /etc/ssh/sshd_config
print_success "Password SSH"
}

function udp_mini(){
clear
print_install "Memasang Service Limit Quota"
wget -q -O /root/limit.sh "${REPO}limit/limit.sh?v=20261104" && chmod +x /root/limit.sh && bash /root/limit.sh

cd
wget -q -O /usr/bin/limit-ip "${REPO}limit/limit-ip?v=20261118mullog"
chmod +x /usr/bin/*
cd /usr/bin
sed -i 's/\r//' limit-ip
cd
clear
#SERVICE LIMIT ALL IP
cat >/etc/systemd/system/vmip.service << EOF
[Unit]
Description=My
ProjectAfter=network.target

[Service]
WorkingDirectory=/root
ExecStart=/usr/bin/limit-ip vmip
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl restart vmip
systemctl enable vmip

cat >/etc/systemd/system/vlip.service << EOF
[Unit]
Description=My
ProjectAfter=network.target

[Service]
WorkingDirectory=/root
ExecStart=/usr/bin/limit-ip vlip
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl restart vlip
systemctl enable vlip

cat >/etc/systemd/system/trip.service << EOF
[Unit]
Description=My
ProjectAfter=network.target

[Service]
WorkingDirectory=/root
ExecStart=/usr/bin/limit-ip trip
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl restart trip
systemctl enable trip
#SERVICE LIMIT QUOTA

#SERVICE VMESS
# // Installing UDP Mini
mkdir -p /usr/local/kyt/
systemctl stop udp-mini-1 udp-mini-2 udp-mini-3 2>/dev/null
get_b64 "${REPO}limit/udp-mini.b64" /usr/local/kyt/udp-mini
chmod +x /usr/local/kyt/udp-mini
wget -q -O /etc/systemd/system/udp-mini-1.service "${REPO}limit/udp-mini-1.service"
wget -q -O /etc/systemd/system/udp-mini-2.service "${REPO}limit/udp-mini-2.service"
wget -q -O /etc/systemd/system/udp-mini-3.service "${REPO}limit/udp-mini-3.service"
systemctl disable udp-mini-1
systemctl stop udp-mini-1
systemctl enable udp-mini-1
systemctl start udp-mini-1
systemctl disable udp-mini-2
systemctl stop udp-mini-2
systemctl enable udp-mini-2
systemctl start udp-mini-2
systemctl disable udp-mini-3
systemctl stop udp-mini-3
systemctl enable udp-mini-3
systemctl start udp-mini-3
print_success "Limit Quota Service"
}

# // Installing UDP Custom (SSH UDP) -> biar "Service SSH UDP" ON
function ins_udp_custom(){
clear
print_install "Memasang UDP Custom (SSH UDP)"
    wget -q -O /root/install-udp.sh "${REPO}limit/install-udp.sh" >/dev/null 2>&1
    if [ -s /root/install-udp.sh ]; then
        bash /root/install-udp.sh
    else
        echo -e "${RED}[!] Gagal mengunduh installer UDP Custom.${NC}"
    fi
print_success "UDP Custom (SSH UDP)"
}

function ssh_slow(){
clear
# // Installing UDP Mini
print_install "Memasang modul SlowDNS Server"
    wget -q -O /tmp/nameserver "${REPO}limit/nameserver" >/dev/null 2>&1
    chmod +x /tmp/nameserver
    bash /tmp/nameserver | tee /root/install.log
 print_success "SlowDNS"
}

clear
function ins_SSHD(){
clear
print_install "Memasang SSHD"
wget -q -O /etc/ssh/sshd_config "${REPO}limit/sshd" >/dev/null 2>&1
chmod 700 /etc/ssh/sshd_config
/etc/init.d/ssh restart
systemctl restart ssh
/etc/init.d/ssh status
print_success "SSHD"
}

clear
function ins_dropbear(){
clear
print_install "Menginstall Dropbear"
# Pasang paket DULU (tanpa menimpa config), baru tulis config panel.
# Urutan ini mencegah prompt konflik /etc/default/dropbear yang membuat
# paket tertinggal setengah terpasang (iU) di Ubuntu 26 / Debian baru.
apt_pasang dropbear
if [ ! -x /usr/sbin/dropbear ]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y </dev/null >/dev/null 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        dropbear dropbear-bin </dev/null >/dev/null 2>&1
fi
if [ ! -x /usr/sbin/dropbear ]; then
    echo -e "  \033[0;31m[!] Paket Dropbear GAGAL dipasang. Jalankan: apt-get install dropbear\033[0m"
    return 1
fi
wget -q -O /etc/default/dropbear "${REPO}limit/dropbear.conf"
chmod 644 /etc/default/dropbear
# Host key wajib ada agar Dropbear bisa start.
[ -d /etc/dropbear ] || { mkdir -p /etc/dropbear; chmod 700 /etc/dropbear; }
[ -s /etc/dropbear/dropbear_rsa_host_key ] || \
    dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key >/dev/null 2>&1
systemctl daemon-reload 2>/dev/null
systemctl enable dropbear >/dev/null 2>&1
systemctl restart dropbear >/dev/null 2>&1 || /etc/init.d/dropbear restart >/dev/null 2>&1
sleep 1
if systemctl is-active --quiet dropbear; then
    echo -e "  \033[0;32m[ok] Dropbear aktif (port 143 & 109)\033[0m"
else
    echo -e "  \033[0;33m[!] Dropbear belum aktif, detail:\033[0m"
    journalctl -u dropbear -n 8 --no-pager 2>/dev/null | sed 's/^/      /'
fi
print_success "Dropbear"
}

clear
function ins_vnstat(){
clear
print_install "Menginstall Vnstat"
# setting vnstat
apt -y install vnstat > /dev/null 2>&1
/etc/init.d/vnstat restart
apt -y install libsqlite3-dev > /dev/null 2>&1
wget https://humdi.net/vnstat/vnstat-2.6.tar.gz
tar zxvf vnstat-2.6.tar.gz
cd vnstat-2.6
./configure --prefix=/usr --sysconfdir=/etc && make && make install
cd
vnstat -u -i $NET
sed -i 's/Interface "'""eth0""'"/Interface "'""$NET""'"/g' /etc/vnstat.conf
chown vnstat:vnstat /var/lib/vnstat -R
systemctl enable vnstat
/etc/init.d/vnstat restart
/etc/init.d/vnstat status
rm -f /root/vnstat-2.6.tar.gz
rm -rf /root/vnstat-2.6
print_success "Vnstat"
}

function ins_openvpn(){
clear
print_install "Menginstall OpenVPN"
#OpenVPN
wget ${REPO}limit/openvpn &&  chmod +x openvpn && ./openvpn
/etc/init.d/openvpn restart
print_success "OpenVPN"
}

function ins_l2tp_ikev2(){
clear
print_install "Menginstall L2TP/IPsec & IKEv2 (StrongSwan + xl2tpd)"
wget -q -O /tmp/l2tp-install "${REPO}limit/l2tp-install"
chmod +x /tmp/l2tp-install
bash /tmp/l2tp-install
print_success "L2TP/IPsec & IKEv2"
}

function ins_backup(){
clear
print_install "Memasang Backup Server"
#BackupOption
apt_pasang rclone
printf "q\n" | rclone config
wget -O /root/.config/rclone/rclone.conf "${REPO}limit/rclone.conf"
#Install Wondershaper
cd /bin
git clone  https://github.com/magnific0/wondershaper.git
cd wondershaper
sudo make install
cd
rm -rf wondershaper
echo > /home/limit
apt_pasang msmtp-mta ca-certificates bsd-mailx
cat<<EOF>>/etc/msmtprc
defaults
tls on
tls_starttls on
tls_trust_file /etc/ssl/certs/ca-certificates.crt

account default
host smtp.gmail.com
port 587
auth on
user oceantestdigital@gmail.com
from oceantestdigital@gmail.com
password jokerman77 
logfile ~/.msmtp.log
EOF
chown -R www-data:www-data /etc/msmtprc
wget -q -O /etc/ipserver "${REPO}limit/ipserver" && bash /etc/ipserver
print_success "Backup Server"
}

clear
function ins_swab(){
clear
print_install "Memasang Swap 1 G"
gotop_latest="$(curl -s https://api.github.com/repos/xxxserxxx/gotop/releases | grep tag_name | sed -E 's/.*"v(.*)".*/\1/' | head -n 1)"
    gotop_link="https://github.com/xxxserxxx/gotop/releases/download/v$gotop_latest/gotop_v"$gotop_latest"_linux_amd64.deb"
    curl -sL "$gotop_link" -o /tmp/gotop.deb
    dpkg -i /tmp/gotop.deb >/dev/null 2>&1
    
        # > Buat swap sebesar 1G
    swapoff /swapfile >/dev/null 2>&1
    dd if=/dev/zero of=/swapfile bs=1024 count=1048576
    mkswap /swapfile
    chown root:root /swapfile
    chmod 0600 /swapfile >/dev/null 2>&1
    swapon /swapfile >/dev/null 2>&1
    grep -q '^/swapfile' /etc/fstab 2>/dev/null || sed -i '$ i\/swapfile      swap swap   defaults    0 0' /etc/fstab

    # > Singkronisasi jam
    chronyd -q 'server 0.id.pool.ntp.org iburst'
    chronyc sourcestats -v
    chronyc tracking -v
    
    wget ${REPO}limit/bbr.sh &&  chmod +x bbr.sh && ./bbr.sh
print_success "Swap 1 G"
}

function ins_Fail2ban(){
clear
print_install "Menginstall Fail2ban"
#apt -y install fail2ban > /dev/null 2>&1
#sudo systemctl enable --now fail2ban
#/etc/init.d/fail2ban restart
#/etc/init.d/fail2ban status

# Instal DDOS Flate (idempotent: jangan hentikan instalasi saat dijalankan ulang)
if [ -d '/usr/local/ddos' ]; then
	rm -rf /usr/local/ddos
fi
mkdir -p /usr/local/ddos

clear
# banner
grep -q '^Banner /etc/kyt.txt' /etc/ssh/sshd_config 2>/dev/null || echo "Banner /etc/kyt.txt" >>/etc/ssh/sshd_config
sed -i 's@DROPBEAR_BANNER=""@DROPBEAR_BANNER="/etc/kyt.txt"@g' /etc/default/dropbear

# Ganti Banner
wget -O /etc/kyt.txt "${REPO}limit/issue.net"
print_success "Fail2ban"
}

function ins_epro(){
clear
print_install "Menginstall ePro WebSocket Proxy"
    systemctl stop ws 2>/dev/null
    get_b64 "${REPO}limit/ws.b64" /usr/bin/ws
    wget -O /usr/bin/tun.conf "${REPO}limit/tun.conf" >/dev/null 2>&1
    wget -O /etc/systemd/system/ws.service "${REPO}limit/ws.service" >/dev/null 2>&1
    chmod +x /etc/systemd/system/ws.service
    chmod +x /usr/bin/ws
    chmod 644 /usr/bin/tun.conf
systemctl disable ws
systemctl stop ws
systemctl enable ws
systemctl start ws
systemctl restart ws
wget -q -O /usr/local/share/xray/geosite.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" >/dev/null 2>&1
wget -q -O /usr/local/share/xray/geoip.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" >/dev/null 2>&1
get_b64 "${REPO}limit/ftvpn.b64" /usr/sbin/ftvpn
chmod +x /usr/sbin/ftvpn
iptables -A FORWARD -m string --string "get_peers" --algo bm -j DROP
iptables -A FORWARD -m string --string "announce_peer" --algo bm -j DROP
iptables -A FORWARD -m string --string "find_node" --algo bm -j DROP
iptables -A FORWARD -m string --algo bm --string "BitTorrent" -j DROP
iptables -A FORWARD -m string --algo bm --string "BitTorrent protocol" -j DROP
iptables -A FORWARD -m string --algo bm --string "peer_id=" -j DROP
iptables -A FORWARD -m string --algo bm --string ".torrent" -j DROP
iptables -A FORWARD -m string --algo bm --string "announce.php?passkey=" -j DROP
iptables -A FORWARD -m string --algo bm --string "torrent" -j DROP
iptables -A FORWARD -m string --algo bm --string "announce" -j DROP
iptables -A FORWARD -m string --algo bm --string "info_hash" -j DROP
iptables-save > /etc/iptables.up.rules
iptables-restore -t < /etc/iptables.up.rules
netfilter-persistent save
netfilter-persistent reload

# remove unnecessary files
cd
apt autoclean -y >/dev/null 2>&1
apt autoremove -y >/dev/null 2>&1
print_success "ePro WebSocket Proxy"
}

# HCR relay (SSH tunnel) on dedicated TCP/8811.
# Does not modify HAProxy/Nginx listeners; refuses to take over an occupied port.
function ins_hcr(){
    clear
    print_install "Memasang HCR SSH Relay (TLS + Plain) pada TCP/8811"
    local bundle=/tmp/hcr.zip stage=/opt/hcr domain
    domain=$(cat /etc/xray/domain 2>/dev/null)
    [ -n "$domain" ] || { echo "HCR dilewati: domain belum tersedia"; return 1; }
    if ss -H -lnt 2>/dev/null | awk '{print $4}' | grep -Eq '(^|:)8811$'; then
        echo "ERROR: TCP/8811 sudah digunakan service lain; HCR tidak mengambil alih port."
        return 1
    fi
    [ -s /etc/xray/xray.crt ] && [ -s /etc/xray/xray.key ] || {
        echo "ERROR: sertifikat domain Xray tidak ditemukan; HCR tidak dipasang."
        return 1
    }
    rm -f "$bundle"
    wget -q -O "$bundle" "${REPO}limit/hcr.zip" || {
        echo "ERROR: gagal mengunduh limit/hcr.zip dari repo."
        rm -f "$bundle"
        return 1
    }
    unzip -tq "$bundle" >/dev/null 2>&1 || {
        echo "ERROR: limit/hcr.zip tidak valid."
        rm -f "$bundle"
        return 1
    }
    install -d -o root -g root -m 0755 "$stage"
    unzip -oq "$bundle" -d "$stage"
    rm -f "$bundle"
    [ -x "$stage/install.sh" ] && [ -f "$stage/hcr-server" ] || {
        echo "ERROR: bundle HCR harus berisi install.sh dan hcr-server."
        return 1
    }
    chown -R root:root "$stage"
    chmod 0755 "$stage"
    chmod 0755 "$stage/install.sh" "$stage/hcr-server"
    # Protect the root-owned files before copying the TLS private key.
    chmod go-w "$stage" "$stage/install.sh" "$stage/hcr-server"
    install -o root -g root -m 0644 /etc/xray/xray.crt "$stage/fullchain.pem"
    install -o root -g root -m 0600 /etc/xray/xray.key "$stage/privkey.pem"
    (cd "$stage" && ./install.sh --port 8811 --transport auto) || {
        echo "ERROR: installer HCR gagal; periksa systemctl status/journalctl hcr-server."
        return 1
    }
    iptables -w -C INPUT -p tcp --dport 8811 -j ACCEPT 2>/dev/null ||
        iptables -w -I INPUT 1 -p tcp --dport 8811 -j ACCEPT
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -w -C INPUT -p tcp --dport 8811 -j ACCEPT 2>/dev/null ||
            ip6tables -w -I INPUT 1 -p tcp --dport 8811 -j ACCEPT
    fi
    netfilter-persistent save >/dev/null 2>&1 || true
    systemctl is-active --quiet hcr-server || {
        echo "ERROR: HCR service tidak active setelah instalasi."
        return 1
    }
    print_success "HCR SSH Relay aktif pada TCP/8811 (TLS + Plain), target 127.0.0.1:22"
    echo "Catatan: izinkan TCP/8811 pada firewall provider/cloud bila ada."
}

function ins_restart(){
clear
print_install "Restarting  All Packet"
/etc/init.d/nginx restart
/etc/init.d/openvpn restart
/etc/init.d/ssh restart
/etc/init.d/dropbear restart
/etc/init.d/fail2ban restart
/etc/init.d/vnstat restart
systemctl restart haproxy
/etc/init.d/cron restart
    systemctl daemon-reload
    systemctl start netfilter-persistent
    systemctl enable --now nginx
    systemctl enable --now xray
    systemctl enable --now rc-local
    systemctl enable --now dropbear
    systemctl enable --now openvpn
    systemctl enable --now cron
    systemctl enable --now haproxy
    systemctl enable --now netfilter-persistent
    systemctl enable --now ws
    systemctl enable --now fail2ban
history -c
echo "unset HISTFILE" >> /etc/profile

cd
rm -f /root/openvpn
rm -f /root/key.pem
rm -f /root/cert.pem
print_success "All Packet"
}

#Instal Menu
function menu(){
    clear
    print_install "Memasang Menu Packet"
    wget -O menu.zip "${REPO}limit/menu-20261115f.zip?v=$(date +%s)"
    rm -rf menu
    unzip -oq menu.zip
    chmod +x menu/*
    mv menu/* /usr/local/sbin
    if [ -x /usr/local/sbin/kyt-akses-sniff ]; then
        /usr/local/sbin/kyt-akses-sniff /etc/xray/config.json >/dev/null 2>&1 || true
    fi
    if [ -x /usr/local/sbin/trial-install.sh ]; then
        bash /usr/local/sbin/trial-install.sh
    fi
    rm -rf menu
    rm -rf menu.zip
    # Onering bug SNI: host = domain VPS, bug ditambah lewat: kyt-onering add bug.domain
    if [ ! -s /etc/kyt-onering.conf ]; then
        printf "# Onering bug SNI\nENABLED=1\nHOST=%s\nBUGS=support.zoom.us\n" "$(cat /etc/xray/domain 2>/dev/null)" > /etc/kyt-onering.conf
        chmod 644 /etc/kyt-onering.conf
    fi
}

# Timer Mullog (suspend sementara akun SSH/Xray)
function jeda_mullog(){
    clear
    print_install "Memasang Timer Mullog"
    wget -q -O /root/jeda-install.sh "${REPO}limit/jeda-install.sh?v=20261104" \
      || wget -q -O /root/jeda-install.sh "https://raw.githubusercontent.com/victor3232/xhttp/main/limit/jeda-install.sh?v=20261104"
    if [ -s /root/jeda-install.sh ]; then
        if bash /root/jeda-install.sh "$REPO"; then
            print_success "Timer Mullog"
        else
            echo -e "${RED}Timer Mullog gagal dipasang. Jalankan ulang premi.sh.${NC}"
        fi
        rm -f /root/jeda-install.sh
    else
        echo -e "${RED}Gagal mengunduh installer Timer Mullog${NC}"
    fi
}

# Fix Real IP (SSH WS + Xray)
function fix_realip(){
    clear
    print_install "Fix Real IP (SSH WS + Xray)"
    wget -O /root/fix-realip.sh ${REPO}fix-realip.sh >/dev/null 2>&1
    if [ -f /root/fix-realip.sh ]; then
        bash /root/fix-realip.sh
        rm -f /root/fix-realip.sh
    fi
    print_success "Real IP Fix"
}

# Membaut Default Menu 
function profile(){
clear
    cat >/root/.profile <<EOF
# ~/.profile: executed by Bourne-compatible login shells.
if [ "$BASH" ]; then
    if [ -f ~/.bashrc ]; then
        . ~/.bashrc
    fi
fi
mesg n || true
menu
EOF

cat >/etc/cron.d/xp_all <<-END
		SHELL=/bin/sh
		PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
		2 0 * * * root /usr/local/sbin/xp
		7 0 * * * root /usr/local/sbin/kyt-auto-delete
	END
	cat >/etc/cron.d/logclean <<-END
		SHELL=/bin/sh
		PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
		*/20 * * * * root /usr/local/sbin/clearlog
		END
    chmod 644 /root/.profile
	
    cat >/etc/cron.d/daily_reboot <<-END
		SHELL=/bin/sh
		PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
		0 5 * * * root /sbin/reboot
	END

    echo "*/1 * * * * root echo -n > /var/log/nginx/access.log" >/etc/cron.d/log.nginx
    echo "*/1 * * * * root echo -n > /var/log/xray/access.log" >>/etc/cron.d/log.xray
    service cron restart
    cat >/home/daily_reboot <<-END
		5
	END

cat >/etc/systemd/system/rc-local.service <<EOF
[Unit]
Description=/etc/rc.local
ConditionPathExists=/etc/rc.local
[Service]
Type=forking
ExecStart=/etc/rc.local start
TimeoutSec=0
StandardOutput=tty
RemainAfterExit=yes
SysVStartPriority=99
[Install]
WantedBy=multi-user.target
EOF

echo "/bin/false" >>/etc/shells
echo "/usr/sbin/nologin" >>/etc/shells
cat >/etc/rc.local <<EOF
#!/bin/bash
# rc.local
# By default this script does nothing.
iptables -I INPUT -p udp --dport 5300 -j ACCEPT
iptables -t nat -I PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5300
systemctl restart netfilter-persistent
exit 0
EOF

    chmod +x /etc/rc.local
    
    AUTOREB=$(cat /home/daily_reboot)
    SETT=11
    if [ $AUTOREB -gt $SETT ]; then
        TIME_DATE="PM"
    else
        TIME_DATE="AM"
    fi
print_success "Menu Packet"
}

# Ganti password root default (dipanggil di instal()) — definisi sebelumnya hilang
function password_default(){
    clear
    print_install "Setup Password Default"
    # Izinkan login root + password (cloud image sering disable)
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    if [ -d /etc/ssh/sshd_config.d ]; then
        cat >/etc/ssh/sshd_config.d/99-vpn.conf <<EOF
PermitRootLogin yes
PasswordAuthentication yes
EOF
    fi
    systemctl restart ssh >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1
    print_success "Password Default"
}

# Finalisasi instalasi (dipanggil di instal()) — definisi sebelumnya hilang
# Reboot final tetap ditangani di akhir script (setelah user tekan Enter)
function restart_system(){
    history -c >/dev/null 2>&1 || true
    ensure_haproxy
    print_success "Instalasi Selesai"
}

# Pastikan HAProxy selalu aktif (fix hap.pem, validasi config, auto-restart)
function ensure_haproxy(){
    print_install "Memastikan HAProxy Aktif"

    # 1) Selalu selaraskan hap.pem dengan sertifikat Xray (xray.crt + xray.key).
    #    Ini mencegah port 443 memakai cert lama/basi setelah renew/ubah domain.
    if [ -s /etc/xray/xray.crt ] && [ -s /etc/xray/xray.key ]; then
        cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem
        chmod 600 /etc/haproxy/hap.pem 2>/dev/null
    elif [ ! -s /etc/haproxy/hap.pem ] || ! grep -q "BEGIN CERTIFICATE" /etc/haproxy/hap.pem 2>/dev/null; then
        DOM=$(cat /etc/xray/domain 2>/dev/null)
        [ -z "$DOM" ] && DOM=$(cat /root/domain 2>/dev/null)
        [ -z "$DOM" ] && DOM="localhost"
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
            -keyout /etc/xray/xray.key -out /etc/xray/xray.crt \
            -subj "/CN=${DOM}" >/dev/null 2>&1
        cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem
        chmod 600 /etc/haproxy/hap.pem 2>/dev/null
    fi

    # 2) Biarkan systemd otomatis menghidupkan ulang HAProxy bila mati
    mkdir -p /etc/systemd/system/haproxy.service.d
    cat >/etc/systemd/system/haproxy.service.d/override.conf <<EOF
[Service]
Restart=always
RestartSec=3
EOF

    systemctl daemon-reload

    # 3) Validasi konfigurasi haproxy (tampilkan penyebab bila gagal)
    if ! haproxy -c -f /etc/haproxy/haproxy.cfg >/tmp/hapcheck.log 2>&1; then
        echo -e "${RED}[!] Konfigurasi HAProxy tidak valid:${NC}"
        tail -n 8 /tmp/hapcheck.log
    fi

    # 4) Enable + Restart, lalu verifikasi
    systemctl enable haproxy >/dev/null 2>&1
    systemctl restart haproxy >/dev/null 2>&1
    sleep 1
    if systemctl is-active --quiet haproxy; then
        print_success "HAProxy Running"
    else
        echo -e "${RED}[!] HAProxy gagal start. Detail:${NC}"
        systemctl status haproxy --no-pager -l 2>&1 | tail -n 12
    fi
}

# Restart layanan after install
function enable_services(){
    clear
    print_install "Enable Service"
    
    # === TAMBAHAN FIX UBUNTU 22/24 ===
    # Fix Izin Akses rc.local (Wajib untuk Ubuntu 22/24)
    chown root:root /etc/rc.local
    chmod +x /etc/rc.local
    
    # Reload & Start Service
    systemctl daemon-reload
    systemctl enable rc-local
    systemctl start rc-local
    systemctl restart rc-local
    systemctl enable cron
    systemctl restart cron
    # =================================
    
    systemctl start netfilter-persistent
    systemctl enable --now netfilter-persistent
    systemctl restart nginx
    systemctl restart xray
    ensure_haproxy
    
    print_success "Enable Service"
    clear
}

# Fingsi Install Script
function instal(){
clear
    first_setup
    nginx_install
    base_package
    make_folder_xray
    pasang_domain
    password_default
    pasang_ssl
    install_xray
    ssh
    udp_mini
    # SlowDNS TIDAK dipasang otomatis; aktifkan manual via menu SLOWDNS SETTING.
    ins_SSHD
    ins_dropbear
    ins_vnstat
    ins_openvpn
    ins_l2tp_ikev2
    ins_backup
    ins_swab
    ins_Fail2ban
    ins_epro
    ins_hcr
    ins_restart
    menu
    jeda_mullog
    fix_realip
    profile
    enable_services
    ins_udp_custom
    restart_system
}
instal
echo ""
history -c
rm -rf /root/menu
rm -rf /root/*.zip
rm -rf /root/*.sh
rm -rf /root/LICENSE
rm -rf /root/README.md
rm -rf /root/domain
#sudo hostnamectl set-hostname $user
secs_to_human "$(($(date +%s) - ${start}))"
[ -n "$username" ] && sudo hostnamectl set-hostname "$username" 2>/dev/null
echo -e "${green} Script Successfull Installed"
echo ""
if [ "${KYT_NO_REBOOT:-0}" = "1" ]; then
    echo "Reboot dilewati (KYT_NO_REBOOT=1)."
else
    echo "Reboot otomatis dalam 10 detik..."
    if [ -t 0 ]; then
        read -t 10 -r -p "Press Enter untuk reboot sekarang " _ || true
        echo ""
    fi
    reboot
fi

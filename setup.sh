#!/bin/bash
set -euo pipefail

LOG_FILE="/var/log/vpn-setup.log"
exec > >(tee -a "$LOG_FILE") 2>&1
echo "=== $(date) ==="

# =============================================================================
#  IKEv2/IPsec VPN setup (StrongSwan + Let's Encrypt)
#  Ubuntu 22.04 / 24.04
#  Authentication: username + password (EAP-MSCHAPv2)
#
#  One-liner install:
#    sudo bash <(curl -fsSL https://raw.githubusercontent.com/edge324/ikev2-ipsec-setup/main/setup.sh)
# =============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()    { echo -e "${GREEN}[✓]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }
section() { echo -e "\n${BOLD}${CYAN}▶ $*${NC}"; }

# =============================================================================
# 0. Input
# =============================================================================
section "Configuration"

[[ $EUID -ne 0 ]] && error "Run as root: sudo bash $0"

read -rp "VPN domain (e.g. vpn.example.com): " VPN_DOMAIN
[[ -z "$VPN_DOMAIN" ]] && error "Domain is required"

read -rp "Email for Let's Encrypt notifications: " CERTBOT_EMAIL
[[ -z "$CERTBOT_EMAIL" ]] && error "Email is required"

VPN_SUBNET="10.10.10.0/24"
VPN_DNS="8.8.8.8,8.8.4.4"

echo ""
read -rp "First VPN username: " FIRST_USER
[[ -z "$FIRST_USER" ]] && error "At least one user is required"

read -rsp "Password for '${FIRST_USER}' (leave blank to auto-generate): " FIRST_PASS
echo ""
if [[ -z "$FIRST_PASS" ]]; then
  # || true: head exits early → tr receives SIGPIPE → exit code 141 under set -euo pipefail
  FIRST_PASS=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 12 || true)
  echo -e "  Generated password: ${BOLD}${FIRST_PASS}${NC}"
fi

if [[ "$FIRST_PASS" == *'"'* ]]; then
  error "Password must not contain a double-quote character"
fi

VPN_USERS=("${FIRST_USER}:${FIRST_PASS}")

echo ""
info "Domain:  ${VPN_DOMAIN}"
info "Email:   ${CERTBOT_EMAIL}"
info "User:    ${FIRST_USER}"

# =============================================================================
# 1. Pre-flight checks
# =============================================================================
section "Pre-flight checks"

if ! grep -qiE 'ubuntu' /etc/os-release 2>/dev/null; then
  warn "Not Ubuntu — script is untested on other distributions"
fi

LE_DIR="/etc/letsencrypt/live/${VPN_DOMAIN}"

if [[ ! -d "$LE_DIR" ]]; then
  # Only check port 80 if a new certificate needs to be obtained
  if ss -tlnp | grep -qE ':80\b'; then
    error "Port 80 is in use. Stop the process and retry.
  Check: ss -tlnp | grep ':80'"
  fi

  # Warn if domain does not resolve to this server's IP
  SERVER_IP=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null || true)
  DOMAIN_IP=$(getent hosts "$VPN_DOMAIN" | awk '{print $1}' || true)
  if [[ -n "$SERVER_IP" && -n "$DOMAIN_IP" && "$SERVER_IP" != "$DOMAIN_IP" ]]; then
    warn "Domain ${VPN_DOMAIN} resolves to ${DOMAIN_IP}, but this server's IP is ${SERVER_IP}"
    warn "Let's Encrypt will fail unless DNS points to this server"
    if [[ ! -t 0 ]]; then
      error "Non-interactive mode with DNS mismatch — aborting. Fix DNS and retry."
    fi
    read -rp "Continue anyway? [y/N] " CONFIRM
    [[ "$CONFIRM" =~ ^[Yy]$ ]] || exit 1
  fi
fi

# Detect whether this is a fresh install or a re-run/update
IS_UPDATE=false
if systemctl cat strongswan-starter.service &>/dev/null; then
  _SVC="strongswan-starter"
else
  _SVC="strongswan"
fi
systemctl is-active --quiet "$_SVC" 2>/dev/null && IS_UPDATE=true
unset _SVC

info "Checks passed"

# =============================================================================
# 2. Install packages
# =============================================================================
section "Installing packages"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  strongswan \
  strongswan-pki \
  libcharon-extra-plugins \
  libcharon-extauth-plugins \
  libstrongswan-extra-plugins \
  certbot \
  iptables-persistent \
  curl

info "Packages installed"

# =============================================================================
# 3. Obtain Let's Encrypt certificate (RSA — required for iOS)
# =============================================================================
section "Obtaining Let's Encrypt certificate"

if [[ -d "$LE_DIR" ]]; then
  warn "Certificate for ${VPN_DOMAIN} already exists — skipping certbot"
else
  certbot certonly \
    --standalone \
    --non-interactive \
    --agree-tos \
    --key-type rsa \
    --preferred-chain "ISRG Root X1" \
    --email "$CERTBOT_EMAIL" \
    -d "$VPN_DOMAIN"
  info "Certificate obtained (RSA, ISRG Root X1 chain)"
fi

# Deploy hook: splits chain.pem into separate files and reloads StrongSwan.
# StrongSwan reads only the FIRST certificate from a multi-cert PEM file, so the
# Let's Encrypt Gen Y chain (YR2 + cross-signed Root YR) must be stored as
# individual files in cacerts/. Without this, Ubuntu clients fail with
# "no trusted RSA public key found".
cat > /etc/letsencrypt/renewal-hooks/deploy/split-chain-for-strongswan.sh <<'EOF'
#!/bin/bash
set -e
LINEAGE="${RENEWED_LINEAGE:-}"
if [[ -z "$LINEAGE" ]]; then
  LINEAGE=$(find /etc/letsencrypt/live -mindepth 1 -maxdepth 1 -type d | head -1)
fi
CHAIN="$LINEAGE/chain.pem"
CADIR="/etc/ipsec.d/cacerts"
rm -f "$CADIR"/issuer-*.pem "$CADIR/chain.pem"
csplit -z -f "$CADIR/issuer-" -b "%d.pem" "$CHAIN" '/-----BEGIN CERTIFICATE-----/' '{*}'
ipsec rereadall 2>/dev/null || true
EOF
chmod +x /etc/letsencrypt/renewal-hooks/deploy/split-chain-for-strongswan.sh

# =============================================================================
# 4. Place certificates in /etc/ipsec.d
# =============================================================================
section "Placing certificates"

# Cert and key via symlinks
ln -sf "${LE_DIR}/fullchain.pem" /etc/ipsec.d/certs/cert.pem
ln -sf "${LE_DIR}/privkey.pem"   /etc/ipsec.d/private/privkey.pem

# CA chain: split chain.pem into separate files.
# StrongSwan reads only the first certificate from a file, so a single
# chain.pem does not work — each intermediate CA must be a separate file.
CADIR="/etc/ipsec.d/cacerts"
rm -f "$CADIR"/issuer-*.pem
csplit -z -f "$CADIR/issuer-" -b "%d.pem" "${LE_DIR}/chain.pem" \
  '/-----BEGIN CERTIFICATE-----/' '{*}'

# AppArmor's charon profile allows only /etc/ipsec.d/** — symlinks lead into
# /etc/letsencrypt/archive/ which needs explicit access
APPARMOR_LOCAL="/etc/apparmor.d/local/usr.lib.ipsec.charon"
if [[ -f "$APPARMOR_LOCAL" ]] && ! grep -q 'letsencrypt' "$APPARMOR_LOCAL"; then
  echo '/etc/letsencrypt/   r,' >> "$APPARMOR_LOCAL"
  echo '/etc/letsencrypt/** r,' >> "$APPARMOR_LOCAL"
  apparmor_parser -r /etc/apparmor.d/usr.lib.ipsec.charon 2>/dev/null || true
  info "AppArmor: added access to /etc/letsencrypt/"
fi

info "Certificates placed"

# =============================================================================
# 5. Configure StrongSwan
# =============================================================================
section "Configuring StrongSwan (ipsec.conf)"

VPN_DNS_CONF=$(echo "$VPN_DNS" | sed 's/,/, /g')

cat > /etc/ipsec.conf <<EOF
config setup
  strictcrlpolicy=no
  uniqueids=never

conn shared
  ike=aes256-sha256-modp2048,aes256-sha384-modp2048,aes256-sha512-modp2048,aes256gcm128-sha256-modp2048,aes256gcm128-sha384-modp2048,aes256gcm128-sha512-modp2048,aes256-sha256-modp1024,aes256-sha1-modp1024,aes128-sha256-modp1024,aes128-sha1-modp1024
  esp=aes256-sha256,aes256-sha1,aes128-sha256,aes128-sha1,aes256-sha256-modp2048,aes256gcm128-sha256-modp2048

conn ikev2-vpn
  also=shared
  auto=add
  compress=no
  type=tunnel
  keyexchange=ikev2
  fragmentation=yes
  forceencaps=yes
  dpdaction=clear
  dpddelay=300s
  rekey=no
  left=%any
  leftid=@${VPN_DOMAIN}
  leftcert=cert.pem
  leftsendcert=always
  leftsubnet=0.0.0.0/0
  right=%any
  rightid=%any
  rightauth=eap-mschapv2
  eap_identity=%any
  rightsourceip=${VPN_SUBNET}
  rightdns=${VPN_DNS_CONF}
  rightsendcert=never
EOF

info "ipsec.conf written"

# =============================================================================
# 6. VPN users (ipsec.secrets)
# =============================================================================
section "Configuring VPN users (ipsec.secrets)"

SECRETS_CREATED=false
if [[ ! -f /etc/ipsec.secrets ]]; then
  cat > /etc/ipsec.secrets <<EOF
# IKEv2 VPN — private key (filename relative to /etc/ipsec.d/private/)
${VPN_DOMAIN} : RSA "privkey.pem"

# VPN users (EAP-MSCHAPv2)
EOF

  for USER_ENTRY in "${VPN_USERS[@]}"; do
    VPN_USER="${USER_ENTRY%%:*}"
    VPN_PASS="${USER_ENTRY#*:}"
    if [[ "$VPN_PASS" == *'"'* ]]; then
      error "Password for user '${VPN_USER}' contains '\"' — not allowed in ipsec.secrets"
    fi
    printf '%s : EAP "%s"\n' "$VPN_USER" "$VPN_PASS" >> /etc/ipsec.secrets
  done

  chmod 600 /etc/ipsec.secrets
  SECRETS_CREATED=true
  info "Created users file with user '${FIRST_USER}'"
else
  # Ensure the RSA key line is present (certificate may have changed)
  if ! grep -qF "${VPN_DOMAIN} : RSA" /etc/ipsec.secrets; then
    printf '%s : RSA "privkey.pem"\n\n' "${VPN_DOMAIN}" | cat - /etc/ipsec.secrets > /tmp/ipsec.secrets.tmp
    mv /tmp/ipsec.secrets.tmp /etc/ipsec.secrets
    chmod 600 /etc/ipsec.secrets
    info "Added RSA key line to existing ipsec.secrets"
  fi
  info "Users preserved — manage with: sudo ./manage-users.sh"
fi

# =============================================================================
# 7. Network: IP forwarding + iptables
# =============================================================================
section "Configuring IP forwarding and iptables"

cat > /etc/sysctl.d/99-vpn.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.ip_no_pmtu_disc = 1
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
sysctl --system -q

EXT_IFACE=$(ip route | grep '^default' | awk '{print $5}' | head -1)
if [[ -z "$EXT_IFACE" ]]; then
  error "Could not detect external network interface"
fi
info "External interface: ${EXT_IFACE}"

ipt_add() {
  iptables -C "$@" 2>/dev/null || iptables -A "$@"
}
ipt_add_t() {
  local tbl="$1"; shift
  iptables -t "$tbl" -C "$@" 2>/dev/null || iptables -t "$tbl" -A "$@"
}

ipt_add INPUT   -p udp --dport 500  -j ACCEPT
ipt_add INPUT   -p udp --dport 4500 -j ACCEPT
ipt_add FORWARD -m policy --pol ipsec --dir in  -j ACCEPT
ipt_add FORWARD -m policy --pol ipsec --dir out -j ACCEPT
ipt_add_t nat    POSTROUTING -s "$VPN_SUBNET" -o "$EXT_IFACE" -j MASQUERADE
ipt_add_t mangle FORWARD -m policy --pol ipsec --dir in \
  -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1350

# iptables-persistent may not be installed on a clean server
dpkg -s iptables-persistent &>/dev/null || apt-get install -y -qq iptables-persistent
netfilter-persistent save

info "IP forwarding and iptables configured (interface: ${EXT_IFACE})"

# =============================================================================
# 8. Start services
# =============================================================================
section "Starting StrongSwan"

# Ubuntu 24.04 → strongswan-starter.service, Ubuntu 22.04 → strongswan.service
if systemctl cat strongswan-starter.service &>/dev/null; then
  VPN_SERVICE="strongswan-starter"
else
  VPN_SERVICE="strongswan"
fi
info "Service name: ${VPN_SERVICE}"

# Drop-in: start StrongSwan only after iptables rules are restored.
# Without this, StrongSwan can start before MASQUERADE/FORWARD rules
# are applied by netfilter-persistent on boot, breaking VPN traffic.
mkdir -p "/etc/systemd/system/${VPN_SERVICE}.service.d"
cat > "/etc/systemd/system/${VPN_SERVICE}.service.d/iptables.conf" <<EOF
[Unit]
After=netfilter-persistent.service
Wants=netfilter-persistent.service

[Service]
ExecStartPre=-/usr/sbin/netfilter-persistent reload
EOF
systemctl daemon-reload
info "systemd drop-in: ${VPN_SERVICE} waits for netfilter-persistent"

systemctl enable "$VPN_SERVICE"

if systemctl is-active --quiet "$VPN_SERVICE"; then
  ipsec reload 2>/dev/null || true
  ipsec rereadall 2>/dev/null || true
  info "Configuration reloaded (active connections preserved)"
else
  systemctl start "$VPN_SERVICE"
  if systemctl is-active --quiet "$VPN_SERVICE"; then
    info "StrongSwan started successfully"
  else
    error "StrongSwan failed to start. Check: journalctl -u ${VPN_SERVICE} -n 50"
  fi
fi

# =============================================================================
# 9. Summary
# =============================================================================
echo ""
echo -e "${BOLD}${GREEN}════════════════════════════════════════════════════════${NC}"
if [[ "$IS_UPDATE" == true ]]; then
  echo -e "${BOLD}${GREEN}  VPN configuration updated successfully!${NC}"
else
  echo -e "${BOLD}${GREEN}  VPN server is ready!${NC}"
fi
echo -e "${BOLD}${GREEN}════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Server:${NC}  ${VPN_DOMAIN}"
echo -e "${BOLD}Type:${NC}    IKEv2/IPsec EAP-MSCHAPv2"
echo ""
if [[ "$SECRETS_CREATED" == true ]]; then
  echo -e "${BOLD}Users created:${NC}"
  for USER_ENTRY in "${VPN_USERS[@]}"; do
    VPN_USER="${USER_ENTRY%%:*}"
    VPN_PASS="${USER_ENTRY#*:}"
    echo -e "  • ${VPN_USER}  /  ${VPN_PASS}"
  done
else
  echo -e "${BOLD}Users:${NC} preserved — no changes"
  echo -e "  List:  sudo ./manage-users.sh list"
fi
echo ""
echo -e "${BOLD}${CYAN}── Client setup ────────────────────────────────────────${NC}"
echo ""
echo -e "${BOLD}Windows 10/11:${NC}"
echo -e "  Settings → Network → VPN → Add VPN"
echo -e "  Provider: Windows, Type: IKEv2"
echo -e "  Server: ${VPN_DOMAIN}"
echo -e "  Sign-in info: Username and password"
echo ""
echo -e "${BOLD}iOS / macOS:${NC}"
echo -e "  Settings → General → VPN → Add VPN Configuration"
echo -e "  Type: IKEv2, Server: ${VPN_DOMAIN}"
echo -e "  Authentication: Username + password"
echo ""
echo -e "${BOLD}Android:${NC}"
echo -e "  Install StrongSwan app (Play Store / F-Droid)"
echo -e "  Add profile: IKEv2 EAP (username/password)"
echo -e "  Server: ${VPN_DOMAIN}"
echo ""
echo -e "${BOLD}${CYAN}── User management ─────────────────────────────────────${NC}"
echo -e "  Add:     sudo ./manage-users.sh add    <username>"
echo -e "  Remove:  sudo ./manage-users.sh remove <username>"
echo -e "  List:    sudo ./manage-users.sh list"
echo ""
echo -e "${BOLD}${CYAN}── Diagnostics ─────────────────────────────────────────${NC}"
echo -e "  systemctl status ${VPN_SERVICE}"
echo -e "  ipsec statusall"
echo -e "  journalctl -u ${VPN_SERVICE} -f"
echo ""

#!/bin/bash
set -euo pipefail

# =============================================================================
#  IKEv2/IPsec VPN user management
#  Usage:
#    sudo ./manage-users.sh add    <First> <Last>   — add user (transliterated login, auto password)
#    sudo ./manage-users.sh add    <username>        — add user with ready-made login, auto password
#    sudo ./manage-users.sh remove <username>        — remove user
#    sudo ./manage-users.sh list                     — list all users and passwords
# =============================================================================

SECRETS_FILE="/etc/ipsec.secrets"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[✓]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo ./manage-users.sh ..."
[[ -f "$SECRETS_FILE" ]] || error "File ${SECRETS_FILE} not found. Run setup.sh first."

# Cyrillic → Latin transliteration
transliterate() {
  echo "$1" | sed \
    -e 's/Щ/Shch/g' -e 's/щ/shch/g' \
    -e 's/Ш/Sh/g'   -e 's/ш/sh/g'   \
    -e 's/Ч/Ch/g'   -e 's/ч/ch/g'   \
    -e 's/Ц/Ts/g'   -e 's/ц/ts/g'   \
    -e 's/Ж/Zh/g'   -e 's/ж/zh/g'   \
    -e 's/Х/Kh/g'   -e 's/х/kh/g'   \
    -e 's/Ю/Yu/g'   -e 's/ю/yu/g'   \
    -e 's/Я/Ya/g'   -e 's/я/ya/g'   \
    -e 's/Ё/Yo/g'   -e 's/ё/yo/g'   \
    -e 's/Й/Y/g'    -e 's/й/y/g'    \
    -e 's/А/A/g'    -e 's/а/a/g'    \
    -e 's/Б/B/g'    -e 's/б/b/g'    \
    -e 's/В/V/g'    -e 's/в/v/g'    \
    -e 's/Г/G/g'    -e 's/г/g/g'    \
    -e 's/Д/D/g'    -e 's/д/d/g'    \
    -e 's/Е/E/g'    -e 's/е/e/g'    \
    -e 's/З/Z/g'    -e 's/з/z/g'    \
    -e 's/И/I/g'    -e 's/и/i/g'    \
    -e 's/К/K/g'    -e 's/к/k/g'    \
    -e 's/Л/L/g'    -e 's/л/l/g'    \
    -e 's/М/M/g'    -e 's/м/m/g'    \
    -e 's/Н/N/g'    -e 's/н/n/g'    \
    -e 's/О/O/g'    -e 's/о/o/g'    \
    -e 's/П/P/g'    -e 's/п/p/g'    \
    -e 's/Р/R/g'    -e 's/р/r/g'    \
    -e 's/С/S/g'    -e 's/с/s/g'    \
    -e 's/Т/T/g'    -e 's/т/t/g'    \
    -e 's/У/U/g'    -e 's/у/u/g'    \
    -e 's/Ф/F/g'    -e 's/ф/f/g'    \
    -e 's/Ы/Y/g'    -e 's/ы/y/g'    \
    -e 's/Э/E/g'    -e 's/э/e/g'    \
    -e 's/Ъ//g'     -e 's/ъ//g'     \
    -e 's/Ь//g'     -e 's/ь//g'
}

# Password: 8 chars, mixed case + digits
gen_password() {
  local lower upper digit rest pass
  lower=$(tr -dc 'a-z' < /dev/urandom | head -c 2)
  upper=$(tr -dc 'A-Z' < /dev/urandom | head -c 2)
  digit=$(tr -dc '0-9' < /dev/urandom | head -c 2)
  rest=$(tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 2)
  pass=$(printf '%s' "${lower}${upper}${digit}${rest}" | fold -w1 | sort -R | tr -d '\n')
  echo "$pass"
}

CMD="${1:-}"

case "$CMD" in

  add)
    [[ $# -ge 2 ]] || error "Usage: $0 add <First> <Last>  or  $0 add <username>"
    if [[ $# -ge 3 ]]; then
      USERNAME=$(transliterate "$2$3" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
      [[ -n "$USERNAME" ]] || error "Could not derive login from '$2 $3'"
    else
      USERNAME=$(echo "$2" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
      [[ -n "$USERNAME" ]] || error "Invalid username: '$2'"
    fi

    if grep -qE "^${USERNAME} : EAP " "$SECRETS_FILE"; then
      error "User '${USERNAME}' already exists. Remove first: $0 remove ${USERNAME}"
    fi

    PASSWORD=$(gen_password)

    printf '%s : EAP "%s"\n' "$USERNAME" "$PASSWORD" >> "$SECRETS_FILE"
    systemctl restart strongswan-starter 2>/dev/null || systemctl restart strongswan 2>/dev/null || true

    echo ""
    info "User added"
    echo -e "  Username: ${USERNAME}"
    echo -e "  Password: ${PASSWORD}"
    echo ""
    ;;

  remove)
    [[ $# -ge 2 ]] || error "Usage: $0 remove <username>"
    USERNAME="$2"

    if ! grep -qE "^${USERNAME} : EAP " "$SECRETS_FILE"; then
      error "User '${USERNAME}' not found"
    fi

    sed -i "/^${USERNAME} : EAP /d" "$SECRETS_FILE"
    systemctl restart strongswan-starter 2>/dev/null || systemctl restart strongswan 2>/dev/null || true
    info "User '${USERNAME}' removed"
    ;;

  list)
    echo -e "\nVPN users:\n"
    COUNT=0
    while IFS= read -r LINE; do
      if [[ "$LINE" =~ ^([a-zA-Z0-9_.-]+)\ :\ EAP\ \"(.+)\"$ ]]; then
        printf '  %-20s %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
        COUNT=$(( COUNT + 1 ))
      fi
    done < "$SECRETS_FILE"
    echo ""
    echo -e "  Total: ${COUNT} user(s)"
    echo ""
    ;;

  *)
    echo "IKEv2/IPsec VPN user management"
    echo ""
    echo "Usage:"
    echo "  sudo $0 add    <First> <Last>   — add user (transliterate name → login, auto password)"
    echo "  sudo $0 add    <username>        — add user with ready-made login (auto password)"
    echo "  sudo $0 remove <username>        — remove user"
    echo "  sudo $0 list                     — list all users and passwords"
    echo ""
    echo "Examples:"
    echo "  sudo $0 add Ivan Petrov    → login: ivanpetrov, password: auto"
    echo "  sudo $0 add john           → login: john, password: auto"
    exit 1
    ;;

esac

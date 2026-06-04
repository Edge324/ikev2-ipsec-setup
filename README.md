# ikev2-ipsec-setup

One-command IKEv2/IPsec VPN server on Ubuntu. Uses StrongSwan with EAP-MSCHAPv2 (username + password) and a free Let's Encrypt certificate.

Works natively with the built-in VPN clients on Windows, iOS, macOS, and Android (StrongSwan app) — no extra software needed on client devices.

## Requirements

- Ubuntu 22.04 or 24.04 (fresh VPS recommended)
- A domain name pointing to the server's IP (e.g. `vpn.example.com`)
- Ports open: **80/tcp** (certbot), **500/udp**, **4500/udp**

## Install

Paste this into your VPS terminal as root:

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/edge324/ikev2-ipsec-setup/main/setup.sh)
```

The script will ask for:
- Your VPN domain
- An email address for Let's Encrypt expiry notices
- A username and password for the first VPN user

Everything else is fully automated: package install, certificate issuance, StrongSwan config, firewall rules, and auto-renewal hook.

## Manage users

Download the management script once to the server:

```bash
curl -fsSL https://raw.githubusercontent.com/edge324/ikev2-ipsec-setup/main/manage-users.sh -o manage-users.sh
chmod +x manage-users.sh
```

Then use it:

```bash
sudo ./manage-users.sh add    John Smith   # login: johnsmith, auto password
sudo ./manage-users.sh add    alice        # login: alice, auto password
sudo ./manage-users.sh remove alice
sudo ./manage-users.sh list
```

Cyrillic names are transliterated automatically.

## Client setup

### Windows 10 / 11

Settings → Network & Internet → VPN → Add a VPN connection

| Field | Value |
|---|---|
| VPN provider | Windows (built-in) |
| Connection name | anything |
| Server name or address | your domain |
| VPN type | IKEv2 |
| Type of sign-in info | Username and password |

### iOS / macOS

Settings → General → VPN & Device Management → VPN → Add VPN Configuration

| Field | Value |
|---|---|
| Type | IKEv2 |
| Server | your domain |
| Remote ID | your domain |
| Authentication | Username |

### Android

Install [StrongSwan](https://play.google.com/store/apps/details?id=org.strongswan.android) → Add Profile:

| Field | Value |
|---|---|
| Server | your domain |
| VPN Type | IKEv2 EAP (Username/Password) |

## Diagnostics

```bash
systemctl status strongswan-starter   # or strongswan on Ubuntu 22.04
ipsec statusall
journalctl -u strongswan-starter -f
```

## How it works

StrongSwan terminates IKEv2 tunnels and authenticates clients with EAP-MSCHAPv2 (username + password stored in `/etc/ipsec.secrets`). The server certificate is issued by Let's Encrypt using an RSA key — ECDSA is skipped because iOS rejects it for IKEv2.

The setup script applies a workaround for Let's Encrypt's Gen Y certificate hierarchy (introduced late 2025): StrongSwan reads only the first certificate from a multi-cert PEM file, so `chain.pem` is split into individual files in `/etc/ipsec.d/cacerts/` using `csplit`. A deploy hook keeps this split up to date on every renewal.

## License

MIT

# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this project, **please do not open a public GitHub Issue**.

Instead, use [GitHub Private Vulnerability Reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability) to report it confidentially. This allows the issue to be assessed and patched before public disclosure.

Please include:
- A description of the vulnerability
- Steps to reproduce
- Potential impact

## Scope

Security-relevant areas of this project:
- **StrongSwan configuration** — cipher suites, IKE proposals, certificate handling
- **iptables rules** — firewall and NAT rules applied by `setup.sh`
- **Password generation** — entropy and character set used in `manage-users.sh`
- **Certificate chain handling** — Let's Encrypt integration and `csplit` workaround

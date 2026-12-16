# Evidence Manifest

Student: VAMSHI SIRIGIRI — A00135483
Portfolio: `A00135483_Systems_Portfolio.pdf` submitted via Moodle on 2026-12-17.
Repository: https://github.com/vamshi1k/systems-and-network-portfolio (public)

ops-01 fingerprint (must match every artefact in this repo):
- enp0s8 MAC: `08:00:27:17:ff:08`
- SSH host key (ed25519): `SHA256:XqOySBRnhA8uO2yanIATLzLqlmj8J7KhnzZ7R1I8y0`

attacker-01:
- enp0s8 MAC: `08:00:27:8e:95:b0`

All file names below match the Weekly Quick Reference exactly (case-sensitive, no extensions on configs that have none).

## screenshots/

| Path | Checkpoint | Evidence shown |
|---|---|---|
| screenshots/week1-baseline/fingerprint.png | Intro | `ip -br link show enp0s8` + `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` |
| screenshots/week1-baseline/users-before.png | Intro | `getent passwd` + `getent group sudo` (baseline) |
| screenshots/week1-baseline/sudo-before.png | Intro | `sudo -l` showing NOPASSWD:ALL |
| screenshots/week1-baseline/services-before.png | Intro | `sudo ss -tulpn` showing port 23 and 0.0.0.0:8080 |
| screenshots/week1-baseline/status-credentials.png | Intro | `curl /status` leaking db_pass + api_key |
| screenshots/week2-access-control/sudo-scoped.png | C1 | `sudo -l` after scoping to 4 commands |
| screenshots/week2-access-control/sudo-group-after.png | C1 | backup-svc removed from sudo + shell nologin |
| screenshots/week2-access-control/pam-common-password.png | C1 | pam_pwquality configured |
| screenshots/week2-access-control/pam-common-auth.png | C1 | pam_faillock three-line stack |
| screenshots/week2-access-control/sshd-T-output.png | C1 | `sshd -T` hardened settings |
| screenshots/week2-access-control/totp-prompt.png | C1 | SSH Verification code prompt |
| screenshots/week3-hardening/lynis-before.png | C1 | Hardening index 62 baseline |
| screenshots/week3-hardening/lynis-after.png | C1 | before+after score comparison |
| screenshots/week3-hardening/services-after.png | C1 | `ss -tulpn` with port 23 gone, 8080 on 127.0.0.1 |
| screenshots/week3-hardening/apparmor-enforce.png | C1 | `aa-status` with avahi in enforce |
| screenshots/week3-hardening/config-permissions-fixed.png | C1 | `stat` on legacy config: 0640 root:backup-svc |
| screenshots/week3-hardening/sysctl-applied.png | C1 | kernel.randomize_va_space=2 applied |
| screenshots/week4-network/interfaces.png | C2 | ops-01 enp0s9 up on 192.168.100.10/24 |
| screenshots/week4-network/nginx-running.png | C2 | nginx active + listening on 80 |
| screenshots/week4-network/nginx-student-id.png | C2 | attacker-01 Firefox at http://192.168.100.10 with Student ID A00135483 |
| screenshots/week4-network/nmap-full-scan.png | C2 | attacker-01 `nmap -sV -p-` |
| screenshots/week4-network/wireshark-http-plain.png | C2 | Wireshark `http contains "password"` filter — plaintext /login |
| screenshots/week4-network/nginx-access-log.png | C2 | nginx access.log /login hit from 192.168.100.20 |
| screenshots/week5-encryption/cert-details.png | C2 | openssl x509 — Subject, Issuer, validity, 2048-bit key |
| screenshots/week5-encryption/tls-confirm.png | C2 | `s_client -tls1_1` rejected + `ssl-enum-ciphers` TLS 1.2/1.3 only |
| screenshots/week5-encryption/wireshark-https-opaque.png | C2 | `tls` filter — Application Data opaque |
| screenshots/week5-encryption/ssh-key-auth.png | C2 | key login works + password login refused (publickey) |
| screenshots/week7-firewall/nftables-ruleset.png | C2 | `nft list ruleset` after loading |
| screenshots/week7-firewall/nmap-post-firewall.png | C2 | attacker-01 nmap — only 80/443 open, 22 filtered |
| screenshots/week7-firewall/nft-drop-log.png | C2 | journalctl nft-drop entries |
| screenshots/week8-attack-defence/arp-spoof-demo.png | C3a | ARP table before/after `arpspoof` |
| screenshots/week8-attack-defence/static-arp-defense.png | C3a | PERMANENT ARP entry for attacker MAC |
| screenshots/week8-attack-defence/tls-mitm-demo.png | C3a | fake cert accepted via `curl -k` + fingerprint mismatch |
| screenshots/week8-attack-defence/auth-surface-after-hardening.png | C3a | 5 failed sudo attempts in `faillock --user newadmin` |
| screenshots/week9-vpn/nftables-wg-rules.png | C2 | nftables rules for 51820 + 10.10.0.0/24 |
| screenshots/week9-vpn/wg-handshake.png | C2 | `wg show` with handshake + transfer counts |
| screenshots/week9-vpn/vpn-access-test.png | C2 | ping 10.10.0.1 + curl -k https://10.10.0.1/ |
| screenshots/week9-vpn/ssh-scope-test.png | C2 | SSH to 10.10.0.1 times out at firewall |

38 screenshots total.

## configs/

| Path | Source on ops-01 |
|---|---|
| configs/week2-sudoers | `/etc/sudoers.d/90-newadmin` |
| configs/week2-pam-common-password | `/etc/pam.d/common-password` |
| configs/week2-pam-common-auth | `/etc/pam.d/common-auth` |
| configs/week2-sshd_config | `/etc/ssh/sshd_config` |
| configs/week3-lynis-before.txt | `~/lynis-before.txt` (Hardening index 62) |
| configs/week3-lynis-after.txt | `~/lynis-after.txt` (post Week 3 hardening) |
| configs/week3-apparmor-status.txt | `aa-status` output |
| configs/week5-nginx-ssl.conf | `/etc/nginx/sites-available/default` (TLS + HSTS) |
| configs/week5-authorized_keys.pub | ed25519 public key only (no private key) |
| configs/week6-framework-mapping.md | CIS v8 / NIST CSF 2.0 / ISO 27001:2022 mapping (22 rows, 6 weeks) + CSF function coverage + CIS IG1 status |
| configs/week6-risk-acceptance.md | 8 Lynis risk-acceptance entries (1 warning + 7 suggestions) |
| configs/week7-nftables.conf | `/etc/nftables.conf` (includes Week 9 WireGuard additions) |
| configs/week9-wireguard-wg0.conf | `/etc/wireguard/wg0.conf` with `PrivateKey = <REDACTED>` |

13 config files total.

## Sanitisation note

- No private SSH keys are committed. The ed25519 private key `~/.ssh/ops01_key` on my Windows host is kept locally only.
- The WireGuard server private key is `<REDACTED>` in the committed copy.
- The nginx TLS private key `/etc/nginx/ssl/ops-01.key` is not committed (0600 root:root on the server only).
- The TOTP secret and emergency scratch codes shown briefly during `google-authenticator` enrolment are not reproduced in any committed file.
- The Week 1 baseline credentials (`db_pass=reportpass2019`, `api_key=4a7f2c9e1b3d6f8a`) were intentionally captured as the Week 1 finding of a plaintext credential leak and are visible in `screenshots/week1-baseline/status-credentials.png`. They were rotated in Week 3 (see `screenshots/week3-hardening/config-permissions-fixed.png` and the portfolio narrative); the current values on the server are not in this repository.

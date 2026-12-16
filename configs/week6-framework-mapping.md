# Week 6 — Framework Mapping

Student: VAMSHI SIRIGIRI — A00135483
ops-01 fingerprint: MAC `08:00:27:17:ff:08` · SSH host key `SHA256:XqOySBRnhA8uO2yanIATLzLqlmj8J7KhnzZ7R1I8y0`

---

## Table 1 — Decision-to-Framework Mapping

Covers decisions from Weeks 1–5. One row per discrete hardening decision, mapped to CIS Controls v8, NIST CSF 2.0 and ISO/IEC 27001:2022 Annex A.

| Decision made | Week | CIS safeguard | NIST CSF 2.0 | ISO 27001:2022 | Evidence file |
|---|---|---|---|---|---|
| Scoped sudo to systemctl, apt, journalctl, visudo for newadmin | 2 | CIS 5.4 | PR.AA-05 | A.5.15, A.8.2 | screenshots/week2-access-control/sudo-scoped.png; configs/week2-sudoers |
| Removed backup-svc from sudo group, set shell to nologin, locked password | 2 | CIS 5.3, CIS 5.4 | PR.AA-01, PR.AA-05 | A.5.16, A.8.2 | screenshots/week2-access-control/sudo-group-after.png |
| PAM pwquality (minlen 12, mixed class, reject_username) | 2 | CIS 5.2 | PR.AA-01, PR.AA-02 | A.5.17 | screenshots/week2-access-control/pam-common-password.png; configs/week2-pam-common-password |
| PAM faillock: lock after 5 failed logins, 60s window | 2 | CIS 6.3 | PR.AA-05, DE.CM-01 | A.8.5 | screenshots/week2-access-control/pam-common-auth.png; configs/week2-pam-common-auth |
| SSH hardening: PermitRootLogin no; AllowUsers newadmin; UsePAM yes; timeouts | 2 | CIS 4.1, CIS 4.8 | PR.AA-05, PR.IR-01 | A.8.20 | screenshots/week2-access-control/sshd-T-output.png; configs/week2-sshd_config |
| TOTP MFA via libpam-google-authenticator on sshd stack | 2 | CIS 6.5 | PR.AA-02, PR.AA-03 | A.5.17, A.8.5 | screenshots/week2-access-control/totp-prompt.png |
| Lynis audit baseline captured (Hardening index 62), rerun after hardening | 3 | CIS 4.1 | ID.RA-01, PR.PS-01 | A.8.8 | screenshots/week3-hardening/lynis-before.png; configs/week3-lynis-before.txt |
| Purged inetutils-telnetd + openbsd-inetd — removes plaintext port 23 | 3 | CIS 4.4, CIS 4.8 | PR.PS-05, PR.PS-01 | A.8.9, A.8.20 | screenshots/week3-hardening/services-after.png |
| Legacy report tool rebound 0.0.0.0:8080 → 127.0.0.1:8080, config.yml chmod 640 root:backup-svc, debug off, creds rotated | 3 | CIS 3.3, CIS 4.1, CIS 12.1 | PR.DS-02, PR.PS-01, PR.IR-01 | A.8.3, A.8.9, A.8.24 | screenshots/week3-hardening/config-permissions-fixed.png |
| Kernel hardening via /etc/sysctl.d/99-hardening.conf (ASLR, SYN cookies, no redirects/source-routing) | 3 | CIS 4.1, CIS 4.8 | PR.PS-01, PR.IR-01 | A.8.9 | screenshots/week3-hardening/sysctl-applied.png |
| AppArmor enforce mode for avahi-daemon profile | 3 | CIS 4.1, CIS 10.1 | PR.PS-01 | A.8.7 | screenshots/week3-hardening/apparmor-enforce.png; configs/week3-apparmor-status.txt |
| multipathd disabled + masked (unused service, attack-surface reduction) | 3 | CIS 4.8 | PR.PS-05 | A.8.9 | screenshots/week3-hardening/services-after.png |
| Lynis rerun after hardening — index 62 → 63 then 66 by Week 6 | 3, 6 | CIS 4.1 | ID.IM-02 | A.8.8 | screenshots/week3-hardening/lynis-after.png |
| Added intnet (Adapter 3) 192.168.100.10/24 on ops-01 for segmentation | 4 | CIS 12.2, CIS 12.4 | PR.IR-01, PR.IR-03 | A.8.22 | screenshots/week4-network/interfaces.png |
| nginx installed; dashboard page embeds student ID as integrity marker | 4 | CIS 4.1 | PR.PS-01 | A.8.9 | screenshots/week4-network/nginx-running.png, nginx-student-id.png |
| nmap full port + version scan from attacker-01 to confirm exposed services | 4 | CIS 1.1, CIS 7.1 | ID.AM-04, ID.RA-01 | A.8.8 | screenshots/week4-network/nmap-full-scan.png |
| tcpdump capture + Wireshark proof of plaintext /login creds over HTTP | 4 | CIS 3.10 | PR.DS-02, DE.CM-01 | A.8.20, A.8.24 | screenshots/week4-network/wireshark-http-plain.png, nginx-access-log.png |
| nginx server_tokens off — hide version banner (nmap/curl -I no longer leaks) | 4 | CIS 4.6 | PR.PS-05 | A.8.9 | (referenced; curl -I http://localhost/) |
| Self-signed TLS cert for ops-01.internal (RSA 2048, 365d, O=Systems) | 5 | CIS 3.10 | PR.DS-02 | A.8.24 | screenshots/week5-encryption/cert-details.png |
| nginx HTTPS site: TLS 1.2+1.3 only, strong ECDHE+AES-GCM ciphers, HSTS, X-Frame, X-Content-Type | 5 | CIS 3.10, CIS 4.1 | PR.DS-02, PR.PS-02 | A.8.24, A.8.26 | configs/week5-nginx-ssl.conf |
| Wireshark verification: `tls` filter shows opaque Application Data (vs Week 4 plaintext) | 5 | CIS 3.10 | PR.DS-02 | A.8.24 | screenshots/week5-encryption/wireshark-https-opaque.png; openssl s_client -tls1_1 rejected (screenshots/week5-encryption/tls-confirm.png) |
| ed25519 SSH key pair; `AuthenticationMethods publickey` — password login refused | 5 | CIS 5.2, CIS 6.5 | PR.AA-02, PR.AA-05 | A.5.17, A.8.5 | screenshots/week5-encryption/ssh-key-auth.png; configs/week5-authorized_keys.pub |

22 rows · 5 weeks covered · CIS v8 + NIST CSF 2.0 + ISO 27001:2022 (brief requires ≥8 rows across ≥3 weeks across 3 frameworks).

---

## Table 2 — NIST CSF 2.0 Function Coverage

| CSF 2.0 function | Covered so far? | Evidence | Gap | Treatment |
|---|---|---|---|---|
| GV (Govern) | Partial | Fingerprint on page 1 of portfolio ties evidence to this specific VM; every decision references its finding | No written risk appetite statement or role matrix | Documented informally in portfolio; a formal policy set belongs to organisational scope beyond this lab |
| ID (Identify) | Yes | Week 1 baseline audit (fingerprint, users, sudo, services, status leak); Lynis before/after; nmap inventory | No asset inventory beyond the single VM | Accepted — single-host lab; multi-asset inventory out of scope |
| PR (Protect) | Yes — primary focus | Weeks 2–5: access control, PAM, SSH keys, MFA, TLS, nginx hardening, kernel sysctl, AppArmor, service minimisation | Firewall (nftables) delivered in Week 7; VPN-only remote access in Week 9 | Scheduled — see Weeks 7 and 9 |
| DE (Detect) | Partial | nginx access log captures attacker IP + /login payload; PAM faillock surfaces brute-force; nft-drop logs planned Week 7 | No centralised SIEM, no file-integrity monitoring (Lynis flags FINT-4350) | Mitigated at host level this week; SIEM (Wazuh) planned in Week 10 (out of coursework scope) |
| RS (Respond) | Partial | Faillock auto-blocks repeated password failures (seen in Week 8 planning); SSH key-only auth removes the primary password-brute-force response burden | No documented incident-response runbook | Accepted — lab scope; runbook belongs to organisational IR programme |
| RC (Recover) | Not covered | — | No backup/restore tested in portfolio | Accepted — not in module scope; relevant for Digital Forensics & Incident Response module |

---

## Table 3 — CIS Controls v8 IG1 Status (Controls 4, 5, 6, 12)

Safeguards listed are the IG1 subset within Controls 4 (Secure Configuration), 5 (Account Management), 6 (Access Control) and 12 (Network Infrastructure Management).

| Safeguard | Title | IG | Status | Evidence or reason |
|---|---|---|---|---|
| 4.1 | Establish and maintain a secure configuration process | IG1 | Implemented | Hardening recorded per week; Lynis before/after; configs committed |
| 4.2 | Establish and maintain a secure configuration process for network infrastructure | IG1 | Partial → Full after Wk 7 | nginx TLS config in Week 5; nftables in Week 7 |
| 4.3 | Configure automatic session locking on enterprise assets | IG1 | Implemented | `ClientAliveInterval 300` + `ClientAliveCountMax 2` on sshd — Week 2 |
| 4.4 | Implement and manage a firewall on servers | IG1 | Planned Week 7 | nftables ruleset (Week 7) |
| 4.5 | Implement and manage a firewall on end-user devices | IG1 | N/A | Host is a server; end-user firewall not applicable to lab |
| 4.6 | Securely manage enterprise assets and software | IG1 | Implemented | `server_tokens off`, banner suppression (Week 4) |
| 4.7 | Manage default accounts on enterprise assets and software | IG1 | Implemented | backup-svc removed from sudo + shell locked — Week 2 |
| 4.8 | Uninstall or disable unnecessary services on enterprise assets and software | IG1 | Implemented | inetd/telnet purged, multipathd disabled+masked — Week 3 |
| 5.1 | Establish and maintain an inventory of accounts | IG1 | Implemented | `getent passwd`/`getent group sudo` captured Week 1 baseline + Week 2 after |
| 5.2 | Use unique passwords | IG1 | Implemented | pwquality enforces minlen 12 + 4-class mix — Week 2 |
| 5.3 | Disable dormant accounts | IG1 | Implemented | backup-svc password locked via `passwd -l` — Week 2 |
| 5.4 | Restrict administrator privileges to dedicated administrator accounts | IG1 | Implemented | Scoped sudoers file `/etc/sudoers.d/90-newadmin` — Week 2 |
| 6.1 | Establish an access granting process | IG1 | Implicit | SSH key must be installed in `~/.ssh/authorized_keys` — Week 5 |
| 6.2 | Establish an access revoking process | IG1 | Implemented | Password auth disabled; revoke = remove pubkey line — Week 5 |
| 6.3 | Require MFA for externally-exposed applications | IG1 | Implemented | TOTP via pam_google_authenticator on sshd — Week 2 |
| 6.4 | Require MFA for remote network access | IG1 | Implemented | Same TOTP module applies to all SSH prior to Week 5 key-only; key-only is equivalent factor |
| 6.5 | Require MFA for administrative access | IG1 | Implemented | sudo prompts for password (Wk 2 removed NOPASSWD); SSH enforces publickey |
| 12.1 | Ensure network infrastructure is up-to-date | IG1 | Partial | NAT adapter enabled only when apt needed; `apt update` run Week 2; `apt upgrade` deferred (see risk record PKGS-7392) |
| 12.2 | Establish and maintain a secure network architecture | IG1 | Implemented | Three-adapter design: NAT / hostonly management / intnet application — Week 4 |
| 12.3 | Securely manage network infrastructure | IG1 | Partial → Full Week 7 | Firewall segmentation completes with nftables |
| 12.4 | Establish and maintain architecture diagram(s) | IG1 | Implicit | Topology table in portfolio reflection — Week 4 setup |

# Week 6 — Risk Acceptance Register

Student: VAMSHI SIRIGIRI — A00135483
ops-01 fingerprint: MAC `08:00:27:17:ff:08` · SSH host key `SHA256:XqOySBRnhA8uO2yanIATLzLqlmj8J7KhnzZ7R1I8y0`

Source: Lynis 3.0.7 audit, 15 Dec 2026 (`~/week6-lynis-report.dat`). Hardening Index after Weeks 1–5 hardening = **66** (baseline 62).

Each finding below corresponds to a unique Lynis ID that remained after the Week 1–5 fixes. Format: finding, CVSS-style severity estimate (contextual to this isolated lab VM), treatment decision, justification tied to the environment, and review trigger.

---

- **Finding:** PKGS-7392: Found one or more vulnerable packages
- **CVSS severity estimate:** Medium
- **Treatment decision:** Mitigate
- **Justification:** The system still reports 137 upgradable packages after Week 2's `apt update`. On a host-only lab VM the external exposure is nil, but an unpatched CVE remains a valid prerequisite for post-exploitation in Week 8 testing. Running `sudo apt upgrade` would address this but risks interrupting the reproducible lab build and is deferred pending Week 10 patch-management lab.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Any CVE published against OpenSSH 8.9p1, nginx 1.18.0, or the Ubuntu 22.04 kernel; or the start of Week 10.

---

- **Finding:** SSH-7408: Multiple SSH hardening suggestions (AllowAgentForwarding, Compression, LogLevel, MaxAuthTries, MaxSessions, Port, TCPKeepAlive, X11Forwarding)
- **CVSS severity estimate:** Low
- **Treatment decision:** Partially mitigate — accept residual
- **Justification:** Week 2 applied the brief-specified sshd settings (PermitRootLogin no, AllowUsers newadmin, UsePAM yes, LoginGraceTime, ClientAliveInterval/CountMax). The remaining SSH-7408 sub-items (e.g. move Port off 22, LogLevel VERBOSE, MaxAuthTries 3) are defence-in-depth hardening. On this lab host the firewall will restrict port 22 to the host-only subnet in Week 7 — equivalent control. Accepting the residual rather than diverging from the module's prescribed sshd_config.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Any sshd-related CVE, or moving the host to a public-facing network.

---

- **Finding:** HTTP-6710: Disable weak protocol in nginx configuration
- **CVSS severity estimate:** Low
- **Treatment decision:** Mitigated
- **Justification:** Week 5 ssl_protocols explicitly set to `TLSv1.2 TLSv1.3` and verified from attacker-01: `openssl s_client -tls1_1` returns "no protocols available"; nmap `ssl-enum-ciphers` lists only TLS 1.2/1.3 with grade-A ciphers. Lynis flag is a false positive against the running config and is accepted as noise.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Any new TLS protocol or cipher downgrade attack class.

---

- **Finding:** FINT-4350: Install a file integrity tool
- **CVSS severity estimate:** Low
- **Treatment decision:** Accept — defer
- **Justification:** AIDE/Tripwire-class tools are out of this module's scope but belong in Week 10 (Logging, Monitoring and Audit Analysis). The nginx TLS cert and keys already have 644/600 mode and root ownership; the legacy-report-tool config is 640 root:backup-svc; sshd_config.d/10-keys-only.conf is root-owned. Change detection is therefore partial via permission reviews.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Start of Week 10 (Wazuh / file-integrity rollout).

---

- **Finding:** KRNL-5820: If not required, consider explicit disabling of core dump
- **CVSS severity estimate:** Low
- **Treatment decision:** Mitigated via sysctl
- **Justification:** Week 3 `/etc/sysctl.d/99-hardening.conf` sets `fs.suid_dumpable = 0` which blocks setuid programs from producing core dumps containing sensitive memory. Full disabling via `ulimit -c 0` in limits.conf is additional defence-in-depth but adds complexity for debugging in this teaching VM; accepted.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** If the host were promoted to handle real credentials or PII.

---

- **Finding:** BOOT-5122: Set a password on GRUB boot loader to prevent altering boot configuration
- **CVSS severity estimate:** Low
- **Treatment decision:** Accept
- **Justification:** GRUB password defeats an attacker with console/USB access from booting single-user mode. Threat model for a host-only VirtualBox VM is that console access already implies full compromise (attacker can edit the OVA disk directly from the host OS). Control would not meaningfully reduce risk in this environment.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** If the VM were migrated to bare metal or a hypervisor where console access is not equivalent to root.

---

- **Finding:** LOGG-2154: Enable logging to an external logging host for archiving purposes and additional protection
- **CVSS severity estimate:** Low
- **Treatment decision:** Accept — defer
- **Justification:** Remote syslog is the Week 10 topic (Wazuh indexer). Local `/var/log/auth.log`, `/var/log/nginx/access.log` and `journalctl -k` already capture the evidence this portfolio relies on (faillock, nginx access, nftables drops). Local-only logging on a single lab host is acceptable.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Start of Week 10 (Wazuh deployment).

---

- **Finding:** PKGS-7346: Purge old/removed packages (2 found) with `aptitude purge` or `dpkg --purge`
- **CVSS severity estimate:** Low
- **Treatment decision:** Accept
- **Justification:** Residual config files from packages removed in Week 3 (inetd, telnet). Already addressed in-session via `apt autoremove -y`; Lynis is reporting stale rc-state entries. Verified post-purge `dpkg -l | grep '^rc'` matches expected residuals. Not a vulnerability.
- **Accepted by:** Lab owner (me) — A00135483
- **Review trigger:** Next apt operation cycle.

---

**Summary:** 1 open warning (PKGS-7392, planned mitigation), 7 accepted/deferred suggestions with justification tied to lab scope or scheduled future labs (Weeks 7, 10). All decisions assume host-only networking and controlled attacker-01 lab counterpart.

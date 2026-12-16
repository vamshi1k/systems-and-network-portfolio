# systems-and-network-portfolio

**Student:** VAMSHI SIRIGIRI  
**Student ID:** A00135483  
**Module:** MSc Cyber Security — Systems and Network Security (CMP-L035-0)  
**Submission:** 17 December 2026

## ops-01 VM fingerprint

- enp0s8 MAC: `08:00:27:17:ff:08`
- SSH host key (ed25519): `SHA256:XqOySBRnhA8uO2yanIATLzLqlmj8J7KhnzZ7R1I8y0`
- OS: Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-208-generic x86_64)
- Host-only IP: 192.168.56.101/24
- intnet IP (Adapter 3): 192.168.100.10/24

Every screenshot and config in this repository is from an ops-01 whose `ip -br link show enp0s8` matches the MAC above and whose `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` matches the SHA256 above.

## attacker-01 fingerprint

- enp0s8 MAC: `08:00:27:8e:95:b0`
- intnet IP: 192.168.100.20/24

## Evidence manifest

See `screenshots/` and `configs/` folders. Each weekly folder contains the evidence files specified in Badis's Weekly Quick Reference.

No private keys, live credentials, or TOTP secrets are committed. WireGuard config has PrivateKey redacted. nginx TLS private key is kept 600 root:root on the server only. Lynis reports are the as-captured text output.

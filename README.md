# Nmap Asset Scanner

A Python-based network asset discovery tool that wraps Nmap, parses XML output,
and produces a structured CSV asset register mapped to NIST CSF 2.0 controls.

## Purpose

This script automates asset inventory collection for small network environments.
It maps directly to two NIST Cybersecurity Framework 2.0 Identify function controls:

- **ID.AM-01** — Inventories of hardware managed by the organization are maintained
- **ID.AM-02** — Inventories of software, services, and systems managed by the
  organization are maintained

## Requirements

- Python 3.8+
- Nmap installed (`sudo apt install nmap`)
- Must be run with `sudo` (OS detection requires raw packet privileges)

## Usage

```bash
sudo python3 asset_scanner.py
```

Output files are written to the same directory as the script:
- `scan_<timestamp>.xml` — raw Nmap XML output
- `asset_register_<timestamp>.csv` — parsed asset register

## Nmap Flags Used

| Flag | Purpose |
|------|---------|
| `-sV` | Service version detection |
| `-O` | OS detection |
| `-T4` | Aggressive timing (faster scan) |
| `--open` | Only report open ports |
| `-oX` | Output to XML for parsing |

## Risk Tier Logic

Risk tiers are based on attack surface exposure, not vulnerability scoring.
A host is assigned the highest tier it qualifies for.

| Tier | Criteria |
|------|----------|
| HIGH | Any high-risk service detected, OR >10 open ports |
| MEDIUM | Any medium-risk service detected, OR >5 open ports |
| LOW | All other hosts |

**High-risk services:** `rdp`, `smb`, `netbios-ssn`, `telnet`, `ftp`, `vnc`, `winrm`

**Medium-risk services:** `ssh`, `http`, `https`, `mysql`, `mssql`

Service matching is exact against the first token of the Nmap service name field
(e.g., `microsoft-ds` would not match `smb`). This is a known limitation — see below.

## CSV Output Columns

| Column | Description |
|--------|-------------|
| IP | Host IP address |
| Hostname | Resolved hostname or blank |
| OS | Nmap OS detection result |
| Open Ports | Pipe-delimited list of open ports |
| Services | Pipe-delimited list of detected services |
| Risk Tier | HIGH / MEDIUM / LOW |
| Scan Date | Timestamp of scan |

## Sample Output
IP,Hostname,OS,Open Ports,Services,Risk Tier,Scan Date
10.10.10.1,,FreeBSD 11.2-RELEASE,80|443|22,http|https|ssh,MEDIUM,2026-05-31 20:56:49
10.10.10.120,,Microsoft Windows Server 2022,5985,winrm,HIGH,2026-05-31 20:56:49
10.10.10.169,,Linux 4.15 - 5.19,22,ssh,MEDIUM,2026-05-31 20:56:49

## Known Limitations

1. **Context-blind service classification** — HTTP on a firewall admin panel carries
   higher risk than HTTP on a general web server. The script cannot distinguish context
   from service name alone. Manual review of HTTP/HTTPS findings is recommended.

2. **Scanner blind spot** — The host running the scan (Kali, 10.10.10.117) does not
   appear in output. This is expected Nmap behavior. Document this host manually
   in the asset register.

3. **WinRM detection dependency** — WinRM (port 5985) is classified HIGH only when
   the service is actively running and detected by Nmap. If WinRM is disabled on
   a Windows host, the host may scan as MEDIUM despite being a Windows system.

4. **OS detection accuracy** — Nmap OS detection is probabilistic. Results may show
   a kernel version range (e.g., `Linux 4.15 - 5.19`) rather than the exact OS.
   Verify with host-level inspection where precision matters.

## Project Context

This script is part of a six-project homelab series targeting GRC Engineer
competencies. Project 1 establishes a network security baseline and asset inventory
aligned to NIST CSF 2.0.

See also: [pfSense Log Parser](https://github.com/Alasall0/pfsense-log-parser)


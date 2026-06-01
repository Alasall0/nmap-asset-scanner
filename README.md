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

# Nmap Asset Scanner

A Python tool that runs an Nmap scan, parses the XML output, and writes a CSV asset register with a risk tier for each host. I use it to build the inventory for my home lab in Project 1 of a [six-project portfolio](https://alasall0.github.io).

It supports two NIST CSF 2.0 outcomes, ID.AM-01 for hardware inventory and ID.AM-02 for software and services inventory.

## Requirements

- Python 3.8 or later, standard library only
- Nmap (`sudo apt install nmap`)
- Root privileges, because OS detection needs raw packet access

## Usage

Set the `NETWORK` value near the top of `asset_scanner.py` to a range you are authorized to scan, then run the script.

```bash
sudo python3 asset_scanner.py
```

Two files are written next to the script. Both are excluded from version control.

- `scan_<timestamp>.xml` holds the raw Nmap output
- `asset_register_<timestamp>.csv` holds the parsed register

## How it scans

| Flag | Purpose |
|---|---|
| `-sV` | Service version detection |
| `-O` and `--osscan-guess` | OS detection, with a best guess when the match is not exact |
| `-T4` | Faster timing |
| `--open` | Report open ports only |
| `-oX` | XML output for parsing |

## Risk tiers

Tiers reflect exposure, not vulnerability. A host receives the first tier it matches.

| Tier | Criteria |
|---|---|
| HIGH | A high-risk service is detected, or more than 10 ports are open |
| MEDIUM | More than 5 ports are open, or a medium-risk service is detected |
| LOW | Everything else |

High-risk names are `rdp`, `smb`, `netbios`, `telnet`, `ftp`, `vnc`, and `winrm`. Medium-risk names are `ssh`, `http`, `https`, `mysql`, and `mssql`.

## Sample output

```csv
ip,hostname,os,open_ports,services,risk_tier,scan_date
192.0.2.1,,FreeBSD 11.2-RELEASE,80|443|22,http|https|ssh,MEDIUM,2026-05-31 20:56:49
192.0.2.120,,Microsoft Windows Server 2022,5985,winrm,HIGH,2026-05-31 20:56:49
192.0.2.169,,Linux 4.15 - 5.19,22,ssh,MEDIUM,2026-05-31 20:56:49
```

The sample predates VLAN segmentation, so all three hosts appear on one subnet. Addresses are replaced with a documentation range.

## Known limitations

1. **Service names are matched exactly.** Nmap reports RDP as `ms-wbt-server`, SMB as `microsoft-ds`, and NetBIOS as `netbios-ssn`. None of those match the high-risk list, so a host exposing them can be rated too low. Adding the Nmap names to the list would fix this.
2. **Context is not considered.** HTTP on a firewall administration page is riskier than HTTP on a test server, and the script rates them the same. HTTP and HTTPS findings need manual review.
3. **The scanning host is easy to miss.** The machine running the scan should be added to the register by hand.
4. **OS detection is a probability.** Results can show a kernel range instead of a version, and should be confirmed on the host when it matters.
5. **One subnet per run.** Each segment needs its own scan.

## Related repositories

- [network-security-baseline](https://github.com/Alasall0/network-security-baseline), the environment this tool inventories
- [vulnerability-management](https://github.com/Alasall0/vulnerability-management), where inventoried assets are categorized and scanned

## Author

Anthony LaSalle. [Portfolio](https://alasall0.github.io) and [LinkedIn](https://www.linkedin.com/in/anthony-lasalle-1819891b7).

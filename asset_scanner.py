"""
Asset Inventory Scanner - Project 1
Scans lab network, parses Nmap output, generates CSV asset register
"""

import subprocess
import xml.etree.ElementTree as ET
import csv
import datetime
import os

# config
NETWORK = "192.0.2.0/24"
OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))
TIMESTAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
XML_OUTPUT = f"{OUTPUT_DIR}/scan_{TIMESTAMP}.xml"
CSV_OUTPUT = f"{OUTPUT_DIR}/asset_register_{TIMESTAMP}.csv"

# Services that indicate higher risk
HIGH_RISK_SERVICES = ["rdp", "smb", "netbios", "telnet", "ftp", "vnc", "winrm"]
MEDIUM_RISK_SERVICES = ["ssh", "http", "https", "mysql", "mssql"]

def run_nmap_scan(network, xml_output):
	"""Run Nmap scan and save XML output"""
	print(f"[*] Starting Nmap scan of {network}...")
	cmd = [
		"nmap",
		"-sV",	# Service version detection
		"-O",	# OS detection
		"--osscan-guess",
		"-T4",	# Aggressive timing
		"--open",	# Only show open ports
		"-oX", xml_output, # XML output
		network
	]

	result = subprocess.run(cmd, capture_output=True, text=True)
	if result.returncode == 0:
		print(f"[+] Scan complete. Results saved to {xml_output}")
		return True
	else:
		print(f"[-] Scan failed: {result.stderr}")
		return False

def determine_risk_tier(ports,services):
	"""Assign risk tier based on open ports and services"""
	service_names = [s.lower() for s in services]

	for svc in HIGH_RISK_SERVICES:
		if any(svc == s.split()[0] for s in service_names):
			return "HIGH"

	if len(ports) > 10:
		return "HIGH"
	elif len(ports) >5:
		return "MEDIUM"

	for svc in MEDIUM_RISK_SERVICES:
		if any(svc == s.split()[0] for s in service_names):
			return "MEDIUM"

	return "LOW"

def parse_nmap_xml(xml_file):
	"""Parse Nmap XML output and extract asset information"""
	assets = []

	try:
		tree = ET.parse(xml_file)
		root = tree.getroot()
	except (ET.ParseError, FileNotFoundError) as e:
		print(f"[-] Failed to parse XML: {e}")
		return assets

	for host in root.findall("host"):
		# Get IP address
		ip = ""
		for addr in host.findall("address"):
			if addr.get("addrtype") =="ipv4":
				ip = addr.get("addr", "")
		if not ip:
			continue

		# Get Hostname
		hostname = ip
		hostnames = host.find("hostnames")
		if hostnames is not None:
			for hn in hostnames.findall("hostname"):
				hostname = hn.get("name", ip)
				break

		# Get OS
		os_name = "Unknown"
		os_elem = host.find("os")
		if os_elem is not None:
			osmatch = os_elem.find("osmatch")
			if osmatch is not None:
				os_name = osmatch.get("name", "Unknown")
		# Get ports and services
		ports = []
		services = []
		ports_elem = host.find("ports")
		if ports_elem is not None:
			for port in ports_elem.findall("port"):
				state = port.find("state")
				if state is not None and state.get("state") == "open":
					portid = port.get("portid", "")
					ports.append(portid)
					svc = port.find("service")
					if svc is not None:
						svc_name = svc.get("name", "unknown")
						svc_product = svc.get("product", "")
						services.append(f"{svc_name} {svc_product}".strip())

		# Determine risk tier
		risk_tier = determine_risk_tier(ports, services)

		asset = {
			"ip": ip,
			"hostname": hostname,
			"os": os_name,
			"open_ports": "|".join(ports),
			"services": "|".join(services),
			"risk_tier": risk_tier,
			"scan_date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
		}
		assets.append(asset)
		print(f"[+] Found host: {ip} | OS: {os_name} | Ports: {len(ports)} | Risk: {risk_tier}")

	return assets

def write_csv(assets, csv_file):
	"""Write asset register to CSV"""
	if not assets:
		print("[-] No assets found to write")
		return

	fieldnames = ["ip", "hostname", "os", "open_ports", "services", "risk_tier", "scan_date"]

	with open(csv_file, "w", newline="") as f:
		writer = csv.DictWriter(f, fieldnames=fieldnames)
		writer.writeheader()
		writer.writerows(assets)

	print(f"[+] Asset register written to {csv_file}")
	print(f"[+] Total assets discovered: {len(assets)}")

def main():
	print("=" * 50)
	print("		Asset Inventory Scanner - Project 1")
	print("=" * 50)

	os.makedirs(OUTPUT_DIR, exist_ok=True)

	if not run_nmap_scan(NETWORK, XML_OUTPUT):
		return

	assets = parse_nmap_xml(XML_OUTPUT)
	write_csv(assets, CSV_OUTPUT)

	print("\n[*] Scan Summary:")
	for asset in assets:
		print(f"  {asset['ip']:15} | {asset['risk_tier']:6} | {asset['os'][:30]}")
if __name__ == "__main__":
	main()

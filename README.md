# NETSENTINEL — Network Threat Detection & Traffic Analysis

NETSENTINEL is a defensive blue-team portfolio project that analyzes packet-capture (PCAP) files or performs a short, explicitly requested live capture on an interface you are authorized to monitor.

It detects simple indicators that deserve analyst review:
- TCP SYN bursts across multiple destination ports (possible port scan).
- Repeated connection attempts to one destination port (possible brute-force or service probing).
- High outbound connection fan-out from one source.
- DNS query bursts from one source.

**Important:** These are heuristic indicators, not proof of compromise. False positives are expected. This project does not block traffic, exploit hosts, or contact external threat-intelligence services.

## Features

- Offline PCAP analysis.
- Optional time-limited live packet capture using Scapy.
- Source/destination IP and port summaries.
- Heuristic detection rules with explainable evidence.
- JSON, CSV, and Markdown reports.
- Unit tests for detection logic.
- No packet injection, scanning, spoofing, or automated response.

## Requirements

- Python 3.10+
- Scapy 2.5+ (for PCAP parsing and live capture)

Install:

```powershell
python -m pip install -r requirements.txt
```


## Desktop application (Windows)

NETSENTINEL includes a PySide6 desktop interface for live capture and PCAP analysis. The original CLI remains available.

Install dependencies and launch the UI from PowerShell in the project folder:

```powershell
python -m pip install -r requirements.txt
python app.py
```

For a no-console launch on Windows, double-click `run_netsentinel.vbs`. You can also use `run_netsentinel.bat` or `python app.py`. The desktop UI provides a live event stream, elapsed-time/progress feedback, adapter refresh and friendly adapter labels, stop control, searchable event rows, severity filtering, and separate Events/Alerts tabs. It does not block traffic or perform automated response. For live capture, install Npcap and run with the permissions required by your capture setup. Reports are written to `reports/`.

## Analyze a PCAP file

Use a PCAP you own or are authorized to inspect:

```powershell
python src/netsentinel.py --pcap samples/your_capture.pcap --out reports
```

## Live capture (authorized interface only)

Run your terminal with the permissions required by your operating system and capture driver. Specify the interface explicitly and keep the capture duration short:

```powershell
python src/netsentinel.py --live --interface "Wi-Fi" --duration 30 --out reports
```

List available interfaces:

```powershell
python -c "from scapy.all import get_if_list; print('\n'.join(get_if_list()))"
```

On Windows, live capture may require Npcap. Install it from its official source and follow its installation guidance. If live capture does not work, use an authorized PCAP file instead.

## Detection heuristics

Default thresholds:
- Possible SYN scan: at least 12 distinct destination ports from one source in the analyzed capture.
- Repeated connection attempts: at least 15 SYN packets to the same destination IP and port in the analyzed capture.
- Connection fan-out: at least 30 distinct destination IPs from one source in the analyzed capture.
- DNS burst: at least 40 DNS queries from one source in the analyzed capture.

These thresholds are configurable in code and are starting points for a lab, not universal detection rules. Normal software updates, vulnerability scanners, proxies, and busy clients can trigger them.

## Output files

- `network_events.csv` — packet-level metadata summary
- `security_alerts.csv` — triggered heuristic alerts
- `analysis.json` — machine-readable analysis
- `analyst_report.md` — investigation summary and caveats

## Run tests

```powershell
python -m unittest discover -s tests -v
```

## SOC analyst workflow

1. Review alerts and the evidence supporting each detection.
2. Identify the source and destination assets.
3. Validate the time window and expected business activity.
4. Correlate with firewall, endpoint, DNS, and SIEM logs.
5. Record confidence and false-positive possibilities.
6. Escalate according to the organization's incident-response process.

## Privacy and authorization

Packet captures may contain credentials, session tokens, personal data, and confidential communications. Analyze only traffic you are authorized to monitor. Keep PCAPs private, sanitize data before sharing, and never commit sensitive captures to a public repository. The included `.gitignore` excludes PCAP files by default.

## Limitations

- Encrypted payloads are not decrypted or inspected.
- Detection is based on packet metadata and simple thresholds.
- IPv4 TCP/UDP and DNS are the main supported protocols.
- Fragmentation, VLANs, IPv6, NAT, and packet loss can affect results.
- A packet capture sees only traffic visible at its capture point.
- Alerts are leads for investigation, not automated incident verdicts.

## Future improvements

- IPv6 and VLAN support.
- Configurable YAML detection rules.
- Baseline-aware anomaly detection.
- Wazuh alert forwarding.
- Live event streaming and an alert timeline.

## Author

Add your name, GitHub username, and LinkedIn URL here.

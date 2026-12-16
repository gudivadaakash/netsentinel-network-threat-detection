#!/usr/bin/env python3
"""NETSENTINEL: defensive PCAP/live traffic metadata analysis."""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def detect_alerts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply transparent, time-window-based heuristic detections to normalized events."""
    alerts: list[dict[str, Any]] = []

    # Group events by source and destination dimensions.
    by_source: dict[str, list[dict]] = defaultdict(list)
    by_source_dest: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for event in events:
        src = event.get("src_ip", "")
        if not src:
            continue
        by_source[src].append(event)
        if event.get("protocol") == "TCP" and event.get("dst_port") is not None:
            by_source_dest[(src, event.get("dst_ip", ""), int(event["dst_port"]))].append(event)

    for src, source_events in by_source.items():
        tcp_syn = [e for e in source_events if e.get("protocol") == "TCP" and e.get("tcp_syn")]
        distinct_ports = sorted({int(e["dst_port"]) for e in tcp_syn if e.get("dst_port") is not None})
        if len(distinct_ports) >= 12:
            alerts.append({
                "severity": "Medium",
                "alert_type": "Possible TCP SYN port scan",
                "source_ip": src,
                "destination": "Multiple destinations/ports",
                "evidence": f"{len(distinct_ports)} distinct destination ports observed in capture",
                "mitre_technique": "T1046",
                "mitre_name": "Network Service Discovery",
                "recommendation": "Validate against approved vulnerability scanners and correlate with firewall logs."
            })

        unique_destinations = {e.get("dst_ip") for e in source_events if e.get("dst_ip")}
        if len(unique_destinations) >= 30:
            alerts.append({
                "severity": "Low",
                "alert_type": "High outbound connection fan-out",
                "source_ip": src,
                "destination": "Multiple destination IPs",
                "evidence": f"{len(unique_destinations)} distinct destination IPs observed",
                "mitre_technique": "T1041",
                "mitre_name": "Exfiltration Over C2 Channel (context-dependent)",
                "recommendation": "Check whether the host is a proxy, update service, scanner, or expected high-volume client."
            })

        dns_count = sum(1 for e in source_events if e.get("protocol") == "DNS")
        if dns_count >= 40:
            alerts.append({
                "severity": "Low",
                "alert_type": "High DNS query volume",
                "source_ip": src,
                "destination": "DNS",
                "evidence": f"{dns_count} DNS query packets observed",
                "mitre_technique": "T1071.004",
                "mitre_name": "DNS",
                "recommendation": "Review queried domains, query patterns, and endpoint process telemetry."
            })

    for (src, dst, port), group in by_source_dest.items():
        syn_count = sum(1 for e in group if e.get("tcp_syn"))
        if syn_count >= 15:
            alerts.append({
                "severity": "Medium",
                "alert_type": "Repeated TCP connection attempts",
                "source_ip": src,
                "destination": f"{dst}:{port}",
                "evidence": f"{syn_count} TCP SYN packets observed for the same destination port",
                "mitre_technique": "T1110",
                "mitre_name": "Brute Force (investigate context)",
                "recommendation": "Correlate with authentication logs; repeated SYN packets alone do not prove password guessing."
            })

    return alerts


def packet_to_event(packet: Any) -> dict[str, Any] | None:
    """Convert a Scapy packet into a minimal metadata-only event."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.dns import DNS, DNSQR

    if IP not in packet:
        return None
    ip = packet[IP]
    event: dict[str, Any] = {
        "timestamp": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat(),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "tcp_syn": False,
        "dns_query": "",
    }
    if TCP in packet:
        tcp = packet[TCP]
        event.update(protocol="TCP", src_port=int(tcp.sport), dst_port=int(tcp.dport),
                     tcp_syn=bool(int(tcp.flags) & 0x02 and not int(tcp.flags) & 0x10))
    elif UDP in packet:
        udp = packet[UDP]
        event.update(protocol="UDP", src_port=int(udp.sport), dst_port=int(udp.dport))
        if DNS in packet and packet[DNS].qd and DNSQR in packet:
            event["protocol"] = "DNS"
            try:
                event["dns_query"] = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
            except Exception:
                event["dns_query"] = ""
    return event


def load_pcap(path: Path) -> list[dict[str, Any]]:
    try:
        from scapy.utils import PcapReader
    except ImportError as exc:
        raise RuntimeError("Scapy is required. Install dependencies with: python -m pip install -r requirements.txt") from exc
    events = []
    with PcapReader(str(path)) as reader:
        for packet in reader:
            event = packet_to_event(packet)
            if event:
                events.append(event)
    return events


def capture_live(interface: str, duration: int) -> list[dict[str, Any]]:
    try:
        from scapy.all import sniff
    except ImportError as exc:
        raise RuntimeError("Scapy is required. Install dependencies with: python -m pip install -r requirements.txt") from exc
    packets = sniff(iface=interface, timeout=duration, store=True)
    return [event for packet in packets if (event := packet_to_event(packet)) is not None]


def write_outputs(events: list[dict[str, Any]], alerts: list[dict[str, Any]], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    event_fields = ["timestamp", "src_ip", "dst_ip", "protocol", "src_port",
                    "dst_port", "tcp_syn", "dns_query"]
    with (out / "network_events.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=event_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(events)

    alert_fields = ["severity", "alert_type", "source_ip", "destination",
                    "evidence", "mitre_technique", "mitre_name", "recommendation"]
    with (out / "security_alerts.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=alert_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(alerts)

    result = {"generated_utc": datetime.now(timezone.utc).isoformat(),
              "event_count": len(events), "alert_count": len(alerts),
              "events": events, "alerts": alerts}
    (out / "analysis.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    lines = [
        "# NETSENTINEL Analyst Report", "",
        f"- **Generated (UTC):** {result['generated_utc']}",
        f"- **Packets/events analyzed:** {len(events)}",
        f"- **Heuristic alerts:** {len(alerts)}", "",
        "## Findings", ""
    ]
    if alerts:
        lines += ["| Severity | Detection | Source | Destination | Evidence |",
                  "|---|---|---|---|---|"]
        for a in alerts:
            lines.append(f"| {a['severity']} | {a['alert_type']} | {a['source_ip']} | "
                         f"{a['destination']} | {a['evidence']} |")
        lines += ["", "## Recommended analyst follow-up", ""]
        for i, alert in enumerate(alerts, 1):
            lines.append(f"{i}. **{alert['alert_type']}** — {alert['recommendation']}")
            lines.append(f"   - ATT&CK reference: {alert['mitre_technique']} — {alert['mitre_name']}")
    else:
        lines.append("No configured heuristic thresholds were met. This does not establish that the traffic is benign.")
    lines += ["", "## Limitations", "",
              "- Heuristic detections can produce false positives and false negatives.",
              "- Packet metadata does not establish intent or compromise.",
              "- Correlate with endpoint, firewall, DNS, and SIEM evidence.",
              "- Preserve and protect the original capture; it may contain sensitive information.", ""]
    (out / "analyst_report.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze authorized network traffic for defensive indicators.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pcap", type=Path, help="Analyze an authorized PCAP file")
    mode.add_argument("--live", action="store_true", help="Capture traffic on an explicitly named authorized interface")
    parser.add_argument("--interface", help="Interface name for --live")
    parser.add_argument("--duration", type=int, default=30, help="Live capture duration in seconds (1-120)")
    parser.add_argument("--out", type=Path, default=Path("reports"), help="Output directory")
    args = parser.parse_args()

    if args.live and not args.interface:
        parser.error("--interface is required with --live")
    if not 1 <= args.duration <= 120:
        parser.error("--duration must be between 1 and 120 seconds")
    if args.pcap and not args.pcap.is_file():
        parser.error(f"PCAP file not found: {args.pcap}")

    try:
        events = load_pcap(args.pcap) if args.pcap else capture_live(args.interface, args.duration)
    except (RuntimeError, OSError, PermissionError) as exc:
        print(f"Capture error: {exc}")
        return 2

    alerts = detect_alerts(events)
    write_outputs(events, alerts, args.out)
    print(f"Analyzed {len(events)} network event(s); generated {len(alerts)} heuristic alert(s).")
    print(f"Reports written to: {args.out.resolve()}")
    print("Review each alert and validate it against your lab context; alerts are not proof of compromise.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

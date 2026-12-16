import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from netsentinel import detect_alerts


class DetectionTests(unittest.TestCase):
    def test_syn_port_scan_heuristic(self):
        events = [
            {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.20",
             "protocol": "TCP", "dst_port": port, "tcp_syn": True}
            for port in range(20, 33)
        ]
        alerts = detect_alerts(events)
        self.assertTrue(any(a["alert_type"] == "Possible TCP SYN port scan" for a in alerts))

    def test_repeated_connection_attempts(self):
        events = [
            {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.20",
             "protocol": "TCP", "dst_port": 22, "tcp_syn": True}
            for _ in range(15)
        ]
        alerts = detect_alerts(events)
        self.assertTrue(any(a["alert_type"] == "Repeated TCP connection attempts" for a in alerts))

    def test_no_alert_below_threshold(self):
        events = [
            {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.20",
             "protocol": "TCP", "dst_port": 443, "tcp_syn": True}
            for _ in range(3)
        ]
        self.assertEqual(detect_alerts(events), [])

    def test_dns_burst(self):
        events = [
            {"src_ip": "192.0.2.15", "dst_ip": "192.0.2.53", "protocol": "DNS"}
            for _ in range(40)
        ]
        alerts = detect_alerts(events)
        self.assertTrue(any(a["alert_type"] == "High DNS query volume" for a in alerts))


if __name__ == "__main__":
    unittest.main()

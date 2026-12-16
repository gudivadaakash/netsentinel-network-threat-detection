# Detection Rule Notes

| Detection | Default threshold | ATT&CK mapping | Caveat |
|---|---:|---|---|
| Possible TCP SYN port scan | 12 distinct destination ports | T1046 | Authorized scanners can trigger it |
| Repeated connection attempts | 15 SYNs to one destination port | T1110 (investigation lead only) | SYNs do not prove authentication attempts |
| High connection fan-out | 30 destination IPs | Context-dependent | Proxies and update services can be noisy |
| High DNS volume | 40 DNS queries | T1071.004 | Busy endpoints can naturally generate many queries |

These are intentionally simple starter heuristics. They are not production-grade detection rules. Thresholds should be calibrated to a known environment and supported by multiple telemetry sources.

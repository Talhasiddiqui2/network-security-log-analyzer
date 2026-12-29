# Network Security Log Analyzer

A SOC-oriented, offline firewall log analysis tool for learning how event correlation and detection rules work. It reads normalized firewall logs, identifies unusual denied-connection activity and produces a structured report for manual investigation.

## Quick start

Python 3.10+; no third-party dependencies.

```bash
python -m unittest discover -s tests -v
python cli.py examples/firewall.jsonl
```

The included 16-event fictional log yields six allowed connections, ten denied connections and two review alerts. The documentation-range IP addresses are synthetic. No network traffic is generated.

## Input format

One JSON object per line, with an ISO 8601 timestamp including its timezone, source and destination IP addresses, destination port (1–65535), TCP or UDP protocol, and ALLOW or DENY action.

```json
{"timestamp":"2026-01-01T00:00:00Z","src_ip":"192.0.2.25","dst_ip":"198.51.100.10","dst_port":443,"protocol":"TCP","action":"DENY"}
```

The parser supports IPv4 and IPv6, normalizes timestamps to UTC, sorts events chronologically, and reports malformed line numbers without echoing raw log content.

## Detection rules

| Rule | Default | Interpretation |
| --- | --- | --- |
| Deny burst | 10 denied connections from one source within 60 seconds | Investigate repeated rejected connections |
| Distinct denied ports | 5 distinct destination ports from one source to one destination and protocol within 60 seconds | Investigate possible reconnaissance or misconfiguration |

Alerts occur on threshold crossings rather than every subsequent event. The window is inclusive at its boundary. Each alert includes the source, applicable destination and protocol, window start, trigger time and observed count. Both rules are heuristics; neither proves malicious behavior.

```bash
python cli.py examples/firewall.jsonl --window 120 --deny-threshold 8 --port-threshold 4
```

Exit status 0 indicates the log was analyzed, 1 means invalid lines were skipped, and 2 indicates an unreadable input or invalid settings. The report includes totals, top denied sources and alerts.

## SOC context

Use this as a learning exercise for network fundamentals, firewall allow/deny decisions, event correlation, alert triage and false-positive analysis. Real environments require vendor-specific log normalization, suitable baselines, access controls, data retention policies and analyst review. This tool is not a packet capture utility, scanner, SIEM or intrusion prevention system.

Input is limited to 100,000 physical lines and 8,192 UTF-8 bytes per event. Analysis keeps parsed events and window state in memory; use bounded files. Reports include IP addresses, so only process logs you are authorized to analyze and handle report files according to the relevant privacy policy.

AI-assisted portfolio demonstration. [Talha Siddiqui](https://talhasiddiqui.dev).

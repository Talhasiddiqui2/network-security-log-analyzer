"""Offline firewall log analysis with explainable, time-windowed alerts."""
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json

MAX_EVENTS = 100_000
MAX_LINE_BYTES = 8_192


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    action: str


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    source: str
    destination: str | None
    protocol: str | None
    window_start: str
    triggered_at: str
    observed_count: int
    threshold: int


def parse_event(raw):
    """Parse a normalized JSON object; never include raw log text in errors."""
    if not isinstance(raw, str):
        raise ValueError("Expected text")
    if len(raw.encode("utf-8")) > MAX_LINE_BYTES:
        raise ValueError("Line too large")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("Expected an object")
    ts = obj.get("timestamp")
    if not isinstance(ts, str):
        raise ValueError("Missing timestamp")
    timestamp = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("Timestamp requires timezone")
    src, dst = obj.get("src_ip"), obj.get("dst_ip")
    if not isinstance(src, str) or not isinstance(dst, str):
        raise ValueError("Invalid IP")
    src, dst = str(ip_address(src)), str(ip_address(dst))
    port = obj.get("dst_port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    protocol, action = obj.get("protocol"), obj.get("action")
    if protocol not in ("TCP", "UDP") or action not in ("ALLOW", "DENY"):
        raise ValueError("Invalid protocol or action")
    return Event(timestamp.astimezone(timezone.utc), src, dst, port, protocol, action)


def read_events(stream):
    """Read bounded JSONL input, reporting invalid line numbers rather than content."""
    events, invalid = [], []
    for index, line in enumerate(stream, 1):
        if index > MAX_EVENTS:
            raise ValueError("Input exceeds maximum event count")
        try:
            events.append(parse_event(line.rstrip("\r\n")))
        except (ValueError, TypeError, OverflowError, RecursionError):
            invalid.append(index)
    return events, invalid


def iso(timestamp):
    return timestamp.isoformat().replace("+00:00", "Z")


def analyze(events, window_seconds=60, deny_threshold=10, port_threshold=5):
    """Detect threshold crossings in denied events; no scanning or network access."""
    for name, value, lower, upper in (
        ("window_seconds", window_seconds, 1, 3600),
        ("deny_threshold", deny_threshold, 2, MAX_EVENTS),
        ("port_threshold", port_threshold, 2, 65535),
    ):
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError(f"Invalid {name}")
    if len(events) > MAX_EVENTS:
        raise ValueError("Too many events")
    window = timedelta(seconds=window_seconds)
    denies = defaultdict(deque)
    ports = defaultdict(deque)
    port_counts = defaultdict(Counter)
    actions = Counter()
    source_counts = Counter()
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        actions[event.action] += 1
        if event.action != "DENY":
            continue
        source_counts[event.src_ip] += 1
        try:
            cutoff = event.timestamp - window
        except OverflowError:
            cutoff = datetime.min.replace(tzinfo=timezone.utc)

        history = denies[event.src_ip]
        while history and history[0] < cutoff:
            history.popleft()
        history.append(event.timestamp)
        if len(history) == deny_threshold:
            alerts.append(Alert("deny_burst", "medium", event.src_ip, None, None,
                                iso(history[0]), iso(event.timestamp), len(history), deny_threshold))

        key = (event.src_ip, event.dst_ip, event.protocol)
        history, counts = ports[key], port_counts[key]
        while history and history[0][0] < cutoff:
            _, old_port = history.popleft()
            counts[old_port] -= 1
            if counts[old_port] == 0:
                del counts[old_port]
        previous = len(counts)
        history.append((event.timestamp, event.dst_port))
        counts[event.dst_port] += 1
        if previous < port_threshold <= len(counts):
            alerts.append(Alert("distinct_denied_ports", "medium", event.src_ip, event.dst_ip,
                                event.protocol, iso(history[0][0]), iso(event.timestamp),
                                len(counts), port_threshold))

    return {
        "summary": {"total_events": len(events), "allowed": actions["ALLOW"],
                    "denied": actions["DENY"], "alert_count": len(alerts)},
        "settings": {"window_seconds": window_seconds, "deny_threshold": deny_threshold,
                     "port_threshold": port_threshold},
        "top_denied_sources": [{"source": source, "denied": count}
                               for source, count in sorted(source_counts.items(), key=lambda p: (-p[1], p[0]))[:10]],
        "alerts": [asdict(alert) for alert in alerts],
    }

import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from analyzer import Event, analyze, parse_event, read_events

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]


def event(second=0, port=443, source="192.0.2.1", dest="198.51.100.1", action="DENY", protocol="TCP"):
    return Event(START + timedelta(seconds=second), source, dest, port, protocol, action)


class AnalyzerTests(unittest.TestCase):
    def test_sample(self):
        with (ROOT/"examples/firewall.jsonl").open() as stream:
            events, invalid = read_events(stream)
        report = analyze(events)
        self.assertEqual(invalid, [])
        self.assertEqual(report["summary"], {"total_events":16,"allowed":6,"denied":10,"alert_count":2})
        self.assertEqual({a["rule"] for a in report["alerts"]}, {"deny_burst","distinct_denied_ports"})

    def test_allow_only(self):
        report = analyze([event(i, action="ALLOW") for i in range(30)])
        self.assertEqual(report["alerts"], [])

    def test_deny_burst_no_repeated_flood(self):
        report = analyze([event(i) for i in range(20)])
        self.assertEqual([a["rule"] for a in report["alerts"]], ["deny_burst"])

    def test_burst_can_rearm_after_window(self):
        report = analyze([event(i) for i in [0,1,2,100,101,102]], deny_threshold=3)
        self.assertEqual(len(report["alerts"]), 2)

    def test_inclusive_window_boundary(self):
        self.assertEqual(len(analyze([event(0),event(60)], deny_threshold=2)["alerts"]), 1)
        self.assertEqual(analyze([event(0),event(61)], deny_threshold=2)["alerts"], [])

    def test_distinct_ports_not_repeated_port(self):
        self.assertEqual(analyze([event(i) for i in range(5)])["alerts"], [])
        result = analyze([event(i, port=100+i) for i in range(5)])
        self.assertEqual(result["alerts"][0]["rule"], "distinct_denied_ports")

    def test_separate_destination_and_protocol(self):
        events = [event(0,22),event(1,23,dest="198.51.100.2"),event(2,24,protocol="UDP")]
        self.assertEqual(analyze(events, port_threshold=2)["alerts"], [])

    def test_ports_expire_correctly_with_duplicates(self):
        events = [event(0,22),event(1,22),event(61,23),event(62,24)]
        result = analyze(events, port_threshold=2)
        self.assertEqual([a["observed_count"] for a in result["alerts"]],[2,2])
        self.assertEqual([a["triggered_at"] for a in result["alerts"]],
                         ["2026-01-01T00:01:01Z","2026-01-01T00:01:02Z"])

    def test_separate_sources(self):
        self.assertEqual(analyze([event(0), event(1,source="192.0.2.2")], deny_threshold=2)["alerts"], [])

    def test_out_of_order_input(self):
        events = [event(8,22),event(1,23),event(4,24)]
        self.assertEqual(analyze(events, port_threshold=3), analyze(list(reversed(events)), port_threshold=3))

    def test_timestamp_and_ipv6_normalization(self):
        raw = '{"timestamp":"2026-01-01T02:00:00+02:00","src_ip":"2001:0db8:0:0:0:0:0:1","dst_ip":"2001:db8::2","dst_port":443,"protocol":"TCP","action":"DENY"}'
        parsed = parse_event(raw)
        self.assertEqual(parsed.timestamp,START)
        self.assertEqual(parsed.src_ip,"2001:db8::1")

    def test_invalid_input_and_no_raw_content(self):
        events, invalid = read_events(io.StringIO('bad log secret\n{}\n'))
        self.assertEqual(events,[])
        self.assertEqual(invalid,[1,2])

    def test_port_and_timestamp_validation(self):
        data={"timestamp":"2026-01-01T00:00:00Z","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","dst_port":443,"protocol":"TCP","action":"DENY"}
        for patch in ({"dst_port":True},{"dst_port":65536},{"dst_port":0},{"timestamp":"2026-01-01T00:00:00"},{"src_ip":"bad"},{"action":"DROP"},{"protocol":"ICMP"}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                parse_event(json.dumps({**data,**patch}))

    def test_invalid_thresholds(self):
        for kwargs in ({"window_seconds":0},{"deny_threshold":1},{"port_threshold":True}):
            with self.assertRaises(ValueError):
                analyze([],**kwargs)

    def test_empty(self):
        self.assertEqual(analyze([])["summary"]["total_events"],0)

    def test_source_sorting(self):
        result=analyze([event(0,source="192.0.2.2"),event(1,source="192.0.2.1"),event(2,source="192.0.2.2")])
        self.assertEqual(result["top_denied_sources"][0],{"source":"192.0.2.2","denied":2})


if __name__ == "__main__":
    unittest.main()

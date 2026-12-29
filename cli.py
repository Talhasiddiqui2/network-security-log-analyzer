"""Produce a JSON security triage report from normalized firewall logs."""
import argparse
import json
import sys
from analyzer import analyze, read_events


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="Path to normalized firewall JSONL")
    parser.add_argument("--window", type=int, default=60, help="Window in seconds")
    parser.add_argument("--deny-threshold", type=int, default=10)
    parser.add_argument("--port-threshold", type=int, default=5)
    args = parser.parse_args(argv)
    try:
        with open(args.input, encoding="utf-8") as stream:
            events, invalid = read_events(stream)
        report = analyze(events, args.window, args.deny_threshold, args.port_threshold)
    except (OSError, UnicodeError, ValueError):
        print("Unable to analyze input; check file encoding, size and settings.", file=sys.stderr)
        return 2
    report["summary"]["invalid_lines"] = len(invalid)
    report["invalid_line_numbers"] = invalid
    print(json.dumps(report, indent=2))
    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main())

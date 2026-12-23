"""Command-line interface for offline JSON logs."""

import argparse
import json
from pathlib import Path

from .analysis import DEFAULT_EVENTS, analyse_logs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Review an offline access-log JSON file.")
    parser.add_argument("input", type=Path, help="JSON array of four-field records")
    parser.add_argument("--window", type=int, default=5, help="review window in minutes (default: 5)")
    parser.add_argument("--location", help="limit the timeline to this location")
    parser.add_argument(
        "--event", action="append", choices=DEFAULT_EVENTS,
        help="include this event; repeat for several (default: all four events)",
    )
    args = parser.parse_args(argv)
    try:
        with args.input.open(encoding="utf-8") as source:
            records = json.load(source)
        if not isinstance(records, list):
            raise ValueError("input must be a JSON array of records")
        report = analyse_logs(records, args.window, args.event or DEFAULT_EVENTS, args.location)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

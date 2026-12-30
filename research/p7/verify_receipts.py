#!/usr/bin/env python3
"""Verify P6 receipts against an independently kept public-key/session pin and anchor."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import verify_log  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log')
    parser.add_argument('--pin', help='default: LOG.operator/pin.json')
    parser.add_argument('--anchor', help='default: LOG.operator/anchor.json')
    parser.add_argument('--allow-incomplete', action='store_true')
    parser.add_argument('--events', action='store_true', help='also print the verified events')
    args = parser.parse_args()
    operator = Path(args.log + '.operator')
    try:
        pin = json.loads(Path(args.pin or operator / 'pin.json').read_text())
        anchor = json.loads(Path(args.anchor or operator / 'anchor.json').read_text())
        result, events = verify_log(args.log, pin, anchor, require_complete=not args.allow_incomplete)
    except Exception as exc:
        parser.exit(1, f'REJECTED: {type(exc).__name__}: {exc}\n')
    if args.events:
        result['events'] = events
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

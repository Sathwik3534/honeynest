"""Entry point: `honeynest-sensor <ssh|http|ics>`."""

from __future__ import annotations

import argparse
import sys

SENSOR_TYPES = ("ssh", "http", "ics")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeynest-sensor")
    parser.add_argument("type", choices=SENSOR_TYPES)
    args = parser.parse_args(argv)
    print(f"sensor type {args.type} not implemented yet", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

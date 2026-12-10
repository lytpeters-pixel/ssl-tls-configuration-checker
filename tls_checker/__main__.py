import argparse
import json
from pathlib import Path

from .checks import observe_loopback, review_configuration


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate configuration field")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review TLS configuration evidence.")
    modes = parser.add_subparsers(dest="mode", required=True)
    config = modes.add_parser("config", help="review a declared TLS policy file")
    config.add_argument("path", type=Path)
    loopback = modes.add_parser("loopback", help="verify one connection to 127.0.0.1")
    loopback.add_argument("--port", type=int, required=True)
    loopback.add_argument("--ca-file", type=Path, required=True)
    loopback.add_argument("--min-days", type=int, default=30)
    args = parser.parse_args(argv)
    try:
        if args.mode == "config":
            with args.path.open("rb") as source:
                data = source.read(262_145)
            if len(data) > 262_144:
                raise ValueError("configuration exceeds 256 KiB")
            result = review_configuration(json.loads(data, object_pairs_hook=unique_fields))
        else:
            result = observe_loopback(args.port, args.ca_file, args.min_days)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

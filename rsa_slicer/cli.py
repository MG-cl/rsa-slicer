"""Command-line entry point: rsa-slicer challenge.txt"""

import argparse
import sys

from rsa_slicer import config
from rsa_slicer.parser import ParseError, parse_file
from rsa_slicer.report import format_report
from rsa_slicer.triage import diagnose


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rsa-slicer",
        description="Automated RSA cryptanalysis toolkit: diagnoses and breaks "
                     "weak RSA keys from a challenge file.",
    )
    parser.add_argument("file", help="path to a challenge file (name = value lines)")
    parser.add_argument(
        "-t", "--timeout", type=float, default=config.TRIAGE_TIMEOUT_S,
        help=f"per-attack timeout in seconds (default: {config.TRIAGE_TIMEOUT_S})",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="show every attack tried, not just the winner",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        params = parse_file(args.file)
    except (ParseError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = diagnose(params, timeout_s=args.timeout)
    print(format_report(report, verbose=args.verbose))
    return 0 if report.winner is not None else 2


if __name__ == "__main__":
    sys.exit(main())
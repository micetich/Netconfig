"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from netconfig import __version__
from netconfig.checks import registered_checks
from netconfig.config import ConfigError, load_config
from netconfig.models import STATUS_ERROR, STATUS_FAIL
from netconfig.report import format_human, write_json
from netconfig.runner import run_checks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netconfig",
        description=(
            "Run listed checks against listed endpoints from a config file "
            "and write a consultant report. This tool does not scan ranges."
        ),
    )
    parser.add_argument("--version", action="version", version=f"netconfig {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="load a config, run checks, write a report")
    run_parser.add_argument(
        "-c",
        "--config",
        required=True,
        help="path to a TOML config listing endpoints and checks",
    )
    run_parser.add_argument(
        "--json",
        dest="json_path",
        help="write a machine-readable JSON report to this path",
    )
    run_parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress the human-readable report on stdout",
    )

    sub.add_parser("checks", help="list the checks this tool knows about")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "checks":
        for check in registered_checks():
            print(f"{check.name:<8} {check.description}")
        return 0

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    report = run_checks(config)
    if not args.quiet:
        sys.stdout.write(format_human(report))
    if args.json_path:
        write_json(report, args.json_path)

    if report.summary.get(STATUS_FAIL, 0) or report.summary.get(STATUS_ERROR, 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line entry point: `keyring-scan github --org <org>`."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .auth import TokenError, get_github_token
from .client import GitHubClient
from .github import scan_org
from .output import SECTIONS, to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keyring-scan",
        description="Find keys, tokens, bots and app access that outlive the people who created them.",
    )
    parser.add_argument("--version", action="version", version=f"keyring-scan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    gh = sub.add_parser("github", help="Scan a GitHub organization.")
    gh.add_argument("--org", required=True, help="GitHub organization name, e.g. hashwright-lab")
    gh.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "github":
        try:
            token = get_github_token()
        except TokenError as err:
            print(f"keyring-scan: {err}", file=sys.stderr)
            return 2
        result = scan_org(GitHubClient(token), args.org)
        print(to_json(result) if args.json else to_text(result), end="" if not args.json else "\n")
        # Exit 1 if any section could not be read, so scripts can tell.
        return 1 if any(result[key]["error"] for key, _ in SECTIONS) else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())

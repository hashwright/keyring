"""Command line entry point.

  keyring-scan github --org <org>
  keyring-scan openai
  keyring-scan anthropic
"""

from __future__ import annotations

import argparse
import sys
import time

from . import __version__, anthropic_keys, openai_keys
from .auth import TokenError, get_github_token
from .client import GitHubClient
from .env import KeyMissing, get_admin_key
from .github import scan_org
from .output import SECTIONS, ai_to_text, to_json, to_text

PROVIDERS = {
    "openai": (openai_keys, "OpenAIClient", "List OpenAI API keys with owner, last use and spend per key."),
    "anthropic": (anthropic_keys, "AnthropicClient", "List Anthropic API keys with creator and spend per key."),
}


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

    for name, (module, _cls, help_text) in PROVIDERS.items():
        p = sub.add_parser(name, help=help_text, description=f"{help_text} Reads {module.ENV_VAR} from the environment or .env.")
        p.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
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

    if args.command in PROVIDERS:
        module, client_class, _help = PROVIDERS[args.command]
        try:
            key = get_admin_key(module.ENV_VAR, module.CREATE_URL)
        except KeyMissing as err:
            print(f"keyring-scan: {err}", file=sys.stderr)
            return 2
        result = module.scan(getattr(module, client_class)(key), time.time())
        print(to_json(result) if args.json else ai_to_text(result), end="" if not args.json else "\n")
        return 1 if result["keys"]["error"] or result["spend"]["error"] else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())

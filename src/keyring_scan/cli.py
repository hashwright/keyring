"""Command line entry point.

  keyring-scan github --org <org>
  keyring-scan openai
  keyring-scan anthropic
"""

from __future__ import annotations

import argparse
import os
import sys
import time

from . import __version__, agents, anthropic_keys, counts, demo, disable, github_app, leavers, openai_keys
from .auth import TokenError, get_github_token
from .client import GitHubClient
from .env import KeyMissing, get_admin_key, load_dotenv
from .github import scan_org
from .output import FOOTER, SECTIONS, ai_to_text, to_json, to_text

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

    sub.add_parser("demo", help="See a full leaver report on a built-in fake company. No accounts or keys needed.")

    ag = sub.add_parser(
        "agents",
        help="Find keys saved in AI agent / MCP config files (Claude Code, Cursor, Codex...). Local only.",
        description=(
            "Look for API keys and tokens saved in AI coding-agent and MCP config files under PATH "
            "(default: current folder), and say whether each file is committed to git. Local only: no network. "
            "Only the key type and last 4 characters are shown. Exit code 3 means keys were found."
        ),
    )
    ag.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    ag.add_argument("--home", action="store_true", help="Also check your user-level agent configs (~/.claude.json etc.).")
    ag.add_argument("--json", action="store_true", help="Print JSON instead of text.")

    gh = sub.add_parser("github", help="Scan a GitHub organization.")
    gh.add_argument("--org", required=True, help="GitHub organization name, e.g. hashwright-lab")
    gh.add_argument("--json", action="store_true", help="Print JSON instead of a table.")

    app = sub.add_parser("github-app", help="Set up the read-only GitHub App that lists fine-grained tokens.")
    app_sub = app.add_subparsers(dest="app_command", required=True)
    setup = app_sub.add_parser(
        "setup",
        help="Create your org's own read-only GitHub App (opens your browser).",
        description=(
            "Creates a private, read-only GitHub App owned by your org, from a manifest. Its only permission is "
            "reading fine-grained personal access tokens. The app's private key is saved on this machine only "
            "(~/.keyring-scan). You must be an org owner."
        ),
    )
    setup.add_argument("--org", required=True)
    setup.add_argument("--name", help="App name (GitHub app names are global; default 'keyring-scan <org>').")

    for name, (module, _cls, help_text) in PROVIDERS.items():
        p = sub.add_parser(name, help=help_text, description=f"{help_text} Reads {module.ENV_VAR} from the environment or .env.")
        p.add_argument("--json", action="store_true", help="Print JSON instead of a table.")

    lv = sub.add_parser(
        "leavers",
        help="Show everything a person still has live across GitHub, OpenAI and Anthropic.",
        description=(
            "Show everything a person still has live. Give each person's aliases separated by commas, "
            "e.g. --person alex@example.com,alexgh (email for OpenAI/Anthropic, login for GitHub). "
            "Matching is exact, never partial. OpenAI and Anthropic are checked when their admin key is set."
        ),
    )
    lv.add_argument("--person", action="append", help="Aliases for one person, comma separated. Repeatable.")
    lv.add_argument("--file", help="A file with one person per line (aliases comma separated, # for comments).")
    lv.add_argument("--org", help="GitHub organization to check. Without it GitHub is skipped.")
    lv.add_argument("--json", action="store_true", help="Print JSON instead of text.")

    ct = sub.add_parser(
        "counts",
        help="Numbers only, across every provider you've set up. Safe to paste: no names, ids or amounts.",
        description="Count findings across GitHub, OpenAI and Anthropic without printing any name, id, email or amount.",
    )
    ct.add_argument("--org", help="GitHub organization to include. Without it GitHub is skipped.")
    ct.add_argument("--json", action="store_true", help="Print JSON instead of text.")

    for verb, text in (("disable", "Switch a key off, reversibly. Prints the undo command."),
                       ("enable", "Switch a key back on (the undo for disable).")):
        d = sub.add_parser(verb, help=text, description=text + " Never deletes. Supported: anthropic:<key-id>.")
        d.add_argument("target", help="provider:key-id, e.g. anthropic:apikey_01AbC (ids are in --json output)")
        d.add_argument("--dry-run", action="store_true", help="Show what would change, change nothing.")
    return parser


def _app_token(org: str):
    """Returns a callable for scan_org: a 1-hour app token, or None when no app is set up."""
    def token():
        creds = github_app.load_credentials(org)
        return github_app.installation_token(org, creds) if creds else None
    return token


def _leaver_sources(org: str | None) -> dict[str, dict]:
    now = time.time()
    sources: dict[str, dict] = {}
    if org:
        try:
            gh = scan_org(GitHubClient(get_github_token()), org, app_token=_app_token(org))
            errors = [gh[k]["error"] for k, _ in SECTIONS if k != "org_settings" and gh.get(k) and gh[k]["error"]]
            sources["github"] = {"scan": gh, "error": "; ".join(errors) or None}
        except TokenError as err:
            sources["github"] = {"error": str(err)}
    else:
        sources["github"] = {"skipped": "add --org YOUR_ORG to include it"}
    load_dotenv()
    for name, (module, client_class, _help) in PROVIDERS.items():
        key = os.environ.get(module.ENV_VAR, "").strip()
        if not key:
            sources[name] = {"skipped": f"no {module.ENV_VAR} in the environment or .env"}
            continue
        result = module.scan(getattr(module, client_class)(key), now)
        sources[name] = {"scan": result if not result["keys"]["error"] else None,
                         "error": result["keys"]["error"] or result["spend"]["error"]}
    return sources


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "agents":
        result = agents.scan(args.paths, home=args.home)
        print(to_json(result) if args.json else agents.to_text(result) + FOOTER, end="" if not args.json else "\n")
        return 3 if result["findings"] else 0

    if args.command == "demo":
        print(demo.run() + FOOTER, end="")
        return 0

    if args.command == "github":
        try:
            token = get_github_token()
        except TokenError as err:
            print(f"keyring-scan: {err}", file=sys.stderr)
            return 2
        result = scan_org(GitHubClient(token), args.org, app_token=_app_token(args.org))
        print(to_json(result) if args.json else to_text(result) + FOOTER, end="" if not args.json else "\n")
        # Exit 1 if any section could not be read, so scripts can tell.
        return 1 if any(result[key]["error"] for key, _ in SECTIONS if key in result) else 0

    if args.command == "github-app":
        try:
            path, install_url = github_app.setup(args.org, args.name)
        except github_app.AppError as err:
            print(f"keyring-scan: {err}", file=sys.stderr)
            return 1
        print(f"Created the app. Its private key is saved in {path} (keep it private).")
        print(f"Last step: install it on {args.org}: {install_url}")
        print(f"Then run: keyring-scan github --org {args.org}")
        return 0

    if args.command in PROVIDERS:
        module, client_class, _help = PROVIDERS[args.command]
        try:
            key = get_admin_key(module.ENV_VAR, module.CREATE_URL)
        except KeyMissing as err:
            print(f"keyring-scan: {err}", file=sys.stderr)
            return 2
        result = module.scan(getattr(module, client_class)(key), time.time())
        print(to_json(result) if args.json else ai_to_text(result) + FOOTER, end="" if not args.json else "\n")
        return 1 if result["keys"]["error"] or result["spend"]["error"] else 0

    if args.command == "leavers":
        try:
            people = leavers.parse_people(args.person, args.file)
        except OSError as err:
            print(f"keyring-scan: could not read --file: {err}", file=sys.stderr)
            return 2
        if not people:
            print("keyring-scan: name at least one person, e.g. --person alex@example.com,alexgh", file=sys.stderr)
            return 2
        report = leavers.build_report(people, _leaver_sources(args.org))
        print(to_json(report) if args.json else leavers.to_text(report) + FOOTER, end="" if not args.json else "\n")
        return 1 if any(s["error"] for s in report["sources"].values()) else 0

    if args.command == "counts":
        report = counts.build(_leaver_sources(args.org))
        print(to_json(report) if args.json else counts.to_text(report), end="" if not args.json else "\n")
        return 1 if any("error" in p for p in report["providers"].values()) else 0

    if args.command in ("disable", "enable"):
        client = None
        if disable.parse_target(args.target)[0] == "anthropic":
            try:
                client = anthropic_keys.AnthropicClient(get_admin_key(anthropic_keys.ENV_VAR, anthropic_keys.CREATE_URL))
            except KeyMissing as err:
                print(f"keyring-scan: {err}", file=sys.stderr)
                return 2
        code, message = disable.run(args.target, args.command == "enable", args.dry_run, client)
        print(message, file=sys.stdout if code == 0 else sys.stderr)
        return code

    return 2


if __name__ == "__main__":
    sys.exit(main())

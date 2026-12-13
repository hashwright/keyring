"""`keyring-scan demo`: the full experience on a built-in fake company. No accounts, no keys, no network.

Strangers can see what keyring-scan finds before trusting it with a real credential.
Everything here is invented: Acme, its people, keys and spend.
"""

from __future__ import annotations

from . import leavers
from .output import to_text as github_text
from .spend import SCHEMA_VERSION, summary_line

ORG = "acme-demo"


def _github() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "org": ORG,
        "org_settings": {"items": [{"setting": "deploy_keys_enabled_for_repositories", "value": True,
                                    "meaning": "allowed: any repo admin can add one"}], "error": None},
        "members": {"items": [{"login": "alexdev", "role": "admin"}, {"login": "priya", "role": "admin"},
                              {"login": "sam-ops", "role": "member"}, {"login": "alexandra-k", "role": "member"}],
                    "error": None},
        "outside_collaborators": {"items": [{"login": "contract-qa"}], "error": None},
        "deploy_keys": {"items": [
            {"repo": "billing-api", "title": "ci-deploy", "write_access": True, "added_by": "alexdev",
             "created_at": "2025-02-11T09:12:00Z", "last_used": "2026-12-11T03:00:00Z"},
            {"repo": "website", "title": "netlify", "write_access": False, "added_by": "priya",
             "created_at": "2025-07-01T10:00:00Z", "last_used": "2026-12-12T18:40:00Z"},
        ], "error": None},
        "app_installations": {"items": [{"app": "slack", "repo_access": "all", "permissions": 2,
                                         "installed_at": "2024-11-02T00:00:00Z", "updated_at": "2026-01-15T00:00:00Z"}],
                              "error": None},
        "fine_grained_tokens": {"items": [
            {"owner": "alexdev", "token_name": "laptop-deploys", "repos": "all", "permissions": 4,
             "granted": "2026-03-02", "expires": "never", "last_used": "2026-12-11", "id": 101},
            {"owner": "sam-ops", "token_name": "terraform", "repos": "subset", "permissions": 2,
             "granted": "2026-09-14", "expires": "2027-03-14", "last_used": "2026-12-13", "id": 102},
        ], "error": None},
    }


def _ai(provider: str) -> dict:
    if provider == "openai":
        items = [
            {"project": "Backend", "project_id": "proj_demo1", "id": "key_demo_prod", "name": "prod-backend",
             "owner": "alex@acme.example", "no_owner": False, "key_type": "personal", "owner_lost_access": False,
             "expires": "never", "spend_cap": "none", "created": "2025-05-20", "last_used": "2026-12-13",
             "status": "active", "unused_30d": False, "spend_7d_usd": 2884.17, "spend_30d_usd": 9120.40},
            {"project": "Backend", "project_id": "proj_demo1", "id": "key_demo_ci", "name": "ci-evals",
             "owner": "service account: ci", "no_owner": True, "key_type": "service account", "owner_lost_access": False,
             "expires": "never", "spend_cap": "none", "created": "2025-09-01", "last_used": "2026-10-02",
             "status": "active", "unused_30d": True, "spend_7d_usd": 0.0, "spend_30d_usd": 0.0},
            {"project": "Support bot", "project_id": "proj_demo2", "id": "key_demo_support", "name": "support-bot",
             "owner": "priya@acme.example", "no_owner": False, "key_type": "personal", "owner_lost_access": False,
             "expires": "2027-04-10", "spend_cap": "$300/month", "created": "2026-04-10", "last_used": "2026-12-13",
             "status": "active", "unused_30d": False, "spend_7d_usd": 61.30, "spend_30d_usd": 240.75},
        ]
    else:
        items = [
            {"workspace": "Default", "id": "apikey_demo_test", "name": "test", "owner": "alex@acme.example",
             "no_owner": False, "key_type": "legacy", "acts_as": "no one", "survives_leavers": True,
             "creator_left": False, "expires": "never",
             "created": "2025-06-03", "status": "active", "last_spend": "none in 30d",
             "unused_30d": True, "spend_7d_usd": 0.0, "spend_30d_usd": 0.0},
            {"workspace": "Default", "id": "apikey_demo_batch", "name": "nightly-batch", "owner": "user_01_departed",
             "no_owner": False, "key_type": "legacy", "acts_as": "no one", "survives_leavers": True,
             "creator_left": True, "expires": "never",
             "created": "2025-03-12", "status": "active", "last_spend": "2026-12-13",
             "unused_30d": False, "spend_7d_usd": 88.40, "spend_30d_usd": 371.02},
            {"workspace": "Default", "id": "apikey_demo_agents", "name": "agents-prod", "owner": "priya@acme.example",
             "no_owner": False, "key_type": "personal", "acts_as": "priya@acme.example", "survives_leavers": False,
             "creator_left": False, "expires": "2027-02-19",
             "created": "2026-02-19", "status": "active", "last_spend": "2026-12-13",
             "unused_30d": False, "spend_7d_usd": 133.20, "spend_30d_usd": 512.88},
        ]
    result = {"schema_version": SCHEMA_VERSION, "provider": provider, "generated_at": "demo",
              "summary": "", "keys": {"items": items, "error": None},
              "spend": {"error": None, "window_start": "demo", "not_tied_to_listed_key_30d_usd": 0.0}}
    result["summary"] = summary_line("OpenAI" if provider == "openai" else "Anthropic", result)
    return result


def run() -> str:
    gh, oa, an = _github(), _ai("openai"), _ai("anthropic")
    from datetime import datetime, timezone

    report = leavers.build_report([["alex@acme.example", "alexdev"]],
                                  {"github": {"scan": gh}, "openai": {"scan": oa}, "anthropic": {"scan": an}},
                                  now=datetime(2026, 12, 13, 12, tzinfo=timezone.utc).timestamp())
    lines = [
        "keyring-scan demo: everything below is FAKE data for an invented company, 'Acme'.",
        "No accounts, keys or network were used. Alex (alex@acme.example, GitHub: alexdev) is leaving Acme.",
        "Question: what breaks if we remove Alex today, and what will outlive him?",
        "",
        "$ keyring-scan leavers --person alex@acme.example,alexdev --org acme-demo",
        leavers.to_text(report).rstrip(),
        "",
        "Org-wide summaries (from `keyring-scan github / openai / anthropic`):",
        "  " + github_text(gh).splitlines()[1],
        "  " + oa["summary"],
        "  " + an["summary"],
        "",
        "Try it on your own org:",
        "  keyring-scan github --org YOUR_ORG          (uses your gh login)",
        "  keyring-scan openai | anthropic             (needs an org admin key in .env)",
        "  keyring-scan leavers --person EMAIL,LOGIN --org YOUR_ORG",
        "  keyring-scan counts --org YOUR_ORG          (numbers only, safe to share)",
        "What it reads and why: https://github.com/hashwright/keyring/blob/main/ACCESS.md",
    ]
    return "\n".join(lines) + "\n"

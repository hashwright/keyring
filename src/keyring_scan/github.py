"""Scan a GitHub organization for people and machine access.

Each section is collected independently: if one fails (missing permission,
rate limit), the others still run and the failure is reported in plain words.
"""

from __future__ import annotations

from typing import Any, Callable

from .client import ApiError, GitHubClient
from .github_app import AppError

SETUP_HINT = (
    "Only a GitHub App can list these (GitHub's rule). Set one up once with: "
    "keyring-scan github-app setup --org {org}"
)


def _section(fn) -> dict[str, Any]:
    try:
        return {"items": fn(), "error": None}
    except ApiError as err:
        return {"items": [], "error": err.explain()}
    except AppError as err:
        return {"items": [], "error": str(err)}


def _date(value: str | None, empty: str) -> str:
    return value[:10] if value else empty


def scan_org(client: GitHubClient, org: str, app_token: Callable[[], str | None] | None = None) -> dict[str, Any]:
    """app_token returns a GitHub App installation token, or None if no app is set up."""
    def org_settings():
        org_data = client.get_one(f"/orgs/{org}")
        enabled = org_data.get("deploy_keys_enabled_for_repositories")
        if enabled is False:
            meaning = "blocked org-wide (good)"
        elif enabled is True:
            meaning = "allowed: any repo admin can add one"
        else:
            meaning = "unknown: only org owners with the admin:org scope can see this"
        return [{"setting": "deploy_keys_enabled_for_repositories", "value": enabled, "meaning": meaning}]

    def members():
        admins = {m["login"] for m in client.get_all(f"/orgs/{org}/members", {"role": "admin"})}
        return [
            {"login": m["login"], "role": "admin" if m["login"] in admins else "member"}
            for m in client.get_all(f"/orgs/{org}/members")
        ]

    def outside_collaborators():
        return [{"login": u["login"]} for u in client.get_all(f"/orgs/{org}/outside_collaborators")]

    repos_cache: list[dict] = []

    def deploy_keys():
        repos_cache.extend(client.get_all(f"/orgs/{org}/repos", {"type": "all"}))
        found = []
        for repo in repos_cache:
            for key in client.get_all(f"/repos/{org}/{repo['name']}/keys"):
                found.append(
                    {
                        "repo": repo["name"],
                        "title": key.get("title", ""),
                        "write_access": not key.get("read_only", True),
                        "added_by": key.get("added_by") or "unknown",
                        "created_at": key.get("created_at", ""),
                        "last_used": key.get("last_used") or "never/unknown",
                    }
                )
        return found

    def app_installations():
        return [
            {
                "app": inst.get("app_slug", ""),
                "repo_access": inst.get("repository_selection", ""),
                "permissions": len(inst.get("permissions") or {}),
                "installed_at": inst.get("created_at", ""),
                "updated_at": inst.get("updated_at", ""),
            }
            for inst in client.get_all(f"/orgs/{org}/installations")
        ]

    def fine_grained_tokens():
        token = app_token() if app_token else None
        if token is None:
            return None
        app_client = GitHubClient(token, transport=client._transport)
        return [
            {
                "owner": (pat.get("owner") or {}).get("login", "unknown"),
                "token_name": pat.get("token_name") or "(unnamed)",
                "repos": pat.get("repository_selection", ""),
                "permissions": sum(len(v or {}) for v in (pat.get("permissions") or {}).values()),
                "granted": _date(pat.get("access_granted_at"), ""),
                "expires": "EXPIRED" if pat.get("token_expired") else _date(pat.get("token_expires_at"), "never"),
                "last_used": _date(pat.get("token_last_used_at"), "never"),
                "id": pat.get("id"),
            }
            for pat in app_client.get_all(f"/orgs/{org}/personal-access-tokens")
        ]

    pats = _section(fine_grained_tokens)
    if pats["items"] is None:
        pats = {"items": [], "error": None, "skipped": SETUP_HINT.format(org=org)}

    return {
        "schema_version": 1,
        "org": org,
        "org_settings": _section(org_settings),
        "members": _section(members),
        "outside_collaborators": _section(outside_collaborators),
        "deploy_keys": _section(deploy_keys),
        "app_installations": _section(app_installations),
        "fine_grained_tokens": pats,
    }

import json
from urllib.parse import parse_qs, urlparse

import pytest

from keyring_scan import auth, cli
from keyring_scan.client import ApiError, GitHubClient
from keyring_scan.github import scan_org
from keyring_scan.output import to_json, to_text

TOKEN = "ghp_TESTTOKEN_should_never_appear_in_output"


def make_transport(routes):
    """routes: {(path, role_or_None): (status, headers, payload)}"""
    calls = []

    def transport(url, headers):
        calls.append((url, headers))
        parsed = urlparse(url)
        role = parse_qs(parsed.query).get("role", [None])[0]
        page = parse_qs(parsed.query).get("page", ["1"])[0]
        key = (parsed.path, role, page) if (parsed.path, role, page) in routes else (parsed.path, role)
        status, resp_headers, payload = routes.get(key, (404, {}, {"message": "Not Found"}))
        return status, resp_headers, json.dumps(payload).encode()

    transport.calls = calls
    return transport


ORG = "hashwright-lab"
HAPPY = {
    (f"/orgs/{ORG}", None): (200, {}, {"login": ORG, "deploy_keys_enabled_for_repositories": False}),
    (f"/orgs/{ORG}/members", "admin"): (200, {}, [{"login": "alice"}]),
    (f"/orgs/{ORG}/members", None): (200, {}, [{"login": "alice"}, {"login": "bob"}]),
    (f"/orgs/{ORG}/outside_collaborators", None): (200, {}, [{"login": "contractor1"}]),
    (f"/orgs/{ORG}/repos", None): (200, {}, [{"name": "api"}]),
    (f"/repos/{ORG}/api/keys", None): (
        200,
        {},
        [{"title": "ci-deploy", "read_only": False, "added_by": "bob", "created_at": "2026-01-02T00:00:00Z", "last_used": None}],
    ),
    (f"/orgs/{ORG}/installations", None): (
        200,
        {},
        {"total_count": 1, "installations": [{"app_slug": "slack", "repository_selection": "all", "permissions": {"contents": "read", "issues": "write"}, "created_at": "2025-05-01T00:00:00Z", "updated_at": "2026-02-01T00:00:00Z"}]},
    ),
}


def test_full_scan_collects_every_section():
    client = GitHubClient(TOKEN, transport=make_transport(HAPPY))
    result = scan_org(client, ORG)

    assert result["members"]["items"] == [
        {"login": "alice", "role": "admin"},
        {"login": "bob", "role": "member"},
    ]
    assert result["outside_collaborators"]["items"] == [{"login": "contractor1"}]
    key = result["deploy_keys"]["items"][0]
    assert key["repo"] == "api" and key["write_access"] is True and key["added_by"] == "bob"
    assert key["last_used"] == "never/unknown"
    app = result["app_installations"]["items"][0]
    assert app["app"] == "slack" and app["permissions"] == 2
    assert result["org_settings"]["items"][0]["meaning"] == "blocked org-wide (good)"
    assert result["schema_version"] == 1
    assert all(result[s]["error"] is None for s in ("org_settings", "members", "outside_collaborators", "deploy_keys", "app_installations"))


def test_missing_permission_is_explained_and_other_sections_still_run():
    routes = dict(HAPPY)
    routes[(f"/orgs/{ORG}/installations", None)] = (
        403,
        {"X-Accepted-OAuth-Scopes": "admin:org", "X-OAuth-Scopes": "repo, read:org"},
        {"message": "Resource not accessible by personal access token"},
    )
    result = scan_org(GitHubClient(TOKEN, transport=make_transport(routes)), ORG)

    assert result["app_installations"]["items"] == []
    assert "admin:org" in result["app_installations"]["error"]
    assert "gh auth refresh" in result["app_installations"]["error"]
    assert result["members"]["error"] is None  # unaffected


def test_pagination_follows_next_link():
    page2 = f"https://api.github.com/orgs/{ORG}/outside_collaborators?per_page=100&page=2"
    routes = {
        (f"/orgs/{ORG}/outside_collaborators", None, "1"): (200, {"Link": f'<{page2}>; rel="next"'}, [{"login": "a"}]),
        (f"/orgs/{ORG}/outside_collaborators", None, "2"): (200, {}, [{"login": "b"}]),
    }
    items = GitHubClient(TOKEN, transport=make_transport(routes)).get_all(f"/orgs/{ORG}/outside_collaborators")
    assert [i["login"] for i in items] == ["a", "b"]


def test_token_never_appears_in_output():
    result = scan_org(GitHubClient(TOKEN, transport=make_transport(HAPPY)), ORG)
    assert TOKEN not in to_text(result)
    assert TOKEN not in to_json(result)


def test_token_sent_as_bearer_header_only():
    transport = make_transport(HAPPY)
    scan_org(GitHubClient(TOKEN, transport=transport), ORG)
    for url, headers in transport.calls:
        assert TOKEN not in url
        assert headers["Authorization"] == f"Bearer {TOKEN}"


def test_env_token_wins(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "from-env")
    assert auth.get_github_token() == "from-env"


def test_no_token_gives_clear_error(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setattr(auth.shutil, "which", lambda _: None)
    with pytest.raises(auth.TokenError, match="gh auth login"):
        auth.get_github_token()


def test_cli_exit_codes(monkeypatch, capsys):
    monkeypatch.setattr(cli, "get_github_token", lambda: TOKEN)
    monkeypatch.setattr(cli, "GitHubClient", lambda token: GitHubClient(token, transport=make_transport(HAPPY)))
    assert cli.main(["github", "--org", ORG]) == 0
    out = capsys.readouterr().out
    assert "Deploy keys" in out and "ci-deploy" in out
    assert "deploy keys blocked org-wide (good)" in out.splitlines()[1]

    routes = dict(HAPPY)
    routes[(f"/orgs/{ORG}/installations", None)] = (403, {"X-Accepted-OAuth-Scopes": "admin:org"}, {"message": "Forbidden"})
    monkeypatch.setattr(cli, "GitHubClient", lambda token: GitHubClient(token, transport=make_transport(routes)))
    assert cli.main(["github", "--org", ORG, "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["app_installations"]["error"]


def test_api_error_rate_limit_message():
    err = ApiError(403, "API rate limit exceeded for user")
    assert "rate limit" in err.explain().lower()


def test_org_setting_unknown_when_field_hidden():
    routes = dict(HAPPY)
    routes[(f"/orgs/{ORG}", None)] = (200, {}, {"login": ORG})  # non-owners don't get the field
    result = scan_org(GitHubClient(TOKEN, transport=make_transport(routes)), ORG)
    assert result["org_settings"]["items"][0]["meaning"].startswith("unknown")


def test_network_timeout_is_a_section_error_not_a_crash():
    def timeout(url, headers):
        if url.endswith("/repos?per_page=100&type=all"):
            raise TimeoutError("The read operation timed out")
        return make_transport(HAPPY)(url, headers)

    result = scan_org(GitHubClient(TOKEN, transport=timeout), ORG)
    assert "Could not reach api.github.com" in result["deploy_keys"]["error"]
    assert result["members"]["error"] is None

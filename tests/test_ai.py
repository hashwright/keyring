"""OpenAI and Anthropic connectors, tested against fake responses shaped like the documented API."""

import json
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlparse

import pytest

from keyring_scan import anthropic_keys, cli, env, openai_keys
from keyring_scan.anthropic_keys import AnthropicClient
from keyring_scan.http import HttpError, error_message
from keyring_scan.openai_keys import OpenAIClient
from keyring_scan.output import ai_to_text, to_json

OPENAI_KEY = "sk-" + "admin-" + "OPENAI_TEST_KEY_should_never_appear"  # assembled: not key-shaped in source
ANTHROPIC_KEY = "sk-" + "ant-admin01-" + "ANTHROPIC_TEST_KEY_should_never_appear"

DAY = 86400
NOW = datetime(2026, 12, 13, 15, 0, tzinfo=timezone.utc).timestamp()
TODAY = int(NOW // DAY * DAY)


def days_ago(n):
    return TODAY - n * DAY


def iso_day(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeApi:
    """routes: {path: handler(query: dict) -> (status, payload)} or {path: (status, payload)}."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, headers):
        parsed = urlparse(url)
        query = parse_qsl(parsed.query)
        self.calls.append((url, headers, parsed.path, query))
        route = self.routes.get(parsed.path, (404, {"error": {"message": "Not found"}}))
        status, payload = route(dict(query)) if callable(route) else route
        return status, {}, json.dumps(payload).encode()


# ---------- OpenAI ----------

def openai_routes():
    def keys_page(query):
        # Two pages, to prove the `after` cursor is followed.
        if query.get("after") == "key_alex":
            return 200, {
                "object": "list",
                "data": [
                    {
                        "id": "key_bot", "name": "ci-bot", "created_at": days_ago(200), "last_used_at": days_ago(90),
                        "status": "active", "redacted_value": "sk-...zzzz", "owner_project_access": "inactive",
                        "owner": {"type": "service_account", "service_account": {"id": "svc_1", "name": "ci"}},
                    }
                ],
                "has_more": False, "first_id": "key_bot", "last_id": "key_bot",
            }
        return 200, {
            "object": "list",
            "data": [
                {
                    "id": "key_alex", "name": "prod-backend", "created_at": days_ago(120), "last_used_at": days_ago(2),
                    "status": "active", "redacted_value": "sk-...abcd", "owner_project_access": "active",
                    "spend_limit": {"currency": "USD", "enforcement": {"status": "enforcing"}, "interval": "month",
                                    "threshold_amount": 50000},
                    "owner": {"type": "user", "user": {"id": "user_a", "email": "alex@example.com", "name": "Alex"}},
                }
            ],
            "has_more": True, "first_id": "key_alex", "last_id": "key_alex",
        }

    def costs(query):
        if query.get("page") == "p2":
            return 200, {
                "object": "page", "has_more": False, "next_page": None,
                "data": [
                    {"object": "bucket", "start_time": days_ago(1), "end_time": days_ago(0), "results": [
                        {"object": "organization.costs.result", "amount": {"value": 412.0, "currency": "usd"}, "api_key_id": "key_alex"},
                        {"object": "organization.costs.result", "amount": {"value": 3.5, "currency": "usd"}, "api_key_id": None},
                    ]},
                ],
            }
        return 200, {
            "object": "page", "has_more": True, "next_page": "p2",
            "data": [
                # Outside the 7-day window, inside 30 days.
                {"object": "bucket", "start_time": days_ago(20), "end_time": days_ago(19), "results": [
                    {"object": "organization.costs.result", "amount": {"value": 100.0, "currency": "usd"}, "api_key_id": "key_alex"},
                ]},
            ],
        }

    return {
        "/v1/organization/projects": (200, {
            "object": "list", "data": [{"id": "proj_1", "name": "Backend", "object": "organization.project"}],
            "has_more": False, "first_id": "proj_1", "last_id": "proj_1",
        }),
        "/v1/organization/projects/proj_1/api_keys": keys_page,
        "/v1/organization/costs": costs,
    }


def test_openai_keys_owners_and_spend():
    api = FakeApi(openai_routes())
    result = openai_keys.scan(OpenAIClient(OPENAI_KEY, transport=api), NOW)

    assert result["schema_version"] == 1 and result["provider"] == "openai"
    alex, bot = result["keys"]["items"]
    assert alex["owner"] == "alex@example.com" and alex["no_owner"] is False
    assert alex["spend_7d_usd"] == 412.0 and alex["spend_30d_usd"] == 512.0
    assert alex["unused_30d"] is False
    assert bot["owner"] == "service account: ci" and bot["no_owner"] is True
    assert bot["unused_30d"] is True and bot["spend_30d_usd"] == 0.0
    assert alex["spend_cap"] == "$500/month" and bot["spend_cap"] == "none"
    assert alex["expires"] == "never" and bot["owner_lost_access"] is True
    assert result["spend"]["not_tied_to_listed_key_30d_usd"] == 3.5
    assert result["summary"] == (
        "OpenAI: 2 keys, 1 whose owner lost project access, 1 with no human owner, 1 unused for 30+ days, "
        "2 never expire, 1 with no spend cap, top spend $58.86/day on 'prod-backend' (last 7 days), $3.50 in 30 days not tied to a listed key."
    )


def test_openai_costs_request_matches_docs():
    api = FakeApi(openai_routes())
    openai_keys.scan(OpenAIClient(OPENAI_KEY, transport=api), NOW)
    cost_calls = [q for _, _, path, q in api.calls if path == "/v1/organization/costs"]
    first = dict(cost_calls[0])
    assert first["group_by"] == "api_key_id" and first["bucket_width"] == "1d"
    assert int(first["start_time"]) == days_ago(29)
    assert dict(cost_calls[1])["page"] == "p2"


def test_openai_key_never_leaves_the_auth_header():
    api = FakeApi(openai_routes())
    result = openai_keys.scan(OpenAIClient(OPENAI_KEY, transport=api), NOW)
    for url, headers, _, _ in api.calls:
        assert OPENAI_KEY not in url
        assert headers["Authorization"] == f"Bearer {OPENAI_KEY}"
    assert OPENAI_KEY not in ai_to_text(result) and OPENAI_KEY not in to_json(result)
    assert "redacted_value" not in to_json(result)


def test_openai_spend_failure_keeps_key_list():
    routes = openai_routes()
    routes["/v1/organization/costs"] = (403, {"error": {"message": "Missing scopes: api.usage.read"}})
    result = openai_keys.scan(OpenAIClient(OPENAI_KEY, transport=FakeApi(routes)), NOW)
    assert len(result["keys"]["items"]) == 2
    assert result["keys"]["items"][0]["spend_7d_usd"] is None
    assert "admin key" in result["spend"]["error"]
    assert "spend unavailable" in result["summary"]
    assert "n/a" in ai_to_text(result)


def test_openai_bad_key_is_explained_without_echoing_it():
    leaked = {"error": {"message": f"Incorrect API key provided: {OPENAI_KEY[:20]}****ear."}}
    routes = {path: (401, leaked) for path in openai_routes()}
    result = openai_keys.scan(OpenAIClient(OPENAI_KEY, transport=FakeApi(routes)), NOW)
    assert "rejected OPENAI_ADMIN_KEY" in result["keys"]["error"]
    assert OPENAI_KEY[:20] not in to_json(result)


# ---------- Anthropic ----------

def anthropic_routes():
    def keys_page(query):
        if query.get("after_id") == "apikey_alex":
            return 200, {"data": [
                {"type": "api_key", "id": "apikey_old", "name": "test", "created_at": "2026-06-01T10:00:00.123456Z",
                 "created_by": None, "status": "active", "partial_key_hint": "sk-ant-api03-R2D...igAA",
                 "scope": {"type": "organization"}},
                {"type": "api_key", "id": "apikey_gone", "name": "retired", "created_at": "2026-01-01T00:00:00Z",
                 "created_by": {"id": "user_alex", "type": "user"}, "status": "archived",
                 "scope": {"type": "workspace", "workspace_id": "wrkspc_1"}},
            ], "has_more": False, "first_id": "apikey_old", "last_id": "apikey_gone"}
        return 200, {"data": [
            {"type": "api_key", "id": "apikey_alex", "name": "prod", "created_at": "2026-09-01T00:00:00Z",
             "created_by": {"id": "user_alex", "type": "user"}, "status": "active",
             "principal": {"type": "user_actor", "user_id": "user_alex"}, "expires_at": "2027-09-01T00:00:00Z",
             "scope": {"type": "workspace", "workspace_id": "wrkspc_1"}},
            {"type": "api_key", "id": "apikey_ghost", "name": "batch-jobs", "created_at": "2026-02-01T00:00:00Z",
             "created_by": {"id": "user_gone", "type": "user"}, "status": "active", "principal": None,
             "scope": {"type": "workspace", "workspace_id": "wrkspc_1"}},
        ], "has_more": True, "first_id": "apikey_alex", "last_id": "apikey_alex"}

    def cost(query):
        rows = [
            {"starting_at": iso_day(days_ago(3)), "ending_at": iso_day(days_ago(2)),
             "group": {"api_key_id": "apikey_alex"}, "cost": {"currency": "USD", "amount": "41280.000000", "list_amount": "41280.000000", "requests": 10}},
            {"starting_at": iso_day(days_ago(15)), "ending_at": iso_day(days_ago(14)),
             "group": {"api_key_id": "apikey_alex"}, "cost": {"currency": "USD", "amount": "1000.000000", "list_amount": "1000.000000", "requests": 2}},
            {"starting_at": iso_day(days_ago(1)), "ending_at": iso_day(days_ago(0)),
             "group": {"api_key_id": None}, "cost": {"currency": "USD", "amount": "250.000000", "list_amount": "250.000000", "requests": 1}},
        ]
        return 200, {"data": rows, "has_more": False, "next_page": None, "data_refreshed_at": iso_day(NOW)}

    return {
        "/v1/organizations/api_keys": keys_page,
        "/v1/organizations/users": (200, {"data": [
            {"type": "user", "id": "user_alex", "email": "alex@example.com", "name": "Alex", "role": "developer"},
        ], "has_more": False, "first_id": "user_alex", "last_id": "user_alex"}),
        "/v1/organizations/analytics/cost": cost,
    }


def test_anthropic_keys_creators_and_spend():
    api = FakeApi(anthropic_routes())
    result = anthropic_keys.scan(AnthropicClient(ANTHROPIC_KEY, transport=api), NOW)

    prod, ghost, old, gone = result["keys"]["items"]
    assert prod["key_type"] == "personal" and prod["acts_as"] == "alex@example.com" and prod["survives_leavers"] is False
    assert prod["expires"] == "2027-09-01" and prod["creator_left"] is False
    assert ghost["key_type"] == "legacy" and ghost["acts_as"] == "no one" and ghost["creator_left"] is True
    assert ghost["owner"] == "user_gone"  # not in the user list any more
    assert old["key_type"] == "legacy" and old["creator_left"] is False  # creator unknown: not claimed
    assert prod["owner"] == "alex@example.com" and prod["workspace"] == "wrkspc_1"
    assert prod["spend_7d_usd"] == 412.8 and prod["spend_30d_usd"] == 422.8
    assert prod["last_spend"] == "2026-12-10" and prod["unused_30d"] is False
    assert old["owner"] == "unknown" and old["no_owner"] is True
    assert old["unused_30d"] is True and old["last_spend"] == "none in 30d"
    assert old["workspace"] == "(organization)"
    assert gone["status"] == "archived"
    assert result["spend"]["not_tied_to_listed_key_30d_usd"] == 2.5
    assert result["summary"] == (
        "Anthropic: 4 keys (3 active), 1 created by someone who has left, 2 legacy (outlive every leaver), "
        "2 unused for 30+ days, 2 never expire, "
        "top spend $58.97/day on 'prod' (last 7 days), $2.50 in 30 days not tied to a listed key."
    )


def test_anthropic_cost_request_matches_docs():
    api = FakeApi(anthropic_routes())
    anthropic_keys.scan(AnthropicClient(ANTHROPIC_KEY, transport=api), NOW)
    (url, headers, _, query), = [c for c in api.calls if c[2] == "/v1/organizations/analytics/cost"]
    q = dict(query)
    assert q["group_by[]"] == "api_key_id" and q["time_bucket_width"] == "1d"
    assert q["starting_at"] == iso_day(days_ago(29)) and "ending_at" in q
    assert headers["anthropic-beta"] == "analytics-usage-cost-2026-08-24"
    assert headers["x-api-key"] == ANTHROPIC_KEY and ANTHROPIC_KEY not in url
    # The beta header is only sent where it is needed.
    keys_call = next(c for c in api.calls if c[2] == "/v1/organizations/api_keys")
    assert "anthropic-beta" not in keys_call[1]


def test_anthropic_users_failure_falls_back_to_ids():
    routes = anthropic_routes()
    routes["/v1/organizations/users"] = (403, {"type": "error", "error": {"type": "permission_error", "message": "nope"}})
    result = anthropic_keys.scan(AnthropicClient(ANTHROPIC_KEY, transport=FakeApi(routes)), NOW)
    assert result["keys"]["items"][0]["owner"] == "user_alex"
    assert result["keys"]["error"] is None


def test_anthropic_spend_failure_keeps_key_list():
    routes = anthropic_routes()
    routes["/v1/organizations/analytics/cost"] = (400, {"type": "error", "error": {"type": "invalid_request_error", "message": "bad range"}})
    result = anthropic_keys.scan(AnthropicClient(ANTHROPIC_KEY, transport=FakeApi(routes)), NOW)
    assert len(result["keys"]["items"]) == 4
    assert result["keys"]["items"][0]["unused_30d"] is None
    assert result["spend"]["error"] == "HTTP 400: bad range"
    text = ai_to_text(result)
    assert "Could not read spend" in text and ANTHROPIC_KEY not in text


# ---------- shared pieces ----------

def test_network_failure_is_explained():
    def offline(url, headers):
        raise OSError("getaddrinfo failed")

    result = anthropic_keys.scan(AnthropicClient(ANTHROPIC_KEY, transport=offline), NOW)
    assert "Could not reach api.anthropic.com" in result["keys"]["error"]


def test_error_message_scrubs_key_shaped_text():
    body = json.dumps({"error": {"message": "Incorrect API key provided: sk-proj-abc123XYZ****wxyz."}}).encode()
    assert "sk-proj" not in error_message(body)


def test_dotenv_loading(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text('# comment\nOPENAI_ADMIN_KEY="from-file"\nexport OTHER=x\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_ADMIN_KEY", raising=False)
    monkeypatch.delenv("OTHER", raising=False)
    assert env.get_admin_key("OPENAI_ADMIN_KEY", "https://x") == "from-file"
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "from-env")  # the real environment wins
    assert env.get_admin_key("OPENAI_ADMIN_KEY", "https://x") == "from-env"


def test_missing_key_gives_clear_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANTHROPIC_ADMIN_KEY", raising=False)
    assert cli.main(["anthropic"]) == 2
    err = capsys.readouterr().err
    assert "ANTHROPIC_ADMIN_KEY" in err and ".env" in err


@pytest.mark.parametrize("provider,module,cls,routes,key", [
    ("openai", openai_keys, "OpenAIClient", openai_routes, OPENAI_KEY),
    ("anthropic", anthropic_keys, "AnthropicClient", anthropic_routes, ANTHROPIC_KEY),
])
def test_cli_end_to_end(provider, module, cls, routes, key, monkeypatch, capsys):
    monkeypatch.setenv(module.ENV_VAR, key)
    real = getattr(module, cls)
    monkeypatch.setattr(module, cls, lambda k: real(k, transport=FakeApi(routes())))
    assert cli.main([provider]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[1].startswith(("OpenAI:", "Anthropic:"))
    assert "SPEND 7D" in out and key not in out

    assert cli.main([provider, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1 and data["keys"]["items"]


def test_http_error_carries_status():
    assert HttpError(418, "teapot").status == 418

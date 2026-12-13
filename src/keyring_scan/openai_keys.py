"""OpenAI: every project API key, who owns it, when it was last used, and what it cost.

Endpoints (Administration API, checked against developers.openai.com on 2026-12-13):
  GET /v1/organization/projects                       cursor: after / has_more / last_id
  GET /v1/organization/projects/{id}/api_keys         same cursor
  GET /v1/organization/costs?group_by=api_key_id      cursor: page / next_page; amount.value in dollars
"""

from __future__ import annotations

from typing import Any

from .client import Transport, urllib_transport
from .http import USER_AGENT, HttpError, build_url, get_json
from .spend import DAY, SCHEMA_VERSION, date_of, iso, summary_line, windows

API_ROOT = "https://api.openai.com/v1"
ENV_VAR = "OPENAI_ADMIN_KEY"
CREATE_URL = "https://platform.openai.com/settings/organization/admin-keys"
MAX_PAGES = 1000


class OpenAIClient:
    def __init__(self, key: str, transport: Transport | None = None):
        self._key = key
        self._transport = transport or urllib_transport

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._key}", "Accept": "application/json", "User-Agent": USER_AGENT}

    def get(self, path: str, params: list[tuple[str, str]] | None = None) -> Any:
        return get_json(self._transport, build_url(API_ROOT, path, params), self._headers())

    def list_all(self, path: str) -> list[dict]:
        """List endpoints that page with `after` and report has_more/last_id."""
        items: list[dict] = []
        after = None
        for _ in range(MAX_PAGES):
            params = [("limit", "100")] + ([("after", after)] if after else [])
            page = self.get(path, params)
            data = page.get("data") or []
            items.extend(data)
            after = page.get("last_id") or (data[-1].get("id") if data else None)
            if not page.get("has_more") or not after:
                break
        return items

    def buckets(self, path: str, params: list[tuple[str, str]]) -> list[dict]:
        """Usage/cost endpoints that page with `page` and report next_page."""
        out: list[dict] = []
        token = None
        for _ in range(MAX_PAGES):
            page = self.get(path, params + ([("page", token)] if token else []))
            out.extend(page.get("data") or [])
            token = page.get("next_page")
            if not page.get("has_more") or not token:
                break
        return out


def explain(err: HttpError) -> str:
    if err.status == 0:
        return f"Could not reach api.openai.com ({err.message}). Check your internet connection."
    if err.status == 401:
        return (
            f"OpenAI rejected {ENV_VAR} (wrong, revoked, or not an admin key). "
            f"Create an organization admin key at {CREATE_URL}."
        )
    if err.status == 403:
        return (
            f"HTTP 403: {err.message}. This needs an organization admin key (sk-admin-...), "
            "not a project key, created by an organization owner."
        )
    if err.status == 429:
        return f"HTTP 429: {err.message}. OpenAI rate limit reached. Wait a minute and run the scan again."
    return f"HTTP {err.status}: {err.message}"


def _owner(key: dict) -> tuple[str, bool]:
    owner = key.get("owner") or {}
    if owner.get("type") == "user" and owner.get("user"):
        user = owner["user"]
        return user.get("email") or user.get("name") or user.get("id") or "unknown user", True
    if owner.get("type") == "service_account":
        sa = owner.get("service_account") or {}
        return f"service account: {sa.get('name') or sa.get('id') or '?'}", False
    return "unknown", False


def scan(client: OpenAIClient, now: float) -> dict[str, Any]:
    start30, start7 = windows(now)
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "provider": "openai",
        "generated_at": iso(now),
        "summary": "",
        "keys": {"items": [], "error": None},
        "spend": {"error": None, "window_start": iso(start30), "not_tied_to_listed_key_30d_usd": 0.0},
    }

    try:
        for project in client.list_all("/organization/projects"):
            for key in client.list_all(f"/organization/projects/{project['id']}/api_keys"):
                owner, human = _owner(key)
                created = key.get("created_at")
                last = key.get("last_used_at")
                limit = key.get("spend_limit") or {}
                enforced = (limit.get("enforcement") or {}).get("status") == "enforcing"
                cap = f"${limit.get('threshold_amount', 0) / 100:,.0f}/{limit.get('interval', 'month')}" if enforced else "none"
                result["keys"]["items"].append(
                    {
                        "project": project.get("name") or project["id"],
                        "project_id": project["id"],
                        "id": key.get("id", ""),
                        "name": key.get("name") or "(unnamed)",
                        "owner": owner,
                        "no_owner": not human,
                        "key_type": "personal" if human else "service account",
                        # OpenAI: "Whether the API key's owner currently has effective access to the project."
                        "owner_lost_access": key.get("owner_project_access") == "inactive",
                        "expires": date_of(key.get("expires_at")) if key.get("expires_at") else "never",
                        "spend_cap": cap,
                        "created": date_of(created),
                        "last_used": date_of(last) if last else "never",
                        "status": key.get("status") or "active",
                        # Unused = no use in 30 days, and not brand new.
                        "unused_30d": (last or created or now) < now - 30 * DAY,
                        "spend_7d_usd": None,
                        "spend_30d_usd": None,
                    }
                )
    except HttpError as err:
        result["keys"]["error"] = explain(err)

    totals: dict[str | None, list[float]] = {}
    try:
        params = [
            ("start_time", str(start30)),
            ("bucket_width", "1d"),
            ("group_by", "api_key_id"),
            ("limit", "31"),
        ]
        for bucket in client.buckets("/organization/costs", params):
            started = int(bucket.get("start_time") or 0)
            for row in bucket.get("results") or []:
                value = float((row.get("amount") or {}).get("value") or 0)
                week_month = totals.setdefault(row.get("api_key_id"), [0.0, 0.0])
                week_month[1] += value
                if started >= start7:
                    week_month[0] += value
    except HttpError as err:
        result["spend"]["error"] = explain(err)

    if not result["spend"]["error"]:
        for item in result["keys"]["items"]:
            week, month = totals.pop(item["id"], [0.0, 0.0])
            item["spend_7d_usd"], item["spend_30d_usd"] = round(week, 4), round(month, 4)
        result["spend"]["not_tied_to_listed_key_30d_usd"] = round(sum(m for _, m in totals.values()), 4)

    result["summary"] = summary_line("OpenAI", result)
    return result

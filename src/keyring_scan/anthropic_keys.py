"""Anthropic: every API key, who created it, and what it cost.

Anthropic does not report a "last used" date for keys, so the last day a key
had spend stands in for it.

Endpoints (Admin API, checked against platform.claude.com on 2026-12-13):
  GET /v1/organizations/api_keys          cursor: after_id / has_more / last_id
  GET /v1/organizations/users             same cursor (maps created_by.id to an email)
  GET /v1/organizations/analytics/cost    beta header analytics-usage-cost-2026-08-24;
      group_by[]=api_key_id; cost.amount is a decimal string in cents; cursor: page / next_page
  (The older /cost_report cannot group by key, so it is not used.)
"""

from __future__ import annotations

from typing import Any

import json

from .client import Transport, urllib_transport
from .http import USER_AGENT, HttpError, build_url, error_message, get_json, urllib_request
from .spend import DAY, SCHEMA_VERSION, date_of, iso, parse_iso, summary_line, windows

API_ROOT = "https://api.anthropic.com/v1"
API_VERSION = "2023-06-01"
ANALYTICS_BETA = "analytics-usage-cost-2026-08-24"
ENV_VAR = "ANTHROPIC_ADMIN_KEY"
CREATE_URL = "https://console.anthropic.com/settings/admin-keys"
MAX_PAGES = 1000


def urllib_post(url: str, headers: dict, body: bytes) -> "tuple[int, dict, bytes]":
    return urllib_request("POST", url, headers, body)


class AnthropicClient:
    def __init__(self, key: str, transport: Transport | None = None, poster=None):
        self._key = key
        self._transport = transport or urllib_transport
        self._poster = poster or urllib_post

    def post(self, path: str, payload: dict) -> Any:
        headers = {**self._headers(), "Content-Type": "application/json"}
        try:
            status, _h, body = self._poster(build_url(API_ROOT, path), headers, json.dumps(payload).encode())
        except OSError as err:
            raise HttpError(0, f"network error: {getattr(err, 'reason', err)}") from None
        if status >= 400:
            raise HttpError(status, error_message(body))
        return json.loads(body or b"{}")

    def _headers(self, beta: str | None = None) -> dict:
        headers = {
            "x-api-key": self._key,
            "anthropic-version": API_VERSION,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if beta:
            headers["anthropic-beta"] = beta
        return headers

    def get(self, path: str, params: list[tuple[str, str]] | None = None, beta: str | None = None) -> Any:
        return get_json(self._transport, build_url(API_ROOT, path, params), self._headers(beta))

    def list_all(self, path: str) -> list[dict]:
        items: list[dict] = []
        after = None
        for _ in range(MAX_PAGES):
            page = self.get(path, [("limit", "1000")] + ([("after_id", after)] if after else []))
            data = page.get("data") or []
            items.extend(data)
            after = page.get("last_id") or (data[-1].get("id") if data else None)
            if not page.get("has_more") or not after:
                break
        return items

    def cost_rows(self, params: list[tuple[str, str]]) -> list[dict]:
        rows: list[dict] = []
        token = None
        for _ in range(MAX_PAGES):
            page = self.get(
                "/organizations/analytics/cost",
                params + ([("page", token)] if token else []),
                beta=ANALYTICS_BETA,
            )
            rows.extend(page.get("data") or [])
            token = page.get("next_page")
            if not page.get("has_more") or not token:
                break
        return rows


def explain(err: HttpError) -> str:
    if err.status == 0:
        return f"Could not reach api.anthropic.com ({err.message}). Check your internet connection."
    if err.status == 401:
        return (
            f"Anthropic rejected {ENV_VAR} (wrong or revoked). It must be an Admin key "
            f"(sk-ant-admin...), created at {CREATE_URL}."
        )
    if err.status == 403:
        return (
            f"HTTP 403: {err.message}. This needs an organization Admin key; "
            "only organization admins can create one."
        )
    if err.status == 429:
        return f"HTTP 429: {err.message}. Anthropic rate limit reached. Wait a minute and run the scan again."
    return f"HTTP {err.status}: {err.message}"


def scan(client: AnthropicClient, now: float) -> dict[str, Any]:
    start30, start7 = windows(now)
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "provider": "anthropic",
        "generated_at": iso(now),
        "summary": "",
        "keys": {"items": [], "error": None},
        "spend": {"error": None, "window_start": iso(start30), "not_tied_to_listed_key_30d_usd": 0.0},
    }

    keys: list[dict] = []
    try:
        keys = client.list_all("/organizations/api_keys")
    except HttpError as err:
        result["keys"]["error"] = explain(err)

    emails: dict[str, str] = {}
    users_ok = False
    if keys:
        try:
            emails = {u["id"]: u.get("email") or u.get("name") or u["id"] for u in client.list_all("/organizations/users")}
            users_ok = True
        except HttpError:
            pass  # Owners fall back to user ids; the key list is still useful.

    # api_key_id -> [7-day cents, 30-day cents, last day with spend (unix)]
    totals: dict[str | None, list[float]] = {}
    try:
        params = [
            ("starting_at", iso(start30)),
            ("ending_at", iso(now)),
            ("time_bucket_width", "1d"),
            ("group_by[]", "api_key_id"),
            ("limit", "1000"),
        ]
        for row in client.cost_rows(params):
            cents = float((row.get("cost") or {}).get("amount") or 0)
            started = parse_iso(row.get("starting_at")) or 0
            entry = totals.setdefault((row.get("group") or {}).get("api_key_id"), [0.0, 0.0, 0.0])
            entry[1] += cents
            if started >= start7:
                entry[0] += cents
            if cents > 0:
                entry[2] = max(entry[2], started)
    except HttpError as err:
        result["spend"]["error"] = explain(err)

    spend_ok = not result["spend"]["error"]
    for key in keys:
        creator = key.get("created_by") or {}
        if creator.get("type") == "user":
            owner, human = emails.get(creator.get("id", ""), creator.get("id") or "unknown user"), True
        elif creator.get("type") == "service_account":
            owner, human = f"service account: {creator.get('id', '?')}", False
        else:
            owner, human = "unknown", False
        scope = key.get("scope") or {}
        created = parse_iso(key.get("created_at"))
        # Key type, from `principal` (docs: "The principal the API key acts as ..., or null if the
        # API key is not bound to a principal"). Personal keys stop when their user leaves; service
        # account keys when the account is archived; legacy workspace keys "act as no one" and
        # keep working after the people who set them up have left.
        principal = key.get("principal") or {}
        if principal.get("type") == "user_actor":
            key_type, acts_as = "personal", emails.get(principal.get("user_id", ""), principal.get("user_id") or "unknown user")
        elif principal.get("type") == "service_account_actor":
            key_type, acts_as = "service account", f"service account: {principal.get('service_account_id', '?')}"
        else:
            key_type, acts_as = "legacy", "no one"
        creator_id = creator.get("id") if creator.get("type") == "user" else None
        expires = parse_iso(key.get("expires_at"))
        week, month, last = totals.pop(key.get("id"), [0.0, 0.0, 0.0]) if spend_ok else (None, None, None)
        result["keys"]["items"].append(
            {
                "workspace": scope.get("workspace_id") or "(organization)",
                "id": key.get("id", ""),
                "name": key.get("name") or "(unnamed)",
                "owner": owner,
                "no_owner": not human,
                "key_type": key_type,
                "acts_as": acts_as,
                "survives_leavers": key_type != "personal",
                # Only knowable when the user list was readable.
                "creator_left": (creator_id is not None and creator_id not in emails) if users_ok else None,
                "expires": date_of(expires) if expires else "never",
                "created": date_of(created),
                "status": key.get("status") or "active",
                "last_spend": (date_of(last) if last else "none in 30d") if spend_ok else "n/a",
                "unused_30d": (month == 0 and (created or now) < now - 30 * DAY) if spend_ok else None,
                "spend_7d_usd": round(week / 100, 4) if spend_ok else None,
                "spend_30d_usd": round(month / 100, 4) if spend_ok else None,
            }
        )

    if spend_ok:
        result["spend"]["not_tied_to_listed_key_30d_usd"] = round(sum(v[1] for v in totals.values()) / 100, 4)

    result["summary"] = summary_line("Anthropic", result)
    return result

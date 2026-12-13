"""A tiny GitHub REST client built on the standard library (no dependencies)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

API_ROOT = "https://api.github.com"
API_VERSION = "2026-03-10"
USER_AGENT = "keyring-scan"

_NEXT_LINK = re.compile(r'<([^>]+)>;\s*rel="next"')


class ApiError(Exception):
    """A GitHub API call failed. Carries what is needed to explain why."""

    def __init__(self, status: int, message: str, needed_scopes: str = "", token_scopes: str = ""):
        super().__init__(message)
        self.status = status
        self.message = message
        self.needed_scopes = needed_scopes
        self.token_scopes = token_scopes

    def explain(self) -> str:
        """A plain-language explanation for the person running the scan."""
        if self.status == 0:
            return f"Could not reach api.github.com ({self.message}). Check your internet connection and run the scan again."
        if self.status in (401,):
            return "GitHub rejected the token (expired or revoked). Log in again with `gh auth login`."
        message = self.message.rstrip(".")
        if self.status == 403 and "rate limit" in message.lower():
            return f"HTTP 403: {message}. GitHub rate limit reached. Wait a few minutes and run the scan again."
        if self.status in (403, 404):
            hint = "You need to be an owner/admin of the org, and your token needs the right scope."
            if self.needed_scopes:
                hint += f" GitHub accepts any of: {self.needed_scopes}."
                if "admin:org" in self.needed_scopes and "admin:org" not in self.token_scopes:
                    hint += " Add it with: gh auth refresh -h github.com -s admin:org"
            return f"HTTP {self.status}: {message}. {hint}"
        return f"HTTP {self.status}: {message}"


# A transport takes (url, headers) and returns (status, headers, body_bytes).
Transport = Callable[[str, dict], "tuple[int, dict, bytes]"]


def urllib_transport(url: str, headers: dict) -> "tuple[int, dict, bytes]":
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers or {}), err.read() or b""


class GitHubClient:
    def __init__(self, token: str, transport: Transport | None = None):
        self._token = token
        self._transport = transport or urllib_transport

    def _call(self, url: str) -> "tuple[int, dict, bytes]":
        try:
            return self._transport(url, self._headers())
        except OSError as err:  # DNS failure, refused connection, timeout
            raise ApiError(0, f"network error: {getattr(err, 'reason', err)}") from None

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }

    def get_one(self, path: str) -> dict:
        """GET a single object, e.g. the organization itself."""
        status, headers, body = self._call(f"{API_ROOT}{path}")
        headers = {k.lower(): v for k, v in headers.items()}
        if status >= 400:
            raise ApiError(
                status,
                _error_message(body),
                needed_scopes=headers.get("x-accepted-oauth-scopes", ""),
                token_scopes=headers.get("x-oauth-scopes", ""),
            )
        data = json.loads(body or b"{}")
        return data if isinstance(data, dict) else {}

    def get_all(self, path: str, params: dict | None = None) -> list[Any]:
        """GET every page of a list endpoint and return all items."""
        query = {"per_page": "100", **(params or {})}
        url = f"{API_ROOT}{path}?{urllib.parse.urlencode(query)}"
        items: list[Any] = []
        while url:
            status, headers, body = self._call(url)
            headers = {k.lower(): v for k, v in headers.items()}
            if status >= 400:
                raise ApiError(
                    status,
                    _error_message(body),
                    needed_scopes=headers.get("x-accepted-oauth-scopes", ""),
                    token_scopes=headers.get("x-oauth-scopes", ""),
                )
            data = json.loads(body or b"[]")
            # Some list endpoints wrap results, e.g. {"installations": [...]}.
            if isinstance(data, dict):
                data = next((v for v in data.values() if isinstance(v, list)), [])
            items.extend(data)
            match = _NEXT_LINK.search(headers.get("link", ""))
            url = match.group(1) if match else ""
        return items


def _error_message(body: bytes) -> str:
    try:
        return json.loads(body).get("message", "") or "request failed"
    except (ValueError, AttributeError):
        return "request failed"

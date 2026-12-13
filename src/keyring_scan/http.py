"""Shared HTTP helpers for the AI-provider connectors (standard library only)."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from .client import Transport

USER_AGENT = "keyring-scan"

# Provider error messages sometimes echo part of a key ("Incorrect API key provided: sk-admin-...").
# Strip anything key-shaped before it can reach the screen.
_KEY_SHAPED = re.compile(r"sk-[A-Za-z0-9_\-\*\.]{4,}")


class HttpError(Exception):
    """An API call failed. status 0 means the request never reached the server."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def scrub(text: str) -> str:
    return _KEY_SHAPED.sub("[redacted key]", text)


def error_message(body: bytes) -> str:
    """Pull the human message out of OpenAI-, Anthropic- or GitHub-style error bodies."""
    try:
        data = json.loads(body)
    except ValueError:
        return "request failed"
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict) and err.get("message"):
            return scrub(str(err["message"]))
        if isinstance(err, str) and err:
            return scrub(err)
        if data.get("message"):
            return scrub(str(data["message"]))
    return "request failed"


def urllib_request(method: str, url: str, headers: dict, body: bytes | None = None) -> "tuple[int, dict, bytes]":
    """One HTTP request of any method; HTTP errors come back as a status, not an exception."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers or {}), err.read() or b""


def build_url(root: str, path: str, params: list[tuple[str, str]] | None = None) -> str:
    query = urllib.parse.urlencode(params or [])
    return f"{root}{path}" + (f"?{query}" if query else "")


def get_json(transport: Transport, url: str, headers: dict) -> Any:
    try:
        status, _headers, body = transport(url, headers)
    except OSError as err:  # DNS failure, refused connection, timeout
        raise HttpError(0, f"network error: {getattr(err, 'reason', err)}") from None
    if status >= 400:
        raise HttpError(status, error_message(body))
    try:
        return json.loads(body or b"{}")
    except ValueError:
        raise HttpError(status, "the response was not JSON") from None

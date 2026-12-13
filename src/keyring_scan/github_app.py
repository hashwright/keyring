"""GitHub App access: the only way GitHub allows listing fine-grained personal access tokens.

GitHub docs (checked 2026-12-13): the /orgs/{org}/personal-access-tokens endpoints
"can only be called by GitHub Apps, and cannot be called with personal access
tokens or OAuth apps." So each org creates its OWN read-only app (from a manifest,
in one click), keyring-scan keeps the app's private key on this machine only, and
mints a 1-hour installation token per scan.

No dependencies: RS256 is done with the standard library (PKCS#1 v1.5 padding and
modular exponentiation). It is not constant-time, which is acceptable for a local
CLI signing one short-lived JWT per run with a key it already holds.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Callable

from .client import API_ROOT, API_VERSION
from .env import load_dotenv
from .http import USER_AGENT, error_message, urllib_request

ENV_CLIENT_ID = "KEYRING_GITHUB_APP_CLIENT_ID"
ENV_KEY_FILE = "KEYRING_GITHUB_APP_KEY_FILE"
PERMISSIONS = {
    "organization_personal_access_tokens": "read",
    "organization_personal_access_token_requests": "read",
}

Request = Callable[[str, str, dict, "bytes | None"], "tuple[int, dict, bytes]"]


class AppError(Exception):
    """The GitHub App could not be used. The message says how to fix it."""


# ---------- RS256 with the standard library ----------

def _der(buf: bytes, i: int) -> tuple[int, bytes, int]:
    tag = buf[i]
    length = buf[i + 1]
    i += 2
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(buf[i:i + size], "big")
        i += size
    return tag, buf[i:i + length], i + length


def load_rsa_private_key(pem: str) -> tuple[int, int]:
    """Return (n, d) from a PKCS#1 ("RSA PRIVATE KEY") or PKCS#8 ("PRIVATE KEY") PEM."""
    try:
        body = "".join(line for line in pem.strip().splitlines() if not line.startswith("-----"))
        der = base64.b64decode(body)
        tag, seq, _ = _der(der, 0)
        if tag != 0x30:
            raise ValueError
        first_tag, _v, nxt = _der(seq, 0)
        second_tag, _alg, after = _der(seq, nxt)
        if first_tag == 0x02 and second_tag == 0x30:  # PKCS#8: unwrap the inner PKCS#1 key
            _t, inner, _ = _der(seq, after)
            _t, seq, _ = _der(inner, 0)
        ints, i = [], 0
        while i < len(seq) and len(ints) < 4:
            t, value, i = _der(seq, i)
            if t != 0x02:
                raise ValueError
            ints.append(int.from_bytes(value, "big"))
        _version, n, _e, d = ints
        return n, d
    except (ValueError, IndexError, TypeError):
        raise AppError("The GitHub App private key could not be read. It should be the .pem file GitHub gave you.") from None


_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def sign_rs256(message: bytes, n: int, d: int) -> bytes:
    size = (n.bit_length() + 7) // 8
    digest = _SHA256_PREFIX + hashlib.sha256(message).digest()
    padded = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return pow(int.from_bytes(padded, "big"), d, n).to_bytes(size, "big")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(client_id: str, pem: str, now: float) -> str:
    """A GitHub App JWT: iat 60s in the past (clock drift), exp 9 minutes ahead (max 10)."""
    n, d = load_rsa_private_key(pem)
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"iat": int(now) - 60, "exp": int(now) + 540, "iss": client_id}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode()
    return f"{header}.{payload}.{_b64url(sign_rs256(signing_input, n, d))}"


# ---------- where the app's credentials live ----------

def config_dir() -> Path:
    return Path(os.environ.get("KEYRING_SCAN_HOME") or Path.home() / ".keyring-scan")


def config_path(org: str) -> Path:
    return config_dir() / f"github-app-{org.lower()}.json"


def load_credentials(org: str) -> dict | None:
    """From KEYRING_GITHUB_APP_CLIENT_ID + KEYRING_GITHUB_APP_KEY_FILE, or the file `setup` saved."""
    load_dotenv()
    client_id = os.environ.get(ENV_CLIENT_ID, "").strip()
    key_file = os.environ.get(ENV_KEY_FILE, "").strip()
    if client_id and key_file:
        try:
            return {"client_id": client_id, "pem": Path(key_file).read_text(encoding="utf-8")}
        except OSError as err:
            raise AppError(f"Could not read {ENV_KEY_FILE} ({key_file}): {err.strerror}") from None
    path = config_path(org)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"client_id": data["client_id"], "pem": data["pem"], "slug": data.get("slug", "")}
    except (OSError, ValueError, KeyError):
        raise AppError(f"{path} is damaged. Delete it and run `keyring-scan github-app setup --org {org}` again.") from None


def save_credentials(org: str, data: dict) -> Path:
    path = config_path(org)
    path.parent.mkdir(parents=True, exist_ok=True)
    keep = {k: data[k] for k in ("app_id", "slug", "client_id", "pem") if k in data}
    keep["org"] = org
    # Create the file readable by this user only (on Windows, the user profile already is).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(keep, fh, indent=2)
    return path


# ---------- turning the app into a 1-hour token ----------

def _headers(bearer: str | None) -> dict:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION, "User-Agent": USER_AGENT}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers


def _server_time(headers: dict) -> float | None:
    """GitHub's clock, from the HTTP Date header of its reply (None if missing or unreadable)."""
    from email.utils import parsedate_to_datetime

    value = next((v for k, v in (headers or {}).items() if k.lower() == "date"), None)
    try:
        return parsedate_to_datetime(value).timestamp() if value else None
    except (TypeError, ValueError):
        return None


def installation_token(org: str, creds: dict, request: Request = urllib_request, now: float | None = None) -> str:
    now = time.time() if now is None else now
    jwt = make_jwt(creds["client_id"], creds["pem"], now)
    install_url = f"https://github.com/apps/{creds['slug']}/installations/new" if creds.get("slug") else "the app's page on GitHub"
    try:
        status, headers, body = request("GET", API_ROOT + f"/orgs/{org}/installation", _headers(jwt), None)
        server_now = _server_time(headers)
        if status == 401 and server_now is not None and abs(server_now - now) > 30:
            # This computer's clock is off; GitHub judges the JWT by its own clock, so sign with that.
            jwt = make_jwt(creds["client_id"], creds["pem"], server_now)
            status, headers, body = request("GET", API_ROOT + f"/orgs/{org}/installation", _headers(jwt), None)
        if status == 404:
            raise AppError(f"The keyring-scan GitHub App is not installed on {org}. Install it from {install_url}.")
        if status in (401, 403):
            raise AppError(
                f"GitHub rejected the App's credentials (HTTP {status}: {error_message(body)}). "
                f"Check the client id and private key, or run `keyring-scan github-app setup --org {org}` again."
            )
        if status >= 400:
            raise AppError(f"HTTP {status}: {error_message(body)}")
        installation_id = json.loads(body)["id"]
        status, _h, body = request("POST", API_ROOT + f"/app/installations/{installation_id}/access_tokens", _headers(jwt), b"")
        if status >= 400:
            raise AppError(f"Could not get an installation token (HTTP {status}: {error_message(body)}).")
        return json.loads(body)["token"]
    except OSError as err:
        raise AppError(f"Could not reach api.github.com ({getattr(err, 'reason', err)}).") from None
    except (ValueError, KeyError):
        raise AppError("GitHub sent an unexpected response while issuing the app token.") from None


# ---------- one-click setup from a manifest ----------

def build_manifest(org: str, port: int, name: str | None = None) -> dict:
    return {
        "name": (name or f"keyring-scan {org}")[:34],
        "url": "https://github.com/hashwright/keyring",
        "description": "Read-only: lists fine-grained personal access tokens for keyring-scan. Holds no data.",
        "hook_attributes": {"url": "https://github.com/hashwright/keyring", "active": False},
        "redirect_url": f"http://127.0.0.1:{port}/callback",
        "public": False,
        "default_permissions": PERMISSIONS,
        "default_events": [],
    }


def convert_manifest_code(code: str, request: Request = urllib_request) -> dict:
    status, _h, body = request("POST", API_ROOT + f"/app-manifests/{urllib.parse.quote(code)}/conversions", _headers(None), b"")
    if status >= 400:
        raise AppError(f"GitHub did not finish creating the app (HTTP {status}: {error_message(body)}). Run setup again.")
    return json.loads(body)


def setup(org: str, name: str | None = None, open_browser: Callable[[str], object] | None = None,
          request: Request = urllib_request, timeout: float = 600) -> tuple[Path, str]:
    """Create the org's own read-only app. Returns (credentials file, install URL)."""
    state = secrets.token_urlsafe(16)
    found: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the terminal quiet
            pass

        def _reply(self, text: str) -> None:
            body = text.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 (http.server naming)
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                manifest = html.escape(json.dumps(build_manifest(org, port, name)), quote=True)
                action = f"https://github.com/organizations/{urllib.parse.quote(org)}/settings/apps/new?state={state}"
                self._reply(
                    f'<form id="f" method="post" action="{html.escape(action)}">'
                    f'<input type="hidden" name="manifest" value="{manifest}">'
                    '<p>Sending you to GitHub to create a read-only app for keyring-scan...</p>'
                    '<button type="submit">Continue</button></form>'
                    '<script>document.getElementById("f").submit()</script>'
                )
            elif parsed.path == "/callback":
                query = dict(urllib.parse.parse_qsl(parsed.query))
                if query.get("state") == state and query.get("code"):
                    found["code"] = query["code"]
                    self._reply("<p>Done. Go back to the terminal.</p>")
                else:
                    self._reply("<p>That link did not come from this setup run. Go back to the terminal.</p>")
            else:
                self.send_response(404)
                self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    start_url = f"http://127.0.0.1:{port}/"
    print(f"Opening {start_url} in your browser. If it doesn't open, paste that address into your browser.")
    if open_browser is None:
        import webbrowser

        open_browser = webbrowser.open
    open_browser(start_url)

    deadline = time.time() + timeout
    server.timeout = 1
    try:
        while "code" not in found and time.time() < deadline:
            server.handle_request()
    finally:
        server.server_close()
    if "code" not in found:
        raise AppError("Setup timed out before GitHub sent the app back. Run it again.")

    app = convert_manifest_code(found["code"], request)
    path = save_credentials(org, app)
    return path, f"https://github.com/apps/{app.get('slug', '')}/installations/new"

"""GitHub App path: stdlib RS256, JWT, token exchange, and the fine-grained token section."""

import base64
import hashlib
import json
import random

import pytest

from keyring_scan import github_app, leavers
from keyring_scan.client import GitHubClient
from keyring_scan.github import scan_org
from keyring_scan.output import to_text

# ---------- a real (small) RSA key built in the test, encoded as PKCS#1 and PKCS#8 PEM ----------

def _is_prime(n, rnd=random.Random(1)):
    if n < 2 or n % 2 == 0:
        return n == 2
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(20):
        x = pow(rnd.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, rnd):
    while True:
        c = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(c):
            return c


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")
    return _der(0x02, b)


def _pem(label, der):
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


RND = random.Random(42)
E = 65537
while True:
    P, Q = _prime(512, RND), _prime(512, RND)
    PHI = (P - 1) * (Q - 1)
    if PHI % E:
        break
N, D = P * Q, pow(E, -1, PHI)
PKCS1 = _der(0x30, b"".join(_der_int(x) for x in (0, N, E, D, P, Q, D % (P - 1), D % (Q - 1), pow(Q, -1, P))))
PEM_PKCS1 = _pem("RSA PRIVATE KEY", PKCS1)
ALG = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
PEM_PKCS8 = _pem("PRIVATE KEY", _der(0x30, _der_int(0) + ALG + _der(0x04, PKCS1)))


def _verify(message, signature):
    """Check a PKCS#1 v1.5 SHA-256 signature with the public key."""
    em = pow(int.from_bytes(signature, "big"), E, N).to_bytes((N.bit_length() + 7) // 8, "big")
    return em.endswith(hashlib.sha256(message).digest()) and em.startswith(b"\x00\x01\xff")


def test_reads_both_pem_formats():
    assert github_app.load_rsa_private_key(PEM_PKCS1) == (N, D)
    assert github_app.load_rsa_private_key(PEM_PKCS8) == (N, D)


def test_bad_pem_is_explained():
    with pytest.raises(github_app.AppError, match="private key could not be read"):
        github_app.load_rsa_private_key("-----BEGIN RSA PRIVATE KEY-----\nnot-a-key\n-----END RSA PRIVATE KEY-----")


def test_signature_verifies_with_the_public_key():
    sig = github_app.sign_rs256(b"hello", N, D)
    assert _verify(b"hello", sig) and not _verify(b"hellO", sig)


def _b64d(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def test_jwt_claims_and_signature():
    jwt = github_app.make_jwt("Iv23client", PEM_PKCS1, now=1_800_000_000)
    header, payload, sig = jwt.split(".")
    assert json.loads(_b64d(header)) == {"alg": "RS256", "typ": "JWT"}
    claims = json.loads(_b64d(payload))
    assert claims == {"iat": 1_800_000_000 - 60, "exp": 1_800_000_000 + 540, "iss": "Iv23client"}
    assert claims["exp"] - claims["iat"] <= 600  # GitHub's 10-minute maximum
    assert _verify(f"{header}.{payload}".encode(), _b64d(sig))


# ---------- token exchange ----------

CREDS = {"client_id": "Iv23client", "pem": PEM_PKCS1, "slug": "keyring-scan-acme"}


def fake_request(routes):
    calls = []

    def request(method, url, headers, body):
        calls.append((method, url, headers))
        status, payload = routes.get((method, url), (404, {"message": "Not Found"}))
        return status, {}, json.dumps(payload).encode()

    request.calls = calls
    return request


def test_installation_token_flow():
    req = fake_request({
        ("GET", "https://api.github.com/orgs/acme/installation"): (200, {"id": 77}),
        ("POST", "https://api.github.com/app/installations/77/access_tokens"): (201, {"token": "ghs_77_abc", "expires_at": "x"}),
    })
    assert github_app.installation_token("acme", CREDS, request=req, now=1_800_000_000) == "ghs_77_abc"
    assert all(h["Authorization"].startswith("Bearer ey") for _, _, h in req.calls)  # JWT, not a user token


def test_fast_laptop_clock_is_corrected_from_githubs_date_header():
    # Seen live: the laptop ran ~2 min ahead, so GitHub judged exp > 10 min away and answered 401.
    from email.utils import formatdate

    github_now = 1_800_000_000
    seen = []

    def request(method, url, headers, body):
        claims = json.loads(base64.urlsafe_b64decode(headers["Authorization"].split(".")[1] + "=="))
        seen.append(claims)
        date = {"Date": formatdate(github_now, usegmt=True)}
        if claims["exp"] - github_now > 600:
            return 401, date, b'{"message": "\'Expiration time\' claim (\'exp\') is too far in the future"}'
        if method == "GET":
            return 200, date, b'{"id": 77}'
        return 201, date, b'{"token": "ghs_77_abc"}'

    token = github_app.installation_token("acme", CREDS, request=request, now=github_now + 121)
    assert token == "ghs_77_abc"
    assert seen[0]["exp"] == github_now + 121 + 540  # first try used the laptop clock
    assert all(c["exp"] == github_now + 540 for c in seen[1:])  # then GitHub's clock


def test_wrong_key_still_fails_clearly_when_clocks_agree():
    req = fake_request({("GET", "https://api.github.com/orgs/acme/installation"): (401, {"message": "A JSON web token could not be decoded"})})
    with pytest.raises(github_app.AppError, match="rejected the App's credentials"):
        github_app.installation_token("acme", CREDS, request=req, now=1_800_000_000)


def test_app_not_installed_says_where_to_install():
    req = fake_request({})
    with pytest.raises(github_app.AppError, match="apps/keyring-scan-acme/installations/new"):
        github_app.installation_token("acme", CREDS, request=req, now=1_800_000_000)


def test_credentials_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYRING_SCAN_HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(github_app.ENV_CLIENT_ID, raising=False)
    assert github_app.load_credentials("Acme") is None
    path = github_app.save_credentials("Acme", {"id": 1, "slug": "s", "client_id": "Iv23", "pem": PEM_PKCS1,
                                                "client_secret": "never-saved", "webhook_secret": "never-saved"})
    assert "never-saved" not in path.read_text(encoding="utf-8")
    assert github_app.load_credentials("acme")["client_id"] == "Iv23"


def test_manifest_is_read_only_with_no_webhook():
    m = github_app.build_manifest("acme", 51234)
    assert set(m["default_permissions"].values()) == {"read"}
    assert m["hook_attributes"]["active"] is False and m["public"] is False
    assert m["redirect_url"] == "http://127.0.0.1:51234/callback" and len(m["name"]) <= 34


def test_manifest_conversion():
    req = fake_request({("POST", "https://api.github.com/app-manifests/abc/conversions"): (201, {"id": 5, "slug": "s", "client_id": "c", "pem": "p"})})
    assert github_app.convert_manifest_code("abc", request=req)["client_id"] == "c"


# ---------- the scan section and the leaver report ----------

def org_transport(url, headers):
    path = url.split("api.github.com")[1].split("?")[0]
    if path == "/orgs/acme/personal-access-tokens":
        assert headers["Authorization"] == "Bearer ghs_app_token"
        body = [
            {"id": 25381, "owner": {"login": "alexgh"}, "repository_selection": "all", "token_name": "laptop",
             "permissions": {"repository": {"contents": "write", "metadata": "read"}, "organization": {"members": "read"}},
             "access_granted_at": "2026-03-01T00:00:00Z", "token_expired": False, "token_expires_at": None,
             "token_last_used_at": "2026-12-10T08:00:00Z"},
            {"id": 25382, "owner": {"login": "sam"}, "repository_selection": "subset", "token_name": "old",
             "permissions": {}, "access_granted_at": "2025-01-01T00:00:00Z", "token_expired": True,
             "token_expires_at": "2025-06-01T00:00:00Z", "token_last_used_at": None},
        ]
    elif path == "/orgs/acme":
        body = {"login": "acme"}
    else:
        body = []
    return 200, {}, json.dumps(body).encode()


def test_scan_lists_fine_grained_tokens_with_app_token():
    result = scan_org(GitHubClient("ghp_user", transport=org_transport), "acme", app_token=lambda: "ghs_app_token")
    laptop, old = result["fine_grained_tokens"]["items"]
    assert laptop == {"owner": "alexgh", "token_name": "laptop", "repos": "all", "permissions": 3,
                      "granted": "2026-03-01", "expires": "never", "last_used": "2026-12-10", "id": 25381}
    assert old["expires"] == "EXPIRED" and old["last_used"] == "never"
    assert "2 fine-grained tokens" in to_text(result).splitlines()[1]


def test_without_an_app_the_section_says_how_to_add_one():
    result = scan_org(GitHubClient("ghp_user", transport=org_transport), "acme")
    assert result["fine_grained_tokens"]["skipped"]
    text = to_text(result)
    assert "keyring-scan github-app setup --org acme" in text
    assert "fine-grained" not in text.splitlines()[1]  # not counted as zero in the summary


def test_app_errors_are_a_section_error():
    def broken():
        raise github_app.AppError("not installed")

    result = scan_org(GitHubClient("ghp_user", transport=org_transport), "acme", app_token=broken)
    assert result["fine_grained_tokens"]["error"] == "not installed"
    assert result["org_settings"]["error"] is None


def test_leaver_report_includes_live_fine_grained_tokens_only():
    gh = scan_org(GitHubClient("ghp_user", transport=org_transport), "acme", app_token=lambda: "ghs_app_token")
    alex = leavers.build_report([["alexgh"]], {"github": {"scan": gh}})["people"][0]["findings"]
    assert [f["name"] for f in alex if f["kind"] == "fine-grained token"] == ["laptop"]
    sam = leavers.build_report([["sam"]], {"github": {"scan": gh}})["people"][0]["findings"]
    assert not [f for f in sam if f["kind"] == "fine-grained token"]  # expired: not live

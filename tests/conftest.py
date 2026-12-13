"""Keep every test away from the real machine: no saved GitHub App, no real keys from .env."""
import pytest

from keyring_scan import github_app


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KEYRING_SCAN_HOME", str(tmp_path_factory.mktemp("keyring-scan-home")))
    monkeypatch.delenv(github_app.ENV_CLIENT_ID, raising=False)
    monkeypatch.delenv(github_app.ENV_KEY_FILE, raising=False)

"""Read admin keys from the environment or a local .env file, never printing them."""

from __future__ import annotations

import os
from pathlib import Path


class KeyMissing(Exception):
    """No admin key was found for a provider."""


def load_dotenv(path: str | Path = ".env") -> None:
    """Load KEY=value lines from .env into the environment.

    Values already set in the real environment win. No dependency needed for this.
    """
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if name and name not in os.environ:
            os.environ[name] = value


def get_admin_key(var: str, create_url: str) -> str:
    load_dotenv()
    value = os.environ.get(var, "").strip()
    if not value:
        raise KeyMissing(
            f"No {var} found. Create an admin key at {create_url}, then either set the "
            f"{var} environment variable or add a line `{var}=...` to a .env file in the "
            "folder you run keyring-scan from."
        )
    return value

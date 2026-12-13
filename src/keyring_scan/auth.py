"""Find a GitHub token without ever printing or storing it."""

from __future__ import annotations

import os
import shutil
import subprocess


class TokenError(Exception):
    """No usable GitHub token was found."""


def get_github_token() -> str:
    """Return a GitHub token from the environment, or from the GitHub CLI.

    Order: GITHUB_TOKEN, then GH_TOKEN, then `gh auth token`.
    The token is only held in memory for the API calls.
    """
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value

    gh = shutil.which("gh")
    if gh:
        try:
            result = subprocess.run(
                [gh, "auth", "token"], capture_output=True, text=True, timeout=15
            )
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()

    raise TokenError(
        "No GitHub token found. Either log in with the GitHub CLI (`gh auth login`) "
        "or set the GITHUB_TOKEN environment variable."
    )

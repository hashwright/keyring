"""Reversible disable: switch a key off, and always print the exact command to switch it back on.

Rules: disable only. Never delete, never rotate. Where a provider has no
reversible "off" switch, refuse and say why instead of doing something permanent.

Anthropic: POST /v1/organizations/api_keys/{id} with {"status": "inactive" | "active"}
(Admin API, platform.claude.com, checked 2026-12-13; round trip verified live).
OpenAI: project API keys can only be deleted (no status field on update).
GitHub: "Deploy keys are immutable": delete only.
"""

from __future__ import annotations

from .anthropic_keys import AnthropicClient, explain
from .http import HttpError

NOT_REVERSIBLE = {
    "openai": (
        "OpenAI's API has no way to switch a key off and back on: its keys can only be deleted, "
        "and keyring-scan never deletes. To stop this key now, either delete it yourself at "
        "https://platform.openai.com/api-keys, or set a $0 monthly spend limit on it there."
    ),
    "github": (
        "GitHub deploy keys can't be switched off, only deleted (GitHub: \"Deploy keys are immutable\"), "
        "and keyring-scan never deletes. Remove it yourself in the repo's Settings > Deploy keys."
    ),
}


def parse_target(target: str) -> tuple[str, str]:
    provider, _, key_id = target.partition(":")
    return provider.strip().lower(), key_id.strip()


def run(target: str, enable: bool, dry_run: bool, client: AnthropicClient | None) -> tuple[int, str]:
    """Returns (exit code, message). `client` is only needed for anthropic targets."""
    provider, key_id = parse_target(target)
    verb, undo_verb = ("enable", "disable") if enable else ("disable", "enable")
    if provider in NOT_REVERSIBLE:
        return 2, f"Can't {verb} {target}. {NOT_REVERSIBLE[provider]}"
    if provider != "anthropic" or not key_id:
        return 2, f"Unknown target '{target}'. Use provider:key-id, e.g. anthropic:apikey_01AbC (ids are in `--json` output)."
    if client is None:
        return 2, "No ANTHROPIC_ADMIN_KEY found."

    try:
        keys = client.list_all("/organizations/api_keys")
    except HttpError as err:
        return 1, f"Could not look up the key. {explain(err)}"
    key = next((k for k in keys if k.get("id") == key_id), None)
    if key is None:
        return 2, f"No Anthropic key with id {key_id} in this organization."

    name, current = key.get("name") or "(unnamed)", key.get("status")
    wanted = "active" if enable else "inactive"
    undo = f"keyring-scan {undo_verb} anthropic:{key_id}"
    if current == wanted:
        return 0, f"Anthropic key '{name}' is already {wanted}. Nothing to do."
    if current not in ("active", "inactive"):
        return 2, f"Anthropic key '{name}' is {current}; keyring-scan only switches keys between active and inactive."
    if dry_run:
        return 0, f"Dry run: would set Anthropic key '{name}' ({key_id}) from {current} to {wanted}.\nUndo afterwards with: {undo}"

    try:
        updated = client.post(f"/organizations/api_keys/{key_id}", {"status": wanted})
    except HttpError as err:
        return 1, f"Could not {verb} the key; nothing changed. {explain(err)}"
    if updated.get("status") != wanted:
        return 1, f"Anthropic answered but the key's status is now '{updated.get('status')}', not '{wanted}'. Check the Console."
    return 0, f"{'Enabled' if enable else 'Disabled'} Anthropic key '{name}' ({key_id}): {current} -> {wanted}.\nUndo with: {undo}"

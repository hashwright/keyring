"""`keyring-scan counts`: numbers only, safe to paste into a chat or an issue.

No key names, ids, emails, logins, org names or amounts: just how many of each finding.
It answers one question for whoever asked you to run it: does this org have keys
without the 2026 protections (legacy, creator gone, no expiry and no cap) still in use?
"""

from __future__ import annotations

from typing import Any


IN_USE = "outside the new rules, used in last 30d"


def _active(items: list[dict]) -> list[dict]:
    return [i for i in items if i.get("status", "active") == "active"]


def _in_use(item: dict) -> bool:
    """Used (OpenAI) or spent (Anthropic) in the last 30 days. Unknown counts as not shown in use."""
    return item.get("unused_30d") is False


def outside_new_rules(item: dict) -> bool:
    """A key without the 2026 protections: legacy, creator gone, or (OpenAI) no expiry and no spend cap."""
    if item.get("key_type") == "legacy" or item.get("creator_left") or item.get("owner_lost_access"):
        return True
    return item.get("expires") == "never" and item.get("spend_cap") == "none"


def ai_counts(result: dict[str, Any]) -> dict[str, int]:
    keys = _active(result["keys"]["items"])
    out = {
        "active keys": len(keys),
        "legacy (outlive everyone)": sum(k.get("key_type") == "legacy" for k in keys),
        "personal (break when owner leaves)": sum(k.get("key_type") == "personal" for k in keys),
        "creator left / owner lost access": sum(bool(k.get("creator_left") or k.get("owner_lost_access")) for k in keys),
        "never expire": sum(k.get("expires") == "never" for k in keys),
        "no spend cap": sum(k.get("spend_cap") == "none" for k in keys),
        "unused 30d+": sum(bool(k.get("unused_30d")) for k in keys),
        IN_USE: sum(outside_new_rules(k) and _in_use(k) for k in keys),
    }
    if result.get("provider") != "openai":
        del out["no spend cap"]  # Anthropic has no per-key spend cap to set
    return out


def github_counts(result: dict[str, Any]) -> dict[str, Any]:
    def items(section: str) -> list[dict]:
        return (result.get(section) or {}).get("items") or []

    members = items("members")
    deploy = items("deploy_keys")
    pats = result.get("fine_grained_tokens") or {}
    setting = next((s for s in items("org_settings") if s.get("setting") == "deploy_keys_enabled_for_repositories"), None)
    out: dict[str, Any] = {
        "members": len(members),
        "admins": sum(m.get("role") == "admin" for m in members),
        "outside collaborators": len(items("outside_collaborators")),
        "deploy keys": len(deploy),
        "deploy keys that can write": sum(bool(d.get("write_access")) for d in deploy),
        "deploy keys allowed org-wide": {True: "yes", False: "no"}.get(setting["value"] if setting else None, "unknown"),
        "installed apps": len(items("app_installations")),
    }
    if pats.get("skipped"):
        out["fine-grained tokens"] = "not read (run github-app setup)"
    else:
        live = [p for p in pats.get("items") or [] if p.get("expires") != "EXPIRED"]
        out["fine-grained tokens"] = len(live)
        out["fine-grained tokens that never expire"] = sum(p.get("expires") == "never" for p in live)
    return out


def build(sources: dict[str, dict]) -> dict[str, Any]:
    """sources: the same shape the leaver report uses ({name: {scan|error|skipped}})."""
    providers: dict[str, Any] = {}
    for name, src in sources.items():
        if src.get("skipped"):
            providers[name] = {"skipped": src["skipped"]}
        elif not src.get("scan"):
            providers[name] = {"error": src.get("error") or "could not read"}
        else:
            providers[name] = github_counts(src["scan"]) if name == "github" else ai_counts(src["scan"])
    in_use = sum(p.get(IN_USE, 0) for p in providers.values())
    read_ai = [n for n in ("openai", "anthropic") if n in providers and "active keys" in providers[n]]
    return {"schema_version": 1, "providers": providers, "keys_outside_new_rules_in_use": in_use, "ai_providers_read": read_ai}


def to_text(report: dict[str, Any]) -> str:
    lines = ["keyring-scan counts (numbers only: no names, ids, emails or amounts; safe to share)", ""]
    for name, data in report["providers"].items():
        if "skipped" in data or "error" in data:
            lines.append(f"{name}: {'skipped' if 'skipped' in data else 'error'}")
            continue
        lines.append(f"{name}:")
        lines += [f"  {label}: {value}" for label, value in data.items()]
    lines.append("")
    if report["ai_providers_read"]:
        n = report["keys_outside_new_rules_in_use"]
        lines.append(f"AI keys in use (last 30 days) without the 2026 protections: {n}")
        if n:
            lines.append("  (legacy, creator gone, or OpenAI keys with no expiry and no spend cap)")
    else:
        lines.append("No AI provider read: add OPENAI_ADMIN_KEY / ANTHROPIC_ADMIN_KEY to .env to count AI keys.")
    return "\n".join(lines) + "\n"

# keyring-scan

[![ci](https://github.com/hashwright/keyring/actions/workflows/ci.yml/badge.svg)](https://github.com/hashwright/keyring/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/keyring-scan)](https://pypi.org/p/keyring-scan)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hashwright/keyring/badge)](https://scorecard.dev/viewer/?uri=github.com/hashwright/keyring)
![zero dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)

**Find the keys, tokens, bots and app access that are still live after someone leaves your team, and what they're costing you.**

When a person leaves, their laptop gets wiped and their account gets disabled. But the deploy keys they added, the GitHub Apps they installed and the AI API keys they created keep working, and keep billing. `keyring-scan` lists that leftover access so a small team can clean it up.

> Status: early (v0.4). GitHub, OpenAI and Anthropic, a leaver report with reversible disable, and a scan for keys left in AI agent configs.

![keyring-scan demo: what removing Alex breaks, and what survives him](https://raw.githubusercontent.com/hashwright/keyring/main/docs/demo.svg)

**See it in 10 seconds, with no account or keys** (fake company, real output):
```bash
uvx keyring-scan demo        # or: pipx run keyring-scan demo
```
```
alex@acme.example (alexdev): 5 findings.
  Still has access: remove them
    GitHub     org member             alexdev          still an admin of acme-demo
  Will break when you remove them: move these to a service account first
    GitHub     fine-grained token     laptop-deploys   acts as them; 4 permissions on all repos, expires never, last used 2026-12-11
    OpenAI     personal key           prod-backend     acts as them; $2,884.17 last 7 days, last used 2026-12-13, expires never
  Will survive them: clean these up, removing the person won't
    GitHub     deploy key             ci-deploy        on billing-api, can write, last used 2026-12-11; deploy keys belong to no one
    Anthropic  legacy key             test             legacy key they created; $0.00 last 7 days, last spend none in 30d, expires never
               switch it off (reversible): keyring-scan disable anthropic:apikey_demo_test
```

### Why you can trust it
- **Zero runtime dependencies.** The code you can read is all the code that runs.
- **Read-only by default.** The only write is `disable`/`enable`, which you run yourself, which is reversible, and which supports `--dry-run`. It never deletes or rotates.
- **[ACCESS.md](ACCESS.md) lists every API call** it makes, with the permission each needs. A test fails the build if the code calls anything not listed.
- **No server, no telemetry.** Credentials stay in memory and in headers; key-shaped text is scrubbed from error messages.
- Releases are built by GitHub Actions from this repo and published with PyPI trusted publishing: each file has a signed provenance attestation (shown as "Verified" on PyPI), and each GitHub Release ships a CycloneDX SBOM. Report issues privately: [SECURITY.md](SECURITY.md).

### Who this is NOT for
Teams where every human and machine uses SSO and short-lived credentials, with no long-lived API keys or tokens. You don't have this problem (nice).

### Honest limits
- Classic GitHub personal access tokens can't be listed outside GitHub Enterprise Cloud with SAML SSO. GitHub doesn't expose them.
- OpenAI keys and GitHub deploy keys can only be *deleted* through their APIs, so keyring-scan reports them but won't switch them off.
- Spend comes from each provider's cost API, by whole UTC days; today may be incomplete.

## What it checks
**GitHub** (`keyring-scan github --org YOUR_ORG`)
- Whether deploy keys are blocked org-wide (`deploy_keys_enabled_for_repositories`)
- Org members (and who is an admin), outside collaborators
- Deploy keys on every repo: who added them, whether they can write, when they were last used
- Installed GitHub Apps and how much access they have
- **Fine-grained personal access tokens**: owner, permissions, expiry, last used. GitHub only lets a GitHub App list these, so run `keyring-scan github-app setup --org YOUR_ORG` once: it creates your org's *own* private, read-only app (you approve it in the browser) and keeps its key on your machine. See [ACCESS.md](ACCESS.md).

**OpenAI** (`keyring-scan openai`)
- Every API key in every project: owner (person or service account), created, last used, expiry, spend cap, and whether the owner lost project access
- **Spend per key** over the last 7 and 30 days, from OpenAI's costs API

**Anthropic** (`keyring-scan anthropic`)
- Every API key: its type (personal, service account, or **legacy workspace key that acts as no one**), who created it and whether they've left the org, expiry, workspace, status
- **Spend per key** over the last 7 and 30 days, from Anthropic's cost analytics API. Anthropic doesn't report a "last used" date, so the last day a key had spend stands in for it.

**Leaver report** (`keyring-scan leavers --person alex@example.com,alexgh --org YOUR_ORG`), best run *before* removing someone
- Everything one person has across GitHub, OpenAI and Anthropic, grouped by what removing them does: **still has access**, **will break** (acts as them and was used this week: move it to a service account first), **will survive them** (deploy keys, legacy and service-account keys they created: clean up), and **stops by itself**
- Give each person's aliases separated by commas (email for OpenAI/Anthropic, login for GitHub), or a file of people with `--file`
- Matching is exact (case-insensitive), never partial: `alex` never matches `alexandra`. Sources that can't be checked are named, not hidden.

**Reversible disable** (`keyring-scan disable anthropic:<key-id> [--dry-run]`, undo with `keyring-scan enable ...`)
- Switches a key off and prints the exact command to switch it back on. It never deletes and never rotates.
- Anthropic only for now. OpenAI keys and GitHub deploy keys can only be *deleted* through their APIs, so keyring-scan refuses and tells you where to do it yourself.

**Keys in AI agent and MCP configs** (`keyring-scan agents [PATH] [--home]`), local only, no network
- Finds API keys saved in Claude Code, Cursor, VS Code, Codex, Gemini CLI, Windsurf and Claude Desktop config files: pasted into an MCP server's `env`, or captured when a command with a key was approved with "don't ask again"
- Says whether each file is **committed to git** (rotate the key), untracked (one `git add .` away), or ignored
- Shows only the key type and last 4 characters. Exit code `3` when keys are found, so it can gate CI

**Counts you can share** (`keyring-scan counts [--org YOUR_ORG]`)
- Numbers only, across every provider you've set up: legacy keys, keys that never expire, keys with no spend cap, deploy keys that can write, and how many AI keys were **used in the last 30 days without the 2026 protections**
- No key names, ids, emails, logins or amounts (a test enforces this), so you can paste it into a chat or an issue

Each run starts with a one-line summary, e.g. *"OpenAI: 12 keys, 2 with no human owner, 3 unused for 30+ days, top spend $412.00/day on 'prod-backend' (last 7 days)."*

It **runs on your machine, reads only, and never stores or prints a token, a key or any secret value.** It has zero runtime dependencies.

## Try it
```bash
pip install keyring-scan    # or run anything with: uvx keyring-scan ...
keyring-scan demo           # fake company, no accounts or network needed

# GitHub: reuses your gh login (or set GITHUB_TOKEN)
gh auth login
keyring-scan github --org YOUR_ORG

# OpenAI / Anthropic: needs an organization ADMIN key
cp .env.example .env        # then paste your keys into .env (git ignores it)
keyring-scan openai
keyring-scan anthropic

# Everything at once, numbers only (safe to share)
keyring-scan counts --org YOUR_ORG
```
- OpenAI admin keys: https://platform.openai.com/settings/organization/admin-keys (`sk-admin-...`)
- Anthropic admin keys: https://console.anthropic.com/settings/admin-keys (`sk-ant-admin...`)
- To list installed GitHub apps, your token needs the `admin:org` scope: `gh auth refresh -h github.com -s admin:org`.

## JSON output
Add `--json` to any command. Every JSON document has a `schema_version` field (currently `1`). Fields are only ever added, never renamed or removed, within a schema version.

## Exit codes
`0` means everything was read (and, for `agents`, nothing was found). `3` means `agents` found keys. `1` means some part could not be read (the output says why and how to fix it). `2` means no token or key was found.

## License
MIT

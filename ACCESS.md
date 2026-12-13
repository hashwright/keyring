# What keyring-scan accesses, and why

keyring-scan runs on your machine. It talks only to the APIs listed below, over HTTPS, using the credential you give it. **It has no server, sends no telemetry, never prints a token or key, and stores nothing** (the one exception: if you set up the optional GitHub App, that app's private key is saved on your machine; see below). It has zero runtime dependencies, so the code you audit is all the code that runs.

This page lists every call. If the code ever makes a call that isn't on this page, that is a bug: please report it (see [SECURITY.md](SECURITY.md)).

## Where credentials come from
| Source | Credential | Read from |
|---|---|---|
| GitHub | A token | `GITHUB_TOKEN`, then `GH_TOKEN`, then `gh auth token` (your existing GitHub CLI login) |
| OpenAI | An organization **admin key** (`sk-admin-...`) | `OPENAI_ADMIN_KEY` in the environment, or a `.env` file in the current folder |
| Anthropic | An organization **Admin key** (`sk-ant-admin01-...`) | `ANTHROPIC_ADMIN_KEY` in the environment, or `.env` |

Credentials are held in memory only for the duration of the run and are sent only in the `Authorization` / `x-api-key` header, never in a URL. Error messages from providers are scrubbed of anything key-shaped before they are shown.

## GitHub (`keyring-scan github`, `keyring-scan leavers --org`)
All calls are `GET` (read-only).

| Call | Why | Permission needed |
|---|---|---|
| `GET /orgs/{org}` | Whether deploy keys are blocked org-wide | Org owner + `admin:org` to see this field (otherwise reported as "unknown") |
| `GET /orgs/{org}/members` (+ `?role=admin`) | Who is in the org, and who is an admin | `read:org` |
| `GET /orgs/{org}/outside_collaborators` | People with repo access who aren't members | `read:org` |
| `GET /orgs/{org}/repos` | The repos whose deploy keys to list | `repo` for private repos |
| `GET /repos/{org}/{repo}/keys` | Deploy keys: who added them, write access, last used | Admin on the repo (`repo` scope) |
| `GET /orgs/{org}/installations` | Installed GitHub Apps and their permissions | `admin:org` |

### Fine-grained personal access tokens (optional GitHub App)
GitHub only lets a **GitHub App** list fine-grained tokens; a normal login can't. `keyring-scan github-app setup --org X` creates **your org's own** private app from a manifest (you approve it in the browser). Its only permissions are `organization_personal_access_tokens: read` and `organization_personal_access_token_requests: read`, with no webhook. The app's id and private key are saved to `~/.keyring-scan/github-app-<org>.json` on your machine (or you can point `KEYRING_GITHUB_APP_CLIENT_ID` + `KEYRING_GITHUB_APP_KEY_FILE` at your own). No one else, including keyring's authors, ever holds them.

| Call | Why |
|---|---|
| `POST /app-manifests/{code}/conversions` | Setup only: turn the approved manifest into the app (no auth; the one-time code comes from GitHub) |
| `GET /orgs/{org}/installation` | Find the app's installation (authenticated with a 9-minute JWT signed by the app key) |
| `POST /app/installations/{id}/access_tokens` | Get a 1-hour, read-only installation token. Nothing is created in your org |
| `GET /orgs/{org}/personal-access-tokens` | List fine-grained tokens: owner, name, permissions, expiry, last used |

If a permission is missing, that section says so, names the scope GitHub asks for, and the rest of the scan still runs.

## OpenAI (`keyring-scan openai`, `leavers`)
All calls are `GET` (read-only).

| Call | Why |
|---|---|
| `GET /v1/organization/projects` | List projects |
| `GET /v1/organization/projects/{id}/api_keys` | Keys per project: name, owner, created, last used. The redacted key value OpenAI returns is **discarded**, never shown or saved |
| `GET /v1/organization/costs?group_by=api_key_id` | Spend per key, last 30 days |

**Why an admin key:** OpenAI only exposes the key list and cost data through its Administration API, which needs an admin key. An admin key is powerful: keep it in `.env` (git-ignored), and delete it when you're done. keyring-scan never calls a write endpoint on OpenAI, and it **cannot disable OpenAI keys**, because OpenAI's API can only delete them, and keyring-scan never deletes.

## Anthropic (`keyring-scan anthropic`, `leavers`, `disable`, `enable`)
| Call | Why |
|---|---|
| `GET /v1/organizations/api_keys` | List keys: name, creator, workspace, status |
| `GET /v1/organizations/users` | Turn creator ids into emails |
| `GET /v1/organizations/analytics/cost?group_by[]=api_key_id` | Spend per key, last 30 days (beta header `analytics-usage-cost-2026-08-24`) |
| `POST /v1/organizations/api_keys/{id}` with `{"status": "inactive"}` or `"active"` | **Only** when you run `disable` or `enable` yourself. Reversible; prints the undo command. `--dry-run` shows the change without making it |

That `POST` is the only call that changes anything about your keys. (The GitHub App `POST`s above only create the app during setup and mint a temporary token.)

## Agent and MCP config files (`keyring-scan agents`)
**No network at all.** It reads only known agent/MCP config files under the folders you name (`.claude/settings*.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, `.windsurf/mcp_config.json`) and, with `--home`, the same tools' files in your user profile. It runs `git` locally only to see whether each file is committed or ignored. A key it finds is shown as its type and last 4 characters (e.g. `sk-proj-...a1b2`), never in full.

## What keyring-scan never does
- Never reads, prints or stores a secret value (it lists key *metadata*)
- Never deletes or rotates a key
- Never writes files, except the optional GitHub App credentials file and output you redirect yourself (e.g. `--json > scan.json`; scan output contains names and emails, so treat it as internal)
- Never sends data anywhere except the provider APIs above

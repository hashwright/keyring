# What keyring-scan accesses, and why

keyring-scan runs on your machine. It talks only to the APIs listed below, over HTTPS, using the credential you give it. **It has no server, sends no telemetry, stores nothing, and never prints a token or key.** It has zero runtime dependencies, so the code you audit is all the code that runs.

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

That `POST` is the only write keyring-scan ever makes, anywhere.

## What keyring-scan never does
- Never reads, prints or stores a secret value (it lists key *metadata*)
- Never deletes or rotates a key
- Never writes files, except where you redirect its output yourself (e.g. `--json > scan.json`; scan output contains names and emails, so treat it as internal)
- Never sends data anywhere except the provider APIs above

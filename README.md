# keyring-scan

**Find the keys, tokens, bots and app access that are still live after someone leaves your team.**

When a person leaves, their laptop gets wiped and their account gets disabled. But the deploy keys they added, the GitHub Apps they installed and the API keys they created keep working. `keyring-scan` lists that leftover access so a small team can clean it up.

> Status: early (v0.1). GitHub only for now; OpenAI and Anthropic key inventory are next.

## What it checks (GitHub)
- Org members (and who is an admin)
- Outside collaborators
- Deploy keys on every repo: who added them, whether they can write, and when they were last used
- Installed GitHub Apps and how much access they have

It **runs on your machine, reads only, and never stores or prints your token or any secret values.** It has zero runtime dependencies.

## Try it
```bash
pip install -e .            # from a clone of this repo
gh auth login               # or set GITHUB_TOKEN
keyring-scan github --org YOUR_ORG
keyring-scan github --org YOUR_ORG --json > scan-YOUR_ORG.json
```
To list installed apps, your token needs the `admin:org` scope: `gh auth refresh -h github.com -s admin:org`.

## Exit codes
`0` means every section was read. `1` means some sections could not be read (the output says why). `2` means no token was found.

## License
MIT

# Security policy

keyring-scan handles powerful credentials (GitHub tokens, OpenAI and Anthropic admin keys), so security reports get top priority.

## Reporting a vulnerability
**Please don't open a public issue.** Report privately through GitHub: go to the repository's **Security** tab and click **Report a vulnerability** (GitHub private vulnerability reporting, available once the repository is public). Until then, open an issue that says only "security contact please", with no details, and the maintainer will reach out privately.

Please include what you found, how to reproduce it, and the version (`keyring-scan --version`).

What to expect:
- An acknowledgement within 3 days
- A fix or a clear plan within 14 days for anything that could leak a credential or change something it shouldn't
- Credit in the release notes, if you'd like it

## In scope
- Any way keyring-scan could print, log, store or transmit a token or key
- Any network call not listed in [ACCESS.md](ACCESS.md)
- Any write action other than the documented, user-initiated `disable` / `enable`
- Misleading results: a finding attributed to the wrong person, or a live credential reported as gone

## Supported versions
Only the latest release gets fixes while the project is pre-1.0.

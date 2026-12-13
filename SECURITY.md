# Security policy

keyring-scan handles powerful credentials (GitHub tokens, OpenAI and Anthropic admin keys), so security reports get top priority.

## Reporting a vulnerability
**Please don't open a public issue.** Report privately through GitHub: go to the repository's **Security** tab and click **Report a vulnerability** (GitHub private vulnerability reporting, or go directly to https://github.com/hashwright/keyring/security/advisories/new). If you can't use GitHub, open an issue that says only "security contact please", with no details, and the maintainer will reach out privately.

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

## Good-faith research
Research done in good faith is welcome. Please only test against accounts, organizations and credentials you own. We aim to publish a GitHub Security Advisory (and request a CVE where it applies) within 90 days of a report, or sooner once a fix ships.

## Verifying a release
Every release is built by `.github/workflows/release.yml` in this repo and published to PyPI with trusted publishing. Each file carries a signed provenance attestation (PyPI shows it as "Verified" on the file's page), and the GitHub Release includes a CycloneDX SBOM showing zero runtime dependencies.

## Supported versions
Only the latest release gets fixes while the project is pre-1.0.

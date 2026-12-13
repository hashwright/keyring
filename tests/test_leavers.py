"""Leaver report accuracy: a realistic fake company with deliberate look-alike traps.

A security tool loses trust on its first false alarm, so most of these tests
check what must NOT be reported.
"""

import json

from keyring_scan import cli, leavers

# "Acme": Alex left. Alexandra, alex.k@ and the contractor "alexgh-bot" did not.
GITHUB = {
    "org": "acme",
    "org_settings": {"items": [], "error": None},
    "members": {"items": [
        {"login": "alexgh", "role": "admin"},
        {"login": "alexandra-dev", "role": "member"},
        {"login": "sam", "role": "member"},
    ], "error": None},
    "outside_collaborators": {"items": [{"login": "alexgh-bot"}], "error": None},
    "deploy_keys": {"items": [
        {"repo": "api", "title": "prod-deploy", "write_access": True, "added_by": "AlexGH",
         "created_at": "2025-01-02T00:00:00Z", "last_used": "2026-12-11T09:00:00Z"},
        {"repo": "web", "title": "docs-deploy", "write_access": False, "added_by": "alexandra-dev",
         "created_at": "2025-03-02T00:00:00Z", "last_used": "never/unknown"},
    ], "error": None},
    "app_installations": {"items": [], "error": None},
}


from datetime import datetime, timezone

NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc).timestamp()


def ai_key(**kw):
    base = {"id": "k", "name": "k", "owner": "", "status": "active", "spend_7d_usd": 0.0, "spend_30d_usd": 0.0,
            "key_type": "personal", "expires": "never"}
    base.update(kw)
    return base


OPENAI = {"provider": "openai", "keys": {"error": None, "items": [
    ai_key(id="key_1", name="prod-backend", owner="alex@acme.io", project="Backend", last_used="2026-12-11", spend_7d_usd=2884.0),
    ai_key(id="key_2", name="alexs-old", owner="alex@acme.io", project="Backend", last_used="2026-06-01", status="inactive"),
    ai_key(id="key_3", name="k-alexandra", owner="alexandra@acme.io", project="Web", last_used="2026-12-12"),
    ai_key(id="key_4", name="other-domain", owner="alex@acme.io.evil.com", project="Web", last_used="never"),
    ai_key(id="key_5", name="ci", owner="service account: alex@acme.io", project="Web", last_used="never",
           key_type="service account"),
]}, "spend": {"error": None}}

ANTHROPIC = {"provider": "anthropic", "keys": {"error": None, "items": [
    # Legacy key alex created: acts as no one, survives him.
    ai_key(id="apikey_9", name="test", owner="ALEX@acme.io", acts_as="no one", key_type="legacy",
           workspace="wrkspc_1", last_spend="none in 30d"),
    # Personal key acting as alex, idle: stops when he is removed.
    ai_key(id="apikey_7", name="laptop", owner="alex@acme.io", acts_as="alex@acme.io", workspace="wrkspc_1",
           last_spend="2026-10-01", expires="2027-01-01"),
    # Someone else's personal key.
    ai_key(id="apikey_8", name="k2", owner="alex.k@acme.io", acts_as="alex.k@acme.io", workspace="wrkspc_1",
           last_spend="2026-12-12", spend_7d_usd=3.0),
]}, "spend": {"error": None}}


def sources(**over):
    s = {"github": {"scan": GITHUB}, "openai": {"scan": OPENAI}, "anthropic": {"scan": ANTHROPIC}}
    s.update(over)
    return s


def findings_for(aliases, srcs=None):
    report = leavers.build_report([aliases], srcs or sources(), now=NOW)
    return report["people"][0]["findings"]


def test_alex_is_found_everywhere_and_only_alex():
    found = findings_for(["alex@acme.io", "alexgh"])
    got = {(f["source"], f["kind"], f["name"], f["effect"]) for f in found}
    assert got == {
        ("github", "org member", "alexgh", "access"),
        ("github", "deploy key", "prod-deploy", "survives"),      # added_by "AlexGH": same login, other case
        ("openai", "personal key", "prod-backend", "breaks"),     # acts as alex, used 2 days ago
        ("anthropic", "legacy key", "test", "survives"),          # owner "ALEX@acme.io": same email, other case
        ("anthropic", "personal key", "laptop", "stops"),         # acts as alex, idle since October
    }


def test_look_alikes_are_never_reported():
    names = {f["name"] for f in findings_for(["alex@acme.io", "alexgh"])}
    assert "alexandra-dev" not in names and "docs-deploy" not in names  # prefix of another login
    assert "alexgh-bot" not in names                                     # login that starts the same
    assert "k-alexandra" not in names and "other-domain" not in names    # different / lookalike email
    assert "k2" not in names                                             # alex.k@ is someone else
    assert "ci" not in names                                             # a service account named like him


def test_inactive_keys_are_not_still_live():
    assert "alexs-old" not in {f["name"] for f in findings_for(["alex@acme.io"])}


def test_api_key_findings_carry_a_provider_id_for_later_disable():
    ids = {f["id"] for f in findings_for(["alex@acme.io"]) if "id" in f}
    assert ids == {"openai:key_1", "anthropic:apikey_9", "anthropic:apikey_7"}


def test_someone_with_nothing_left_gets_a_clean_bill():
    report = leavers.build_report([["sam@acme.io"]], sources(), now=NOW)
    assert report["people"][0]["findings"] == []
    assert "nothing found" in leavers.to_text(report)


def test_text_report_groups_by_what_removal_does():
    report = leavers.build_report([["alex@acme.io", "alexgh"]], sources(), now=NOW)
    text = leavers.to_text(report)
    assert "alex@acme.io (alexgh): 5 findings." in text
    order = [text.index(h) for h in ("Still has access", "Will break when you remove them",
                                     "Will survive them", "Stops when you remove them")]
    assert order == sorted(order)  # the safe order of work
    assert "$2,884.00 last 7 days" in text
    assert "switch it off (reversible): keyring-scan disable anthropic:apikey_9" in text
    assert "keyring-scan disable anthropic:apikey_7" not in text  # it stops by itself: no action offered
    assert "Checked: GitHub, OpenAI, Anthropic." in text


def test_skipped_and_failed_sources_are_stated_not_hidden():
    srcs = sources(github={"skipped": "add --org YOUR_ORG to include it"},
                   anthropic={"scan": None, "error": "HTTP 401: nope"})
    report = leavers.build_report([["alex@acme.io"]], srcs)
    text = leavers.to_text(report)
    assert "- GitHub not checked: add --org" in text
    assert "! Anthropic could not be checked: HTTP 401" in text
    assert "Checked: OpenAI." in text
    assert report["sources"]["anthropic"] == {"checked": False, "error": "HTTP 401: nope", "skipped": None}


def test_people_file_and_comments(tmp_path):
    f = tmp_path / "leavers.txt"
    f.write_text("# people who left in Q4\nalex@acme.io, alexgh\n\nsam@acme.io  # contractor\n", encoding="utf-8")
    assert leavers.parse_people(["jo@acme.io"], str(f)) == [["jo@acme.io"], ["alex@acme.io", "alexgh"], ["sam@acme.io"]]


def test_cli_leavers(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_leaver_sources", lambda org: sources())
    assert cli.main(["leavers", "--person", "alex@acme.io,alexgh"]) == 0
    out = capsys.readouterr().out
    assert "5 findings" in out and "Generated by keyring-scan" in out

    assert cli.main(["leavers", "--person", "alex@acme.io", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1 and data["report"] == "leavers"

    assert cli.main(["leavers"]) == 2  # nobody named


def test_cli_leavers_skips_providers_without_keys(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # no .env here
    for var in ("OPENAI_ADMIN_KEY", "ANTHROPIC_ADMIN_KEY"):
        monkeypatch.delenv(var, raising=False)
    assert cli.main(["leavers", "--person", "alex@acme.io"]) == 0
    out = capsys.readouterr().out
    assert "OpenAI not checked: no OPENAI_ADMIN_KEY" in out and "Checked: nothing." in out


def test_demo_runs_offline_and_shows_every_kind_of_finding(capsys):
    assert cli.main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "FAKE data" in out
    for expected in ("org member", "deploy key", "fine-grained token", "prod-backend", "$2,884.17 last 7 days",
                     "Will break when you remove them", "Will survive them",
                     "keyring-scan disable anthropic:apikey_demo_test", "Generated by keyring-scan"):
        assert expected in out, expected
    assert "alexandra" not in out.split("Org-wide summaries")[0]  # the look-alike is never accused

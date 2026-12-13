import json

from keyring_scan import cli, counts, demo


def demo_sources():
    return {"github": {"scan": demo._github()}, "openai": {"scan": demo._ai("openai")},
            "anthropic": {"scan": demo._ai("anthropic")}}


def test_counts_on_the_demo_company():
    report = counts.build(demo_sources())
    oa, an, gh = (report["providers"][p] for p in ("openai", "anthropic", "github"))
    assert oa["active keys"] == 3 and oa["no spend cap"] == 2
    assert oa[counts.IN_USE] == 1          # prod-backend: no expiry, no cap, used today
    assert an["legacy (outlive everyone)"] == 2
    assert an[counts.IN_USE] == 1          # nightly-batch: legacy and spending; 'test' is idle
    assert "no spend cap" not in an        # Anthropic has no per-key cap, so the line would mislead
    assert gh["deploy keys allowed org-wide"] == "yes" and gh["deploy keys that can write"] == 1
    assert report["keys_outside_new_rules_in_use"] == 2


def test_counts_never_reveal_names_ids_emails_or_amounts():
    sources = demo_sources()
    text = counts.to_text(counts.build(sources)) + json.dumps(counts.build(sources))
    secrets_of_the_org = {"acme", "alex", "@", "$", "apikey_", "prod-backend", "nightly-batch", "ci-deploy",
                          "billing-api", "laptop-deploys", "alexdev"}
    for item in sources["openai"]["scan"]["keys"]["items"] + sources["anthropic"]["scan"]["keys"]["items"]:
        secrets_of_the_org |= {item["name"], item["id"]}
    for member in sources["github"]["scan"]["members"]["items"]:
        secrets_of_the_org.add(member["login"])
    leaked = [s for s in secrets_of_the_org if s and s.lower() in text.lower()]
    assert not leaked, leaked


def test_skipped_and_unreadable_providers_are_reported_not_counted():
    report = counts.build({"github": {"skipped": "add --org"}, "openai": {"scan": None, "error": "HTTP 401"},
                           "anthropic": {"skipped": "no key"}})
    assert report["providers"]["github"] == {"skipped": "add --org"}
    assert report["providers"]["openai"] == {"error": "HTTP 401"}
    assert report["ai_providers_read"] == []
    assert "No AI provider read" in counts.to_text(report)


def test_fine_grained_tokens_say_when_the_app_is_missing():
    gh = demo._github()
    gh["fine_grained_tokens"] = {"items": [], "error": None, "skipped": "run github-app setup"}
    assert counts.github_counts(gh)["fine-grained tokens"] == "not read (run github-app setup)"


def test_cli_counts(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_leaver_sources", lambda org: demo_sources())
    assert cli.main(["counts", "--org", "acme-demo"]) == 0
    out = capsys.readouterr().out
    assert "safe to share" in out and "without the 2026 protections: 2" in out
    assert cli.main(["counts", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["keys_outside_new_rules_in_use"] == 2

    monkeypatch.setattr(cli, "_leaver_sources", lambda org: {"openai": {"scan": None, "error": "HTTP 401"}})
    assert cli.main(["counts"]) == 1

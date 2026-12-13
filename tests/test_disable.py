import json

from keyring_scan import cli, disable
from keyring_scan.anthropic_keys import AnthropicClient

ADMIN = "sk-" + "ant-admin01-" + "TEST_should_never_appear"  # assembled: not key-shaped in source


def fake(keys, post_status=200, post_reply=None):
    posts = []

    def transport(url, headers):
        return 200, {}, json.dumps({"data": keys, "has_more": False, "first_id": None, "last_id": None}).encode()

    def poster(url, headers, body):
        posts.append((url, headers, json.loads(body)))
        reply = post_reply if post_reply is not None else {"type": "api_key", "id": keys[0]["id"], "status": json.loads(body)["status"]}
        return post_status, {}, json.dumps(reply).encode()

    client = AnthropicClient(ADMIN, transport=transport, poster=poster)
    return client, posts


KEY = {"type": "api_key", "id": "apikey_8f2", "name": "test", "status": "active"}


def test_disable_sets_inactive_and_prints_undo():
    client, posts = fake([dict(KEY)])
    code, msg = disable.run("anthropic:apikey_8f2", enable=False, dry_run=False, client=client)
    assert code == 0
    (url, headers, body), = posts
    assert url == "https://api.anthropic.com/v1/organizations/api_keys/apikey_8f2"
    assert body == {"status": "inactive"} and headers["x-api-key"] == ADMIN
    assert "Undo with: keyring-scan enable anthropic:apikey_8f2" in msg and ADMIN not in msg


def test_enable_is_the_undo():
    client, posts = fake([dict(KEY, status="inactive")])
    code, msg = disable.run("anthropic:apikey_8f2", enable=True, dry_run=False, client=client)
    assert code == 0 and posts[0][2] == {"status": "active"}
    assert "Undo with: keyring-scan disable anthropic:apikey_8f2" in msg


def test_dry_run_changes_nothing():
    client, posts = fake([dict(KEY)])
    code, msg = disable.run("anthropic:apikey_8f2", enable=False, dry_run=True, client=client)
    assert code == 0 and posts == [] and msg.startswith("Dry run")


def test_already_in_state_is_a_no_op():
    client, posts = fake([dict(KEY, status="inactive")])
    code, msg = disable.run("anthropic:apikey_8f2", enable=False, dry_run=False, client=client)
    assert code == 0 and posts == [] and "already inactive" in msg


def test_archived_keys_are_left_alone():
    client, posts = fake([dict(KEY, status="archived")])
    code, _ = disable.run("anthropic:apikey_8f2", enable=True, dry_run=False, client=client)
    assert code == 2 and posts == []


def test_unknown_key_id():
    client, posts = fake([dict(KEY)])
    code, msg = disable.run("anthropic:apikey_nope", enable=False, dry_run=False, client=client)
    assert code == 2 and "No Anthropic key" in msg and posts == []


def test_api_refusal_says_nothing_changed():
    client, _ = fake([dict(KEY, status="inactive")], post_status=400, post_reply={"type": "error", "error": {"message": "org_api_key_limit_exceeded"}})
    code, msg = disable.run("anthropic:apikey_8f2", enable=True, dry_run=False, client=client)
    assert code == 1 and "nothing changed" in msg


def test_providers_without_a_reversible_switch_are_refused():
    for target in ("openai:key_1", "github:123"):
        code, msg = disable.run(target, enable=False, dry_run=False, client=None)
        assert code == 2 and "never deletes" in msg


def test_cli_disable_dry_run(monkeypatch, capsys):
    client, posts = fake([dict(KEY)])
    monkeypatch.setenv("ANTHROPIC_ADMIN_KEY", ADMIN)
    monkeypatch.setattr(cli.anthropic_keys, "AnthropicClient", lambda key: client)
    assert cli.main(["disable", "anthropic:apikey_8f2", "--dry-run"]) == 0
    assert "Dry run" in capsys.readouterr().out and posts == []
    assert cli.main(["disable", "openai:key_1"]) == 2

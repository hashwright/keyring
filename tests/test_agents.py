"""Agent/MCP config scanning. Fake keys are assembled at runtime so no key-shaped
string is ever stored in this repository."""

import json
import subprocess

from keyring_scan import agents, cli

OPENAI = "sk-" + "proj-" + "Ab3" * 15 + "Zq9x"
ANTHROPIC = "sk-" + "ant-" + "api03-" + "Xy7" * 12 + "w4E2"
GITHUB = "gh" + "p_" + "a1B2" * 9 + "k9Lm"
LOOKS_LIKE_BUT_ISNT = "sk-" + "short"  # too short to be a key


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def make_repo(tmp_path):
    repo = tmp_path / "app"
    (repo / ".claude").mkdir(parents=True)
    (repo / ".cursor").mkdir()
    (repo / "node_modules" / "pkg" / ".claude").mkdir(parents=True)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    # Committed: a key captured in an "always allow" command.
    (repo / ".claude" / "settings.local.json").write_text(json.dumps(
        {"permissions": {"allow": [f"Bash(export OPENAI_API_KEY={OPENAI} && python run.py)"]}}, indent=2), encoding="utf-8")
    git(repo, "add", "-f", ".claude/settings.local.json")  # -f: many global gitignores already exclude it
    git(repo, "commit", "-qm", "oops")
    # Untracked and not ignored: MCP env with two keys.
    (repo / ".cursor" / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": GITHUB, "ANTHROPIC_API_KEY": ANTHROPIC}}}}, indent=2), encoding="utf-8")
    # Ignored: same key again in .mcp.json, which is gitignored.
    (repo / ".gitignore").write_text(".mcp.json\n", encoding="utf-8")
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"x": {"env": {"K": ANTHROPIC, "N": LOOKS_LIKE_BUT_ISNT}}}}), encoding="utf-8")
    # Vendored dependency: skipped.
    (repo / "node_modules" / "pkg" / ".claude" / "settings.json").write_text(OPENAI, encoding="utf-8")
    # A non-agent file with a key: out of scope for this command.
    (repo / "notes.txt").write_text(OPENAI, encoding="utf-8")
    return repo


def test_finds_keys_ranks_committed_first_and_never_prints_them(tmp_path):
    repo = make_repo(tmp_path)
    result = agents.scan([str(repo)])
    states = [(f["provider"], f["git"]) for f in result["findings"]]
    assert states[0] == ("OpenAI", "tracked")
    assert set(states) == {("OpenAI", "tracked"), ("GitHub", "untracked"), ("Anthropic", "untracked"), ("Anthropic", "ignored")}
    assert result["findings"][0]["context"] == "inside a saved 'always allow' command"
    assert result["findings"][0]["hint"] == "sk-proj-..." + OPENAI[-4:]
    text = agents.to_text(result) + json.dumps(result)
    for secret in (OPENAI, ANTHROPIC, GITHUB):
        assert secret not in text
    assert "1 COMMITTED to git" in text


def test_skips_vendored_dirs_and_non_agent_files(tmp_path):
    repo = make_repo(tmp_path)
    files = agents.scan([str(repo)])["files_checked"]
    assert not any("node_modules" in f for f in files)
    assert not any(f.endswith("notes.txt") for f in files)


def test_short_lookalikes_are_not_keys():
    hits = [p for p, pattern in agents.PATTERNS if pattern.search(LOOKS_LIKE_BUT_ISNT)]
    assert hits == []


def test_clean_folder(tmp_path):
    result = agents.scan([str(tmp_path)])
    assert result["findings"] == []
    assert "No agent/MCP config files found" in agents.to_text(result)


def test_cli_exit_codes(tmp_path, capsys):
    repo = make_repo(tmp_path)
    assert cli.main(["agents", str(repo)]) == 3
    out = capsys.readouterr().out
    assert "COMMITTED" in out and OPENAI not in out
    clean = tmp_path / "clean"
    clean.mkdir()
    assert cli.main(["agents", str(clean), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []

"""ACCESS.md promises to list every API call. This test keeps that promise honest."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CODE_PATH = re.compile(r'f?"(/(?:orgs|repos|organization|organizations|app|app-manifests)/?[^"?]*)"')
DOC_PATH = re.compile(r"`(?:GET|POST) (/[^`?\s]+)")


def normalize(path: str) -> str:
    path = re.sub(r"^/v1", "", path)
    return re.sub(r"\{[^}]*\}", "{}", path)


def test_every_api_call_in_the_code_is_documented():
    code = set()
    for file in (ROOT / "src" / "keyring_scan").glob("*.py"):
        code |= {normalize(p) for p in CODE_PATH.findall(file.read_text(encoding="utf-8"))}
    documented = {normalize(p) for p in DOC_PATH.findall((ROOT / "ACCESS.md").read_text(encoding="utf-8"))}
    assert code, "no API paths found in the code: the regex is broken"
    missing = code - documented
    assert not missing, f"API calls missing from ACCESS.md: {sorted(missing)}"

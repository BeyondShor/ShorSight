"""Repo provenance -> clickable occurrence deep links."""
import json
import os
import subprocess
import tempfile

from shorsight.cbom import build_cbom
from shorsight.knowledge.base import default_knowledge_base
from shorsight.model import AssetType, Finding, Location
from shorsight.sources import remote_to_web, resolve_target


def test_remote_to_web_normalisation():
    assert remote_to_web("https://github.com/o/r.git") == ("https://github.com/o/r", "github")
    assert remote_to_web("git@github.com:o/r.git") == ("https://github.com/o/r", "github")
    assert remote_to_web("ssh://git@bitbucket.org/t/p.git") == ("https://bitbucket.org/t/p", "bitbucket")
    assert remote_to_web("https://gitlab.com/o/r")[1] == "gitlab"
    assert remote_to_web("https://codeberg.org/o/r")[1] == "gitea"
    assert remote_to_web("https://example.com/o/r")[1] == "other"
    assert remote_to_web(None) == (None, None)
    assert remote_to_web("/local/path") == (None, None)


def test_cbom_emits_provenance_for_web_source():
    kb = default_knowledge_base()
    f = Finding(raw="EVP_sha256", asset_type=AssetType.ALGORITHM,
                algorithm=kb.by_canonical("SHA-256"), evidence="EVP_sha256()",
                location=Location(file="src/x.c", line=42, source="repo"))
    sources = [{"label": "repo", "kind": "repository",
                "web_url": "https://github.com/o/r", "host": "github",
                "commit": "abc123", "path_prefix": ""}]
    cbom = build_cbom([f], "repo", sources=sources)
    prov = [json.loads(p["value"]) for p in cbom["metadata"]["properties"]
            if p["name"] == "crypto:provenance"]
    assert prov and prov[0]["webUrl"] == "https://github.com/o/r"
    assert prov[0]["commit"] == "abc123"


def test_local_git_checkout_provenance():
    with tempfile.TemporaryDirectory() as d:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        for cmd in (["git", "init", "-q"],
                    ["git", "remote", "add", "origin", "https://github.com/o/r.git"]):
            subprocess.run(cmd, cwd=d, env=env, check=True)
        open(os.path.join(d, "a.py"), "w").close()
        subprocess.run(["git", "add", "."], cwd=d, env=env, check=True)
        subprocess.run(["git", "commit", "-qm", "x"], cwd=d, env=env, check=True)
        t = resolve_target(d)
        assert t.web_url == "https://github.com/o/r"
        assert t.host == "github" and t.commit and len(t.commit) == 40

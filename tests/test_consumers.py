import json

from portunus import Registry, mcp_server
from portunus.cli import main


def test_legacy_consumer_metadata_round_trip(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"ref": {"name": "ref", "sm_name": "key"}}))
    registry = Registry(path)
    assert registry.require("ref").consumers == []
    registry.set_state("ref", "enabled")
    assert "consumers" not in json.loads(path.read_text())["ref"]
    registry.add_consumer("ref", "daemon", kind="daemon", via="env:KEY")
    registry.add("ref", "key")
    assert Registry(path).require("ref").consumers == [
        {"name": "daemon", "kind": "daemon", "via": "env:KEY"},
    ]


def test_consumer_queries_and_host_specific_removal(home, capsys):
    registry = Registry()
    registry.add("claude-code-oauth", "claude-code-oauth", related=["another"])
    registry.add("another", "another")
    assert main(["consumers", "add", "claude-code-oauth", "multica-daemon", "--kind", "daemon"]) == 0
    assert main(["consumers", "add", "claude-code-oauth", "heimdall-probe", "--host", "host-b"]) == 0
    assert "heimdall-probe" in capsys.readouterr().out
    assert main(["consumers", "claude-code-oauth", "--json"]) == 0
    assert {c["name"] for c in json.loads(capsys.readouterr().out)} == {
        "multica-daemon", "heimdall-probe",
    }

    assert mcp_server.portunus_consumers_add("another", "heimdall", host="example-host")["consumers"]
    assert main(["uses", "heimdall", "--json"]) == 0
    assert [r["name"] for r in json.loads(capsys.readouterr().out)] == [
        "another", "claude-code-oauth",
    ]
    assert [r["name"] for r in mcp_server.portunus_uses("heimdall", host="host-b")] == [
        "claude-code-oauth",
    ]
    assert main(["impact", "claude-code-oauth", "--json"]) == 0
    nodes = json.loads(capsys.readouterr().out)["nodes"]
    assert nodes[0]["consumers"][0]["name"] == "multica-daemon"
    assert nodes[1]["consumers"][0]["name"] == "heimdall"
    assert main(["consumers", "rm", "claude-code-oauth", "heimdall-probe", "--host", "example-host"]) == 0
    assert len(mcp_server.portunus_consumers("claude-code-oauth")["consumers"]) == 2
    assert main(["consumers", "rm", "claude-code-oauth", "heimdall-probe", "--host", "host-b"]) == 0
    assert mcp_server.portunus_consumers_rm("claude-code-oauth", "multica-daemon")["consumers"] == []


def test_crawl_consumer_requires_confirmation(home, capsys):
    registry = Registry()
    registry.add("key", "key", repo="org/app", source_files=["compose.yml"],
                 injected_as={"prod": "env:APP_KEY"})
    assert main(["crawl", "--json"]) == 0
    proposal = json.loads(capsys.readouterr().out)[0]["suggested"]["consumers"]
    assert proposal == [{"name": "org/app", "kind": "repo", "via": "env:APP_KEY"}]
    assert Registry().require("key").suggested == {}
    assert "error" in mcp_server.portunus_suggest_metadata(
        "key", consumers=[{"name": "bad", "via": "raw", "value": "invalid field"}],
    )
    assert mcp_server.portunus_suggest_metadata("key", consumers=proposal)["suggested_fields"] == [
        "consumers",
    ]
    assert Registry().require("key").consumers == []
    registry.add_consumer("key", "org/app", kind="repo", via="exec")
    assert main(["metadata", "confirm", "key", "consumers"]) == 0
    ref = Registry().require("key")
    assert ref.consumers == [{"name": "org/app", "kind": "repo", "via": "exec"}]
    assert ref.suggested == {}

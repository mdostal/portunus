"""PANT-3856: saving asks for a description and purpose, suggests host/user
tags for a machine login, and `portunus reg missing` lists every entry an
agent would not find by search."""
import json

import pytest

from portunus import describe
from portunus.cli import main
from portunus.registry import Reference

SECRET = "s3kr3t-describe-0xBEEF"


def _ref(**kw):
    base = dict(name="sudo-pw", sm_name="demo-sudo-pw")
    base.update(kw)
    return Reference(**base)


def test_missing_fields_and_attention():
    assert describe.missing_fields(_ref()) == ["description", "purpose"]
    full = _ref(description="sudo password", purpose="admin commands", tags={"host": "m"})
    assert describe.missing_fields(full) == []
    assert not describe.needs_attention(full)
    # A described login with no tags still needs host/user to tell it apart.
    assert describe.needs_attention(_ref(description="d", purpose="p"))
    # A described non-login entry without tags is fine.
    assert not describe.needs_attention(_ref(name="stripe-key", sm_name="stripe",
                                             description="d", purpose="p"))


def test_suggested_tags_for_logins_only():
    tags = describe.suggested_tags(_ref(), env={"USER": "mat"}, hostname="hive.local")
    assert tags == {"host": "hive", "user": "mat"}
    assert describe.suggested_tags(_ref(tags={"host": "x", "user": "y"}),
                                   env={"USER": "mat"}, hostname="hive") == {}
    assert describe.suggested_tags(_ref(name="stripe-key", sm_name="stripe"),
                                   env={"USER": "mat"}, hostname="hive") == {}


def test_fix_command_keeps_existing_tags():
    ref = _ref(tags={"env": "prod"})
    cmd = describe.fix_command(ref, {"host": "hive"})
    assert cmd.startswith("portunus retag sudo-pw")
    assert '--description "<description>"' in cmd
    assert '--purpose "<purpose>"' in cmd
    assert "--tags env=prod,host=hive" in cmd


def _drop(home, name, *extra):
    value_file = home / "value.txt"
    value_file.write_text(SECRET + "\n")
    return main(["drop", name, f"demo-{name}", "--value-file", str(value_file), *extra])


def test_reg_missing_lists_undescribed(home, capsys, monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    assert _drop(home, "sudo-pw") == 0
    assert _drop(home, "stripe-key", "--description", "Stripe key", "--purpose", "billing") == 0
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err
    # Saving without a description warns, with the fix.
    assert "note: sudo-pw has no description and purpose" in captured.err
    assert "portunus reg missing" in captured.err

    assert main(["reg", "missing"]) == 0
    out = capsys.readouterr().out
    assert "sudo-pw" in out and "stripe-key" not in out
    assert "portunus retag sudo-pw" in out

    assert main(["reg", "missing", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in rows] == ["sudo-pw"]
    assert rows[0]["missing"] == ["description", "purpose"]
    assert rows[0]["suggested_tags"]["user"] == "tester"


def test_reg_missing_when_all_described(home, capsys, monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    assert _drop(home, "stripe-key", "--description", "Stripe key", "--purpose", "billing") == 0
    capsys.readouterr()
    assert main(["reg", "missing"]) == 0
    assert "every entry has a description and a purpose" in capsys.readouterr().out


def test_drop_at_a_terminal_asks_and_suggests_tags(home, capsys, monkeypatch):
    monkeypatch.delenv("PORTUNUS_BACKEND", raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("socket.gethostname", lambda: "hive.local")
    answers = iter(["sudo password for hive", "admin commands", ""])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert _drop(home, "sudo-pw") == 0
    captured = capsys.readouterr()
    assert "note:" not in captured.err
    from portunus.registry import Registry
    ref = Registry().require("sudo-pw")
    assert ref.description == "sudo password for hive"
    assert ref.purpose == "admin commands"
    assert ref.tags == {"host": "hive", "user": "tester"}

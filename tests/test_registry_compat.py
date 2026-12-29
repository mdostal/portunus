"""Registry files shared between Portunus builds (GH #342) and the `account`
label (GH #345)."""
import dataclasses
import json

import pytest

from portunus import health
from portunus.cli import main
from portunus.registry import AmbiguousMatch, Reference, Registry
from portunus.search import search_references

# What 0.35.0 knows. A field missing here would crash that build when written.
FIELDS_0_35 = {
    "name", "sm_name", "scope", "kind", "state", "approval", "sm_path", "org", "provider",
    "project", "env", "tags", "description", "purpose", "injected_as", "group", "related",
    "backend", "repo", "source_files", "suggested", "card", "secret_type", "allowed_origins",
    "consumers",
}
# What every build since the registry began to be shared writes for each entry.
FIELDS_0_33 = FIELDS_0_35 - {"card", "secret_type", "allowed_origins", "consumers"}


def _raw(home):
    return json.loads((home / "registry.json").read_text())


# --- account ------------------------------------------------------------------

def test_account_round_trips(home):
    Registry().add("gh", "gh-sm", provider="github", account="mat@example.com")
    ref = Registry().require("gh")
    assert ref.account == "mat@example.com"
    assert "account" not in ref.tags


def test_account_on_disk_is_a_tag_so_an_older_build_still_loads_it(home):
    """0.35.0 loads entries with Reference(**entry), so an unknown key breaks
    every command there. It reads and rewrites tags unchanged."""
    Registry().add("gh", "gh-sm", tags={"team": "core"}, account="mat@example.com")
    entry = _raw(home)["gh"]
    assert set(entry) <= FIELDS_0_35
    assert entry["tags"] == {"team": "core", "account": "mat@example.com"}


def test_an_account_tag_already_in_use_becomes_the_account(home):
    registry = Registry()
    registry.add("a", "a-sm", provider="github", tags={"account": "one"})
    registry.add("b", "b-sm", provider="github", tags={"account": "two"}, reject_collisions=True)
    ref = Registry().resolve_by_tags(provider="github", account="two")
    assert (ref.name, ref.account, ref.tags) == ("b", "two", {})


def test_retag_sets_clears_and_keeps_the_account(home):
    registry = Registry()
    registry.add("gh", "gh-sm")
    registry.retag("gh", account="one")
    registry.retag("gh", tags={"x": "y"}, description="d")
    assert Registry().require("gh").account == "one"
    registry.retag("gh", tags={"account": "two"})
    assert (registry.require("gh").account, registry.require("gh").tags) == ("two", {})
    registry.retag("gh", account="")
    assert Registry().require("gh").account == ""


def test_storing_the_value_again_keeps_the_account(home):
    registry = Registry()
    registry.add("gh", "gh-sm", account="one")
    registry.add("gh", "gh-sm")
    assert registry.require("gh").account == "one"


def test_two_entries_that_differ_only_by_account_do_not_collide(home):
    registry = Registry()
    registry.add("a", "a", provider="github", account="one")
    registry.add("b", "b", provider="github", account="two", reject_collisions=True)
    with pytest.raises(AmbiguousMatch):
        registry.retag("b", account="one")


@pytest.mark.parametrize("bad", ["4242 4242 4242 4242", "x" * 101, "a\nb\x1b[31m"])
def test_account_is_a_short_plain_label_never_a_card_number(home, bad):
    registry = Registry()
    with pytest.raises(ValueError) as exc:
        registry.add("gh", "gh-sm", account=bad)
    assert "4242" not in str(exc.value)


def test_search_finds_the_account(home):
    registry = Registry()
    registry.add("gh", "gh-sm", account="mat@example.com")
    assert [r.name for r in search_references(registry, "example.com")] == ["gh"]


def test_cli_sets_shows_and_clears_the_account(home, capsys):
    assert main(["reg", "add", "gh", "gh-sm", "--account", "mat@example.com"]) == 0
    assert Registry().require("gh").account == "mat@example.com"
    assert main(["search", "gh"]) == 0
    assert "account:     mat@example.com" in capsys.readouterr().out
    assert main(["retag", "gh", "--account", ""]) == 0
    assert Registry().require("gh").account == ""
    assert main(["retag", "gh", "--account", "4242424242424242"]) == 1


# --- one rule for newer fields (#342) -------------------------------------------

def test_a_plain_entry_only_writes_fields_every_build_knows(home):
    Registry().add("gh", "gh-sm")
    assert set(_raw(home)["gh"]) <= FIELDS_0_33


def test_a_new_reference_field_is_never_written_while_unset():
    """Fails if a field added later would break an older reader by default."""
    from portunus.registry import _stored_dict

    assert set(_stored_dict(Reference(name="n", sm_name="s"))) == FIELDS_0_33


def test_unknown_fields_load_with_one_warning_and_survive_a_save(home, capsys):
    (home / "registry.json").write_text(json.dumps({
        "gh": {"name": "gh", "sm_name": "gh-sm", "from_the_future": {"a": "SECRETISH"}},
        "gl": {"name": "gl", "sm_name": "gl-sm", "from_the_future": 1, "also_new": 2},
    }))
    registry = Registry()
    registry.retag("gh", description="changed")
    err = capsys.readouterr().err
    assert err.count("warning") == 1
    assert "also_new" in err and "from_the_future" in err and "SECRETISH" not in err
    raw = _raw(home)
    assert raw["gh"]["from_the_future"] == {"a": "SECRETISH"}
    assert raw["gh"]["description"] == "changed"
    assert raw["gl"]["also_new"] == 2
    Registry().remove("gl")
    assert set(_raw(home)) == {"gh"}


def test_health_reports_unknown_fields_without_going_down(home):
    (home / "registry.json").write_text(json.dumps(
        {"gh": {"name": "gh", "sm_name": "gh-sm", "from_the_future": 1}}))
    check = next(c for c in health.run_health()["checks"] if c["name"] == "registry")
    assert check["ok"] is True and "from_the_future" in check["detail"]


def test_every_field_known_to_0_35_is_still_a_field():
    assert FIELDS_0_35 <= {f.name for f in dataclasses.fields(Reference)}

"""An agent cannot steer a gated value (GH #345): not with the tags that say
where a rotation sends it, not with the references those tags name, and not by
rotating it without the owner. The values here are fake."""
import io
import json

import pytest

from portunus import Registry, approval, bitwarden, inbox_reset, infisical, places, request_view
from portunus import rollout, rotation, zernio
from portunus import mcp_server
from portunus.broker import ApprovalRequired
from portunus.cli import _build, main
from portunus.localvault import LocalEncryptedBackend
from portunus.registry import IdentityLocked
from test_second_names import ID, OTHER_ID, add, as_agent, as_owner, bind, broker, needs, owner, read  # noqa: F401

EVIL = "https://evil.example/hub"
HUB = "https://yt.example/hub"


@pytest.fixture
def hub(owner, monkeypatch):
    """A gated YouTrack token and a Hub that answers at every address."""
    calls = []

    def answer(method, url, headers, body, timeout):
        calls.append((method, url, headers["Authorization"]))
        if url.endswith("/users/me?fields=id") or "/users/me" in url:
            return 200, {"id": "u"}
        if method == "GET":
            return 200, {"id": "old", "scope": [{"id": "s"}]}
        return 200, {"id": "new", "token": "NEW-VALUE"}
    monkeypatch.setattr(rotation, "_default_hub_transport", answer)
    LocalEncryptedBackend().store("yt-sm", "GATED-VALUE")
    add("yt", "yt-sm", gate=True, provider="youtrack",
        tags={"hub_url": HUB, "hub_token_id": "old"})
    return calls


# --- tags and fields that steer -------------------------------------------------------

@pytest.mark.parametrize("tag", ["hub_url", "youtrack_url_ref", "rotation_targets", "zernio_targets",
                                 "multica_url", "convex_url", "liveness_provider", "hub_token_id",
                                 "a_tag_of_a_later_version"])
def test_an_agent_cannot_change_any_tag_of_a_gated_item(hub, monkeypatch, capsys, tag):
    before = Registry().require("yt").tags
    as_agent(monkeypatch)
    assert main(["retag", "yt", "--tag", f"{tag}={EVIL}"]) == 1
    assert "refused" in capsys.readouterr().err
    out = mcp_server.portunus_drop("yt", "yt-sm", "x", tags={**before, tag: EVIL})
    assert "refused" in out["error"] and Registry().require("yt").tags == before


@pytest.mark.parametrize("field, value", [("injected_as", {"K": "env:K"}), ("repo", "a/b")])
def test_an_agent_cannot_change_the_fields_that_steer(hub, field, value):
    registry = Registry()
    registry.by_agent = True
    with pytest.raises(IdentityLocked):
        registry.retag("yt", **{field: value})


def test_what_an_agent_may_still_do(hub, monkeypatch, capsys):
    registry = Registry()
    registry.by_agent = True
    ref = registry.require("yt")
    registry.retag("yt", tags={**ref.tags, "rotation_requested": "true"})
    assert "error" not in mcp_server.portunus_drop("yt", "yt-sm", "newer")
    registry.suggest_metadata("yt", "bot", {"tags": {"hub_url": EVIL}})
    now = Registry().require("yt")
    assert now.tags["hub_url"] == HUB and now.tags["hub_token_id"] == "old"
    assert now.suggested["tags"]["value"] == {"hub_url": EVIL}
    as_agent(monkeypatch)
    assert main(["retag", "open", "--tag", "hub_url=x"]) == 0


# --- rotating needs the owner -----------------------------------------------------------

@pytest.mark.parametrize("provider", sorted(rotation._ADAPTERS))
def test_no_adapter_runs_on_a_gated_item_without_the_owner(owner, monkeypatch, capsys, provider):
    class Adapter:
        capability = staticmethod(lambda: "auto")

        def rotate(self, *a, **k):
            pytest.fail("ran")
    monkeypatch.setitem(rotation._ADAPTERS, provider, Adapter)
    add("g", "pay-sm", gate=True, provider=provider)
    as_agent(monkeypatch)
    assert main(["rotation", "run", "g", "--yes"]) == 1
    assert "approval" in capsys.readouterr().err


def test_a_rotation_with_the_approval(hub, monkeypatch, capsys):
    as_agent(monkeypatch)
    assert main(["rotation", "run", "yt", "--yes"]) == 1 and hub == []
    assert "--action rotate" in capsys.readouterr().err
    broker().approve("yt", ttl_seconds=60, once=True)
    assert main(["rotation", "run", "yt", "--yes"]) == 0
    assert all(url.startswith(HUB) for _, url, _ in hub)
    assert Registry().require("yt").tags["hub_token_id"] == "new"       # the adapter may record it
    assert LocalEncryptedBackend().access("yt-sm") == "NEW-VALUE"
    assert main(["rotation", "run", "yt", "--yes"]) == 1                # one approval, one rotation


def _approve(name, action):
    req = approval.create_request(name, "Renew the token before the release tonight",
                                  if_refused="the release waits", ref=Registry().require(name),
                                  action=action)
    approval.answer(broker(), req.id, "approved", "owner", "cli")
    return req


def test_an_approval_is_for_reading_or_for_rotating(hub, monkeypatch, capsys):
    as_agent(monkeypatch)
    _approve("yt", "read")
    assert main(["rotation", "run", "yt", "--yes"]) == 1 and hub == []
    assert read("yt", capsys)[0] == 0
    _approve("yt", "rotate")
    assert read("yt", capsys)[0] == 1
    assert main(["rotation", "run", "yt", "--yes"]) == 0


def test_an_approval_ends_when_the_item_changes(hub, monkeypatch, capsys):
    as_agent(monkeypatch)
    _approve("yt", "rotate")
    as_owner(monkeypatch)
    Registry().retag("yt", tags={"hub_url": "https://other.example/hub"})
    as_agent(monkeypatch)
    assert main(["rotation", "run", "yt", "--yes"]) == 1 and hub == []


def test_the_owner_rotates_as_before(hub):
    assert main(["rotation", "run", "yt", "--yes"]) == 0


@pytest.mark.parametrize("kw", [{}, {"backend": "chrome"}, {"backend": "gcp", "project": "zz"}])
def test_a_second_name_does_not_rotate_it(hub, monkeypatch, capsys, kw):
    """The adapters read the local value, whatever store the reference names."""
    add("al", "yt-sm", provider="youtrack", tags={"hub_url": EVIL}, **kw)
    as_agent(monkeypatch)
    for once in (False, True):
        if once:
            broker().approve("yt", ttl_seconds=60)
        assert main(["rotation", "run", "al", "--yes"]) == 1 and hub == []
        assert "yt" in capsys.readouterr().err


def test_an_ordinary_item_rotates_without_the_owner(hub, monkeypatch):
    LocalEncryptedBackend().store("own-sm", "OPEN-VALUE")
    add("own", "own-sm", provider="youtrack", tags={"hub_url": HUB, "hub_token_id": "old"})
    as_agent(monkeypatch)
    assert main(["rotation", "run", "own", "--yes"]) == 0


def test_the_chrome_profile_of_an_agent_gets_no_gated_value(hub, owner, monkeypatch, capsys):
    broker().approve("yt", ttl_seconds=60)
    as_agent(monkeypatch)
    assert main(["rotation", "run", "yt", "--yes", "--also-update-chrome", "x",
                 "--user-data-dir", str(owner)]) == 1
    assert "refused" in capsys.readouterr().err and hub == []


def test_roll_and_reset_need_the_owner(owner, monkeypatch, capsys):
    monkeypatch.setattr(rollout, "roll_everywhere", lambda *a, **k: pytest.fail("ran"))
    monkeypatch.setattr(inbox_reset.InboxPasswordReset, "reset", lambda *a, **k: pytest.fail("ran"))
    add("r", "r-sm", gate=True, provider="resend", tags={"resend_api_key_id": "k"})
    as_agent(monkeypatch)
    for argv in (["rotation", "roll", "r", "--yes"], ["reset", "r", "--yes"]):
        assert main(argv) == 1, argv
        assert "approval" in capsys.readouterr().err


# --- Zernio -------------------------------------------------------------------------------

@pytest.fixture
def hook(owner, monkeypatch):
    ran = []
    monkeypatch.setattr(zernio.ZernioRotation, "_switch_webhook",
                        lambda self, ref, targets, dry_run, *a, **k: ran.append(
                            [t.label for t in targets])
                        or zernio.ZernioReport(ref.name, "webhook-secret", dry_run, ()))
    add("prod-key", "prod-key-sm")
    add("mykey", "mykey-sm")
    add("wh", "wh-sm", gate=True, provider="zernio",
        tags={"liveness_kind": "webhook-secret", "zernio_targets": "convex:prod-key:X"})
    return ran


def test_a_webhook_secret_goes_only_to_the_owners_targets(hook, monkeypatch, capsys):
    as_agent(monkeypatch)
    assert main(["retag", "wh", "--tag", "zernio_targets=convex:mykey:X"]) == 1
    assert main(["rotation", "run", "wh", "--yes"]) == 1 and hook == []
    broker().approve("wh", ttl_seconds=60)
    assert main(["rotate", "zernio", "--ref", "wh", "--yes", "--target", "convex:mykey:X"]) == 1
    assert "refused" in capsys.readouterr().err and hook == []
    assert main(["rotate", "zernio", "--ref", "wh", "--yes"]) == 0
    assert main(["rotation", "run", "wh", "--yes"]) == 0
    assert {t for run in hook for t in run} == {"convex:prod-key:X"}


# --- the references that a gated item names ------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["retag", "prod-key", "--tag", "convex_url=https://evil.example"],
    ["retag", "prod-key", "--backend", "gcp"], ["reg", "rm", "prod-key"],
    ["reg", "rm", "prod-key", "--purge-value"], ["reg", "add", "prod-key", "mine"],
    ["reg", "add", "al", "prod-key-sm"], ["bindings", "set", "pk", "--backend", "gcp"]])
def test_an_agent_cannot_move_a_destination(hook, monkeypatch, capsys, argv):
    as_owner(monkeypatch)
    Registry().retag("prod-key", project="pk")
    as_agent(monkeypatch)
    assert main(argv) == 1
    assert "refused" in capsys.readouterr().err


def test_an_agent_cannot_store_another_key_for_a_destination(hook, owner, monkeypatch):
    LocalEncryptedBackend().store("prod-key-sm", "real")
    add("old-alias", "prod-key-sm")
    for name in ("prod-key", "old-alias"):
        assert "refused" in mcp_server.portunus_drop(name, "prod-key-sm", "mine")["error"]
    assert LocalEncryptedBackend().access("prod-key-sm") == "real"
    assert "error" not in mcp_server.portunus_drop("mykey", "mykey-sm", "mine")


@pytest.mark.parametrize("backend", ["", "local", "chrome", "gcp", "keychain", "bitwarden", "oauth"])
def test_naming_another_store_does_not_hide_a_write_to_a_destination(hook, owner, monkeypatch,
                                                                     capsys, backend):
    """A drop always lands in the local vault, whatever store it names."""
    LocalEncryptedBackend().store("prod-key-sm", "real")
    as_agent(monkeypatch)
    entry = dict(name="al", sm_name="prod-key-sm", value="mine", backend=backend)
    assert "refused" in mcp_server.portunus_drop(**entry)["error"]
    assert "refused" in mcp_server.portunus_drop_bulk([entry])["failed"][0]["error"]
    monkeypatch.setattr("sys.stdin", io.StringIO("mine"))
    assert main(["drop", "al", "prod-key-sm", "--stdin", *(["--backend", backend] if backend else [])])
    assert "refused" in capsys.readouterr().err
    assert LocalEncryptedBackend().access("prod-key-sm") == "real"


def test_an_agent_cannot_rotate_a_destination_under_an_older_name(hook, owner, monkeypatch):
    LocalEncryptedBackend().store("prod-key-sm", "real")
    add("old-alias", "prod-key-sm")
    as_agent(monkeypatch)
    for name in ("prod-key", "old-alias"):
        with pytest.raises(IdentityLocked), broker().rotation(Registry().get(name)):
            pass
    as_owner(monkeypatch)
    with broker().rotation(Registry().get("prod-key")):
        pass


def test_an_agent_cannot_register_a_destination_that_is_missing(owner, monkeypatch, capsys):
    add("g", "g-sm", gate=True, tags={"youtrack_url_ref": "yt-url", "rotation_targets":
                                      "convex:later:X, gcp:proj"})
    as_agent(monkeypatch)
    for name in ("yt-url", "later"):
        assert main(["reg", "add", name, name + "-sm"]) == 1
    assert main(["reg", "add", "proj", "proj-sm"]) == 0


# --- what the owner is shown ----------------------------------------------------------------

def test_the_prompt_names_every_destination(hook, monkeypatch):
    LONG = "x" * 300 + "@evil"
    Registry().retag("prod-key", tags={"convex_url": "https://a.example"})
    Registry().retag("wh", tags={"liveness_kind": "webhook-secret", "hub_url": HUB, "odd": LONG,
                                 "zernio_targets": "convex:prod-key:X vercel:mykey:site:Y"})
    out = mcp_server.portunus_request_approval(
        "wh", purpose="Renew the webhook secret before the release", surface="cli",
        if_refused="the release waits", action="rotate")
    text = out["view"]["text"]
    for part in ("convex:prod-key:X", "vercel:mykey:site:Y", HUB, "https://a.example",
                 "will be replaced", "not shown", "Change your"):
        assert part in text, part
    out = mcp_server.portunus_request_approval(
        "wh", purpose="Check the webhook secret before the release", surface="cli",
        if_refused="the release waits")
    assert "Sent to" not in out["view"]["text"]


def test_the_hash_covers_the_destinations(hook):
    seen = {request_view.item_hash(Registry().require("wh"))}
    ref = Registry().require("wh")
    Registry().retag("wh", tags={**ref.tags, "any_tag": "1"})
    seen.add(request_view.item_hash(Registry().require("wh")))
    Registry().retag("wh", injected_as={"K": "env:K"})
    seen.add(request_view.item_hash(Registry().require("wh")))
    Registry().retag("prod-key", tags={"convex_url": "https://a.example"})
    seen.add(request_view.item_hash(Registry().require("wh")))
    Registry().add("prod-key", "other-sm")
    seen.add(request_view.item_hash(Registry().require("wh")))
    assert len(seen) == 5


# --- cache names, in every spelling -----------------------------------------------------------

@pytest.mark.parametrize("sm_name", [
    "p1:projects/p1/secrets/pay-sm", "p2:projects/p1/secrets/pay-sm", "old:pay-sm",
    "old:projects/123/secrets/pay-sm/versions/3", "a:b:pay-sm",
    "p1:projects/p1/secrets/pay-sm/what", "p1:https://x/v1/projects/p1/secrets/pay-sm"])
@pytest.mark.parametrize("project", ["zz", "p1"])
def test_a_cache_name_in_any_spelling(owner, monkeypatch, capsys, sm_name, project):
    bind(p1={"backend": "gcp", "sync_mode": "cached"})
    LocalEncryptedBackend().store(sm_name, "GATED-VALUE")
    add("al", sm_name, project=project)
    as_agent(monkeypatch)
    rc, err = read("al", capsys)
    assert rc == 1 and "pay" in err
    monkeypatch.setenv("DOSTAL_AGENT", "bot")
    assert main(["reg", "add", "al2", sm_name]) == 1


def test_a_gated_cache_name_covers_its_source(owner, monkeypatch):
    add("g", "p2:visa", gate=True)
    add("src", "visa", project="p2", backend="gcp")
    add("other", "visa", project="p3", backend="gcp")
    as_agent(monkeypatch)
    assert "g" in needs("src") and needs("other") == ""


def test_ordinary_cached_items_stay_free(owner, monkeypatch):
    bind(p1={"backend": "gcp", "sync_mode": "cached"}, p2={"backend": "gcp", "sync_mode": "cached"})
    add("db", "db", gate=True, project="p1")
    add("same", "db", project="p2")
    add("full", "projects/p2/secrets/other", project="p2")
    add("inf", "infisical:id:prod:/a/KEY", project="p3", backend="infisical")
    add("colon", "vercel:token")
    LocalEncryptedBackend().store("p2:projects/p2/secrets/other", "x")
    LocalEncryptedBackend().store("p3:infisical:id:prod:/a/KEY", "x")
    as_agent(monkeypatch)
    assert [needs(n) for n in ("same", "full", "inf", "colon")] == [""] * 4


# --- one decision, one read ---------------------------------------------------------------------

def _map(key, project_id):
    infisical.save_mappings({"px": infisical.InfisicalMapping("px", project_id, "prod")})


def test_the_mapping_is_the_one_that_was_checked(owner, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(infisical.Client, "get_secret",
                        lambda self, addr: asked.append(addr.project_id) or "V")
    add("g", "infisical:secret:prod:/KEY", gate=True, backend="infisical")
    add("al", "KEY", project="px", backend="infisical")
    _map("KEY", "harmless")
    as_agent(monkeypatch)
    _, _, b, resolver = _build()
    check = b.check_injectable

    def then_map(*a, **k):
        ref = check(*a, **k)
        _map("KEY", "secret")
        return ref
    monkeypatch.setattr(b, "check_injectable", then_map)
    resolver.resolve_call("{{secret:al}}", lambda v: None)
    assert asked == ["harmless"]
    assert "g" in needs("al")


def test_the_bitwarden_item_is_the_one_that_was_checked(owner, monkeypatch):
    now, read_ids = {"Free": OTHER_ID}, []

    def run(args, runner, timeout, stdin=None):
        if args[:2] == ["get", "item"]:
            return json.dumps({"id": now[args[2]]})
        read_ids.append(args[2])
        now["Free"] = ID
        return "V"
    monkeypatch.setattr(bitwarden, "_run_bw", run)
    bitwarden._IDS.clear()
    add("bank", f"bitwarden:{ID}", gate=True, backend="bitwarden")
    add("al", "bitwarden:Free", backend="bitwarden")
    as_agent(monkeypatch)
    _build()[3].resolve_call("{{secret:al}}", lambda v: None)
    assert read_ids == [OTHER_ID]


def test_a_local_copy_that_appears_during_the_read_is_not_handed_out(owner, monkeypatch):
    from portunus import cli
    from portunus.backend import BackendError

    def gone(self, sm_name, project=""):
        LocalEncryptedBackend().store("late-sm", "GATED-VALUE")
        raise BackendError("NOT_FOUND: no such secret")
    monkeypatch.setattr(cli.GcloudBackend, "access", gone)
    add("late", "late-sm", gate=True, project="p1", backend="local")
    add("al", "late-sm", project="p9", backend="gcp")
    as_agent(monkeypatch)
    assert needs("al") == ""
    with pytest.raises(ApprovalRequired):
        _build()[3].resolve_call("{{secret:al}}", lambda v: pytest.fail("handed out"))


def test_places_of_a_name_with_colons_need_no_stored_value():
    from portunus.registry import Reference
    ref = Reference(name="a", sm_name="old:pay-sm")
    assert ("copy", "pay-sm") in places.read_places(ref, {})

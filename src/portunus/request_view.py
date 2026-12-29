"""One description of a request, shown the same way everywhere (GH #345).

An approval window has to say why something is needed, exactly what is being
opened, and where to check, before anybody types a code. ``build`` turns a
stored request and its registry entry into one structure. The desktop window,
the T3 Code card, the terminal, the request lists, the MCP results and the
dashboard all render its ``question`` and ``rows``.

It keeps two kinds of information apart:

  * ``facts``: what Portunus knows from its own records or can see itself;
  * ``claims``: what the caller says. Always cleaned, shortened and quoted.

Nothing here reads a secret value.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import stat
import textwrap
import unicodedata
import urllib.request
from pathlib import Path
from typing import List
from urllib.parse import quote as url_quote, unquote, urlsplit, urlunsplit

from . import places
from .paths import home_path
from .plaintext import clean, quote

TEST_VAULT = "TEST VAULT"
REASON_EXAMPLE = "Renew the deploy key so the release can go out"
IF_REFUSED_EXAMPLE = "the release waits until tomorrow"
WAITING = ("pending", "escalated")

# --- the reason ---------------------------------------------------------------

# Words that say nothing about a task, and words that only hold a sentence together.
_EMPTY_WORDS = frozenset("""
a an and for from in is it my of on or please so that the this to we with i
x xx xxx xyz foo bar baz qux asdf qwerty lorem ipsum blah hello hi
test tests testing tested tester trial try trying demo dummy sample example placeholder
todo tbd na none null nil unknown temp tmp misc debug check checking
reason purpose because need needs needed want wanted require required use used using usage
access approval approve request requested secret credential value stuff thing things something
anything whatever ok okay yes no just now task work job agent automation
""".split())


def reason_problem(text: str) -> str:
    """Why this reason would not tell the owner anything, or "" when it may."""
    text = clean(text, 400)
    if not text:
        return "say what this is for"
    words = {w for w in re.findall(r"[^\W\d_]+", text.casefold()) if w not in _EMPTY_WORDS}
    # Chinese, Japanese and Thai do not put spaces between words.
    if any(len(w) >= 4 and any(unicodedata.category(c) == "Lo" for c in w) for w in words):
        return ""
    if sum(len(w) >= 2 for w in words) >= 2:
        return ""
    return f"the reason {quote(text, 60)} does not tell the owner what task this is for"


def reason_help(problem: str) -> str:
    return (f"{problem}. Write what you are doing and what it leads to, in a short sentence, "
            f'for example "{REASON_EXAMPLE}"')


# --- links --------------------------------------------------------------------

LINK_MAX = 400
LINKS_MAX = 5
_URL_CHARS = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]!$&'()*+,;=%]+")
# A parameter that may carry a secret: these anywhere in its name, or one of these words.
_SECRET_PART = re.compile(r"token|secret|passw|passcode|api_?key|access_?key|signature|credential")
_SECRET_WORDS = frozenset(("key", "sig", "code", "auth", "oauth", "pass", "pwd", "otp", "jwt",
                           "session", "sessionid", "sid", "bearer"))


class LinkError(ValueError):
    """The link cannot be shown. The message never repeats it."""


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local")):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private


def _may_hold_a_secret(part: str) -> bool:
    """`part` is a query or a fragment."""
    for name in re.findall(r"([^&;?=]+)=", part):
        name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", unquote(name)).lower()
        if _SECRET_PART.search(name) or _SECRET_WORDS & set(re.split(r"[^a-z0-9]+", name)):
            return True
    return False


def check_link(url: str) -> str:
    """The link if a person may safely be shown it, else LinkError. The host
    comes back in lower case and without the usual port, as a browser writes it."""
    url = (url or "").strip()
    if not url or len(url) > LINK_MAX or not _URL_CHARS.fullmatch(url):
        raise LinkError(f"a link must be a plain web address of at most {LINK_MAX} characters")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port      # raises when it is not a number a port can have
    except ValueError:
        raise LinkError("a link must be a valid web address") from None
    if not host or "@" in parts.netloc or "%" in parts.netloc:
        raise LinkError("a link needs a plain host and may not hold a user name or password")
    if parts.scheme != "https" and not (parts.scheme == "http" and _is_local(host)):
        raise LinkError("a link must start with https:// (http:// only for a local address)")
    if _may_hold_a_secret(parts.query) or _may_hold_a_secret(parts.fragment):
        raise LinkError("a link may not carry a token, password, key or code")
    return urlunsplit((parts.scheme, _host_and_port(parts), parts.path, parts.query,
                       parts.fragment))


def _host_and_port(parts) -> str:
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    usual = {"https": 443, "http": 80}[parts.scheme]
    return host if parts.port in (None, usual) else f"{host}:{parts.port}"


def check_links(urls) -> List[str]:
    urls = [urls] if isinstance(urls, str) else list(urls or [])
    links = list(dict.fromkeys(check_link(u) for u in urls if str(u or "").strip()))
    if len(links) > LINKS_MAX:
        raise LinkError(f"at most {LINKS_MAX} links")
    return links


def link_host(url: str) -> str:
    """The real host, and its port when that is unusual: the label of a link."""
    return _host_and_port(urlsplit(url))


def labelled_links(raw) -> List[dict]:
    """[{"label", "url"}], the shape Votum reads too."""
    out = []
    for url in raw if isinstance(raw, (list, tuple)) else []:
        try:
            url = check_link(str(url))
        except LinkError:  # a request file somebody edited
            continue
        out.append({"label": link_host(url), "url": url})
    return out[:LINKS_MAX]


# --- the vault ----------------------------------------------------------------

def _own_home() -> Path:
    """The user's real home. HOME comes from the caller, so it could be used
    to make another vault look like the default one."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, OSError):
        return Path.home()


def test_vault() -> str:
    """The folder of a vault that is not the default one, or ""."""
    here = home_path()
    try:
        same = here.resolve() == (_own_home() / ".portunus").resolve()
    except OSError:
        same = False
    return "" if same else clean(here, 160)


test_vault.__test__ = False  # not a pytest test


def command(*args) -> str:
    """A command for a person to copy: quoted, and with the vault it is about
    when that is not the default one."""
    where = ("--home", str(home_path())) if test_vault() else ()
    return shlex.join(["portunus", *where, *(str(a) for a in args)])


# --- the item -----------------------------------------------------------------

_BRANDS = {"visa": "Visa", "mastercard": "Mastercard", "amex": "American Express",
           "discover": "Discover", "diners": "Diners Club", "jcb": "JCB",
           "unionpay": "UnionPay", "maestro": "Maestro"}
_PROVIDERS = {"github": "GitHub", "gitlab": "GitLab", "openai": "OpenAI", "gcp": "Google Cloud",
              "google": "Google", "aws": "AWS", "posthog": "PostHog", "mongodb": "MongoDB",
              "paypal": "PayPal", "linkedin": "LinkedIn", "npm": "npm", "pypi": "PyPI"}
_KINDS = {"password": "password", "login": "login", "api_key": "API key", "apikey": "API key",
          "key": "key", "token": "token", "access_token": "access token", "pat": "access token",
          "oauth": "OAuth login", "oauth_token": "OAuth token", "ssh_key": "SSH key",
          "webhook_secret": "webhook secret", "totp": "2FA code", "recovery_code": "recovery code",
          "bank": "bank login", "card": "payment card"}
_LOGINS = ("password", "login", "bank login", "OAuth login")
_ACCOUNT_TAGS = ("email", "username", "user", "login", "reset_email")


def _card(ref) -> tuple:
    meta = ref.card if isinstance(ref.card, dict) else {}
    last4 = str(meta.get("last4") or "")
    brand = clean(meta.get("brand"), 20)
    return (_BRANDS.get(brand.lower(), brand.capitalize() or "Card"),
            last4 if re.fullmatch(r"[0-9]{4}", last4) else "")


def account_of(ref) -> str:
    """Whose it is: the account, or a tag that already says so."""
    tags = ref.tags if isinstance(ref.tags, dict) else {}
    return ref.account or next((tags[t] for t in _ACCOUNT_TAGS if tags.get(t)), "")


def _item(ref) -> dict:
    """What the registry records about the item, cleaned for display."""
    kind = clean(ref.secret_type or ref.kind, 40)
    provider = clean(ref.provider, 40)
    key = re.sub(r"[\s-]+", "_", kind.lower())
    what = _KINDS.get(key, kind.replace("_", " "))
    if not what or what.lower() == provider.lower():
        what = "secret"
    item = {
        "reference": clean(ref.name, 80), "kind": what, "service": _PROVIDERS.get(
            provider.lower(), provider[:1].upper() + provider[1:]),
        "account": clean(account_of(ref), 100), "org": clean(ref.org, 60),
        "project": clean(ref.project, 60), "environment": clean(ref.env, 30),
        "sites": [clean(o, 80) for o in (ref.allowed_origins or [])[:2]],
        "description": clean(ref.description, 160), "used_for": clean(ref.purpose, 160),
        "is_card": ref.kind == "card", "brand": "", "last4": "",
    }
    if item["is_card"]:
        item["brand"], item["last4"] = _card(ref)
    return item


def _named(ref) -> list:
    """The references that the item's tags name, as they are now, or None."""
    from .registry import Registry

    names = sorted(places.named_references(ref.tags) - {ref.name})
    known = Registry() if names else None
    return [(name, known.get(name)) for name in names]


def item_hash(ref) -> str:
    """Stands for what a prompt shows about the item, which secret it is, where
    it is read from and where a rotation sends it, so an answer can be tied to
    what the owner saw."""
    named = [[name, found and [found.sm_name, places.source(found), found.tags]]
             for name, found in _named(ref)]
    text = json.dumps([str(ref.name), str(ref.sm_name), places.source(ref), _item(ref),
                       ref.tags, ref.injected_as, named], sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def _name_item(item: dict) -> str:
    if item["is_card"]:
        return (f"{item['brand']} ending {item['last4']}" if item["last4"]
                else f"payment card stored as {item['reference']}")
    if item["service"]:
        return f"{item['service']} {item['kind']}"
    return f"{item['kind']} stored as {item['reference']}"


def _question(item: dict, action: str) -> str:
    verb = "Change" if action == "rotate" else "Use"
    text = f"{verb} your {_name_item(item)}"
    if not item["is_card"]:
        if item["account"]:
            text += f" for {item['account']}"
        elif item["kind"] not in _LOGINS:
            where = ", ".join(v for v in (item["project"], item["environment"]) if v)
            text += f" for {where}" if where else ""
    return text + "?"


def _what(item: dict) -> str:
    account = item["account"] or "account not recorded"
    if item["is_card"]:
        name = f"{item['brand']} ••••{item['last4']}" if item["last4"] else "Payment card"
        return f"{name}, {account}"
    name = f"{item['service']} {item['kind']}".strip()
    parts = [name[:1].upper() + name[1:], f"account {account}" if item["account"] else account]
    parts += [f"{label} {item[key]}" for label, key in
              (("org", "org"), ("project", "project"), ("environment", "environment"))
              if item[key]]
    parts += [f"site {site}" for site in item["sites"]]
    return ", ".join(parts)


def _recorded(item: dict) -> str:
    text = f"stored as {item['reference']}"
    if item["description"]:
        text += f": {quote(item['description'])}"
    if item["used_for"]:
        text += f", used for {quote(item['used_for'])}"
    if not (item["description"] or item["used_for"]):
        text += ", no description recorded"
    return text


_LINES_MAX = 20


def _whole(value, room: int = 160) -> str:
    """The text, saying so when it does not fit: its end can matter most."""
    text = clean(value, 100_000)
    return text if len(text) <= room else \
        f"{text[:room]} ({len(text) - room} more characters not shown. Refuse if unsure)"


def _sent_to(ref, item: dict) -> List[str]:
    """Where a rotation sends the value, from the item's tags. Every tag is
    here: a tag this build does not know could matter to a provider."""
    addresses, targets, others = [], [], []
    for key, value in sorted((str(k), str(v)) for k, v in ref.tags.items()):
        name = _whole(key, 60)
        if key.lower().endswith("_targets"):
            targets += [f"{_whole(spec)} ({name})" for spec in re.split(r"[\s,;]+", value) if spec]
        elif "://" in value or key.lower().endswith(("_url", "_host")):
            addresses.append(f"{name}: {_whole(value)}")
        elif key not in ("rotation_requested",):
            others.append(f"{name}: {_whole(value)}")
    for name, found in _named(ref):
        for key, value in sorted((found.tags if found else {}).items()):
            if "://" in str(value) or str(key).lower().endswith(("_url", "_host")):
                addresses.append(f"{_whole(key, 60)} of {_whole(name, 80)}: {_whole(value)}")
        if not found:
            others.append(f"{_whole(name, 80)}: no such reference")
    lines = [f"{item['service'] or 'The service'}, the service it belongs to",
             *targets, *addresses, *(f"setting {text}" for text in others)]
    if len(lines) > _LINES_MAX:
        lines[_LINES_MAX:] = [f"{len(lines) - _LINES_MAX} more not shown. Refuse if unsure"]
    return lines


# --- the view -----------------------------------------------------------------

def human_time(seconds: int) -> str:
    for word, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {word}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def _access(action: str, seconds: int, once: bool) -> str:
    span = f"within {human_time(seconds)} of your answer"
    if action == "rotate":
        return f"change it to a new value once, {span}"
    if once:
        return f"read once, {span}"
    return f"read as often as it likes for {human_time(seconds)} after your answer"


def _saw(origin: dict) -> str:
    program, agent, folder = origin["program"], origin["agent"], origin["folder"]
    if not (program or folder):
        return "Seen by Portunus: program and folder unknown"
    who = f"program {quote(program)}" if program else "program unknown"
    if agent:
        who += f" started by {quote(agent)}"
    where = f"folder {quote(folder)}" if folder else "folder unknown"
    return f"Seen by Portunus: {who}, {where} (a hint, can be faked)"


def build(req, ref, *, kind: str, once: bool, seconds: int, first_request: bool = False,
          details_url: str = "") -> dict:
    """Everything a person needs to decide, from a stored request and its
    registry entry. `kind` is "approval" (one use) or "access"."""
    action = getattr(req, "action", "read")
    vault = test_vault()
    item = _item(ref)
    raw_origin = req.origin if isinstance(req.origin, dict) else {}
    origin = {k: clean(raw_origin.get(k), 160) for k in ("program", "agent", "folder")}
    thread = clean(raw_origin.get("thread"), 80)
    links = labelled_links(req.links)
    claims = {
        "requester": clean(req.requester, 60) or "unknown", "reason": clean(req.purpose),
        "if_refused": clean(req.if_refused), "merchant": clean(req.merchant, 80),
        "amount": clean(req.amount, 40), "links": links, "thread": thread,
    }
    weak = reason_problem(req.purpose)
    facts = {
        "action": action, "item": item, "access": _access(action, seconds, once), **origin,
        "first_request": bool(first_request), "test_vault": vault, "weak_reason": bool(weak),
        "created_at": req.created_at, "expires_at": req.expires_at,
        "command": clean(getattr(req, "command", ""), 300),
    }
    question = _question(item, action)
    shown = item_hash(ref)
    changed = bool(req.item_hash) and req.item_hash != shown and req.status in WAITING

    def line(text, source="portunus", url=""):
        return {"text": text, "source": source, **({"url": url} if url else {})}

    what = [line(_what(item))]
    if item["is_card"] and not item["last4"]:
        what.append(line("Portunus does not know which card this is. Refuse if unsure."))
    what.append(line(_recorded(item)))
    if changed:
        what.append(line("This item changed after this request was made, so it cannot be approved."))
    rows = [("What", what)]
    if claims["merchant"] or claims["amount"]:
        rows.append(("For", [line(", ".join(
            f'"{v}"' for v in (claims["merchant"], claims["amount"]) if v), "caller")]))
    elif item["is_card"]:
        rows.append(("For", [line("shop and amount not given")]))
    why = [line(f'"{claims["reason"]}"', "caller")]
    if weak:
        why.append(line("This does not say what the task is."))
    rows.append(("Why", why))
    rows.append(("If you refuse", [line(f'"{claims["if_refused"]}"', "caller")
                                   if claims["if_refused"] else line("Not explained")]))
    unverified = "name not verified" + (", first request under this name" if first_request else "")
    rows.append(("Who", [line(f'"{claims["requester"]}" ({unverified})', "caller"),
                         line(_saw(origin), "hint")]))
    reach = [line(facts["access"])]
    if action == "rotate":
        thing = item["kind"] if item["kind"] != "secret" else "value"
        reach.append(line(f"The current {thing} will be replaced and stops working wherever it "
                          "is used"))
    rows.append(("Access", reach))
    exact = clean(getattr(req, "command", ""), 300)
    if exact:
        # PANT-3856: what the approval is for, exactly. Portunus binds the
        # grant to this command, so any choice covers it and nothing else.
        rows.append(("Command", [line(exact), line("Only this exact command, nothing else")]))
    if action == "rotate":
        rows.append(("Sent to", [line(text) for text in _sent_to(ref, item)]))
    source = [line(f"{x['label']} ({x['url']})", "caller", x["url"]) for x in links]
    if thread:
        source.append(line(f'T3 thread "{thread}" (given by the requester)', "caller"))
    rows.append(("Source", source or [line("No ticket or thread linked")]))
    if vault:
        rows.append(("Vault", [line(f"{vault}. This is not your default vault (~/.portunus)")]))
    rows.append(("Request", [line(req.id)]))
    view = {
        "id": req.id, "kind": kind, "status": req.status, "name": req.name,
        "title": f"{TEST_VAULT}: Portunus approval" if vault else "Portunus approval",
        "question": f"{TEST_VAULT}: {question}" if vault else question,
        "facts": facts, "claims": claims,
        "rows": [{"label": label, "lines": lines} for label, lines in rows],
        "item_hash": shown,
        "details_url": details_url,
        "details_command": command("requests", "show", req.id),
    }
    view["text"] = render(view)
    return view


def details_line(view: dict) -> str:
    if view["details_url"]:
        return f"Details: {view['details_url']}"
    return f"Details, in a terminal: {clean(view['details_command'], 300)}"


def render(view: dict, *, aligned: bool = True, width: int = 0) -> str:
    """The question, the rows and where to check, as text. `aligned` lines the
    columns up for a fixed-width font; windows use a proportional one."""
    out = [view["question"], ""]
    pad = max(len(r["label"]) for r in view["rows"]) + 2
    for row in view["rows"]:
        first = f"{row['label']:<{pad}}" if aligned else f"{row['label']}: "
        rest = " " * pad if aligned else "    "
        for i, item in enumerate(row["lines"]):
            text = (first if i == 0 else rest) + item["text"]
            out += textwrap.wrap(text, width, subsequent_indent=rest, break_on_hyphens=False,
                                 drop_whitespace=True) if width else [text]
    out += ["", details_line(view)]
    return "\n".join(out)


def entry_line(entry: str) -> str:
    """Which authenticator entry to read the code from."""
    name = clean(entry, 100)
    return (f'Type the code from "Portunus: {name}" in your authenticator app.' if name else
            'Type the code from the "Portunus" entry in your authenticator app.')


def refuse_line(refuse: str = "Choose Refuse") -> str:
    return f"Didn't expect this? {refuse}. Nothing is shared."


def label(view: dict, limit: int) -> str:
    """One line for places that show nothing else, such as a card's heading.
    The caller's words are shortened inside their quotes, or left out."""
    question = without_links(view["question"])
    claims = [v for v in (view["claims"]["amount"], view["claims"]["merchant"]) if v]
    for room in (80, 40, 20) if claims else ():
        text = f"{question} ({' to '.join(quote(without_links(v), room) for v in claims)})"
        if len(text) <= limit:
            return text
    return question if len(question) <= limit else question[: limit - 1].rstrip() + "…"


def without_links(text: str) -> str:
    """The text with nothing in it that a program would turn into a link."""
    while True:
        plain = re.sub(r"https?://", "", text, flags=re.IGNORECASE)
        if plain == text:
            return text
        text = plain


def paragraph(view: dict, heading: str, closing: List[str]) -> str:
    """The same content as one paragraph, for T3 Code: its card drops line
    breaks and turns the only link in the text into a large button. So the
    only link here is ever the dashboard's, never one from the caller."""
    parts = [] if view["question"] in heading else [view["question"]]
    for row in view["rows"]:
        said = [(item.get("url") or item["text"]).rstrip(".") for item in row["lines"]]
        parts.append(f"{row['label']}: {'; '.join(said)}.")
    parts.append(f"To check it, run \"{clean(view['details_command'], 300)}\" in a terminal.")
    text = without_links(" ".join(parts))
    if view["details_url"]:
        text += f" Or open {view['details_url']} on this machine."
    return " ".join([text, *closing])


# --- the dashboard link -------------------------------------------------------

# Written by the dashboard when it starts (ui/lib/dashboard-proof.ts): its
# address and a secret of this vault. Nothing here comes from the caller's
# environment, which could name another page (GH #345).
DASHBOARD_FILE = "dashboard.json"
_PROBE_SECONDS = 4.0


def dashboard() -> tuple:
    """(address, secret) of this vault's dashboard, or ("", ""). Only a private
    file of this user counts, and only a loopback address: a window that asks
    for an authenticator code must never send the owner to another machine."""
    try:
        fd = os.open(home_path() / DASHBOARD_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as fh:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                return "", ""
            data = json.loads(fh.read(4096))
        base, secret = data["url"], data["secret"]
        parts = urlsplit(base)
        host = parts.hostname or ""
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        if (loopback and parts.port and base == f"http://{parts.netloc}" and "@" not in base
                and re.fullmatch(r"[0-9a-f]{64}", secret)):
            return base, secret
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return "", ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def dashboard_answers(base: str, request_id: str, secret: str) -> bool:
    """True when the page at `base` proves that it knows this vault's secret and
    can show this very request. The secret itself is never sent."""
    try:
        parts = urlsplit(base)
        socket.create_connection((parts.hostname, parts.port), timeout=1).close()
        nonce = secrets.token_hex(16)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        with opener.open(f"{base}/api/request?id={url_quote(request_id)}&nonce={nonce}",
                         timeout=_PROBE_SECONDS) as answer:
            data = json.loads(answer.read(256 * 1024))
        want = hmac.new(secret.encode(), f"{base}|{nonce}|{request_id}".encode(), hashlib.sha256)
        return (hmac.compare_digest(str(data["proof"]), want.hexdigest())
                and data["view"]["id"] == request_id)
    except Exception:  # noqa: BLE001 -- no link is a normal answer
        return False


def details_url(request_id: str) -> str:
    base, secret = dashboard()
    if base and dashboard_answers(base, request_id, secret):
        return f"{base}/?request={request_id}"
    return ""

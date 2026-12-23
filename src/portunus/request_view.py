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

import ipaddress
import json
import os
import re
import shlex
import socket
import textwrap
import time
import unicodedata
import urllib.request
from pathlib import Path
from typing import List, Mapping, Optional
from urllib.parse import parse_qsl, quote as url_quote, urlsplit

from .paths import home_path
from .plaintext import clean, quote

TEST_VAULT = "TEST VAULT"
REASON_EXAMPLE = "Renew the deploy key so the release can go out"
IF_REFUSED_EXAMPLE = "the release waits until tomorrow"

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
_SECRET_PARAM = re.compile(r"token|secret|passw|passcode|api_?key|auth|signature|credential|session",
                           re.IGNORECASE)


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


def check_link(url: str) -> str:
    """The link if a person may safely be shown it, else LinkError."""
    url = (url or "").strip()
    if not url or len(url) > LINK_MAX or not _URL_CHARS.fullmatch(url):
        raise LinkError(f"a link must be a plain web address of at most {LINK_MAX} characters")
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname or "", parts.port
    except ValueError:
        raise LinkError("a link must be a valid web address") from None
    if not host or "@" in url.split("/", 3)[2]:
        raise LinkError("a link needs a host and may not hold a user name or password")
    if parts.scheme != "https" and not (parts.scheme == "http" and _is_local(host)):
        raise LinkError("a link must start with https:// (http:// only for a local address)")
    names = [k for part in (parts.query, parts.fragment) for k, _ in parse_qsl(part, True)]
    if any(_SECRET_PARAM.search(k) for k in names):
        raise LinkError("a link may not carry a token, password or key")
    return url


def check_links(urls) -> List[str]:
    urls = [urls] if isinstance(urls, str) else list(urls or [])
    links = list(dict.fromkeys(check_link(u) for u in urls if str(u or "").strip()))
    if len(links) > LINKS_MAX:
        raise LinkError(f"at most {LINKS_MAX} links")
    return links


def link_host(url: str) -> str:
    """The real host, which is what a link is labelled with."""
    parts = urlsplit(url)
    return parts.netloc.lower() if _is_local(parts.hostname or "") else (parts.hostname or "")


def _links(raw) -> List[dict]:
    out = []
    for url in raw if isinstance(raw, (list, tuple)) else []:
        try:
            url = check_link(str(url))
        except LinkError:  # a request file somebody edited
            continue
        out.append({"url": url, "host": link_host(url)})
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


def _item(ref) -> dict:
    """What the registry records about the item, cleaned for display."""
    kind = clean(ref.secret_type or ref.kind, 40)
    provider = clean(ref.provider, 40)
    key = re.sub(r"[\s-]+", "_", kind.lower())
    what = _KINDS.get(key, kind.replace("_", " "))
    if not what or what.lower() == provider.lower():
        what = "secret"
    tags = ref.tags if isinstance(ref.tags, dict) else {}
    account = ref.account or next((tags[t] for t in _ACCOUNT_TAGS if tags.get(t)), "")
    item = {
        "reference": clean(ref.name, 80), "kind": what, "service": _PROVIDERS.get(
            provider.lower(), provider[:1].upper() + provider[1:]),
        "account": clean(account, 100), "org": clean(ref.org, 60),
        "project": clean(ref.project, 60), "environment": clean(ref.env, 30),
        "sites": [clean(o, 80) for o in (ref.allowed_origins or [])[:2]],
        "description": clean(ref.description, 160), "used_for": clean(ref.purpose, 160),
        "is_card": ref.kind == "card", "brand": "", "last4": "",
    }
    if item["is_card"]:
        item["brand"], item["last4"] = _card(ref)
    return item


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
        name = (f"{item['brand']} ••••{item['last4']}" if item["last4"]
                else "Payment card, brand and last four not recorded")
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
    program, folder = origin.get("program"), origin.get("folder")
    if program and folder:
        return f"{program}, in {folder}"
    if program:
        return f"{program}, folder unknown"
    return f"program unknown, in {folder}" if folder else "program and folder unknown"


def build(req, ref, *, kind: str, once: bool, seconds: int, first_request: bool = False,
          details_url: str = "") -> dict:
    """Everything a person needs to decide, from a stored request and its
    registry entry. `kind` is "approval" (one use) or "access"."""
    action = getattr(req, "action", "read")
    vault = test_vault()
    item = _item(ref)
    raw_origin = req.origin if isinstance(req.origin, dict) else {}
    origin = {k: clean(raw_origin.get(k), 160) for k in ("program", "folder", "thread")}
    links = _links(req.links)
    claims = {
        "requester": clean(req.requester, 60) or "unknown", "reason": clean(req.purpose),
        "if_refused": clean(req.if_refused), "merchant": clean(req.merchant, 80),
        "amount": clean(req.amount, 40), "links": links,
    }
    weak = reason_problem(req.purpose)
    facts = {
        "action": action, "item": item, "access": _access(action, seconds, once), **origin,
        "first_request": bool(first_request), "test_vault": vault, "weak_reason": bool(weak),
        "created_at": req.created_at, "expires_at": req.expires_at,
    }
    question = _question(item, action)

    def line(text, source="portunus", url=""):
        return {"text": text, "source": source, **({"url": url} if url else {})}

    rows = [("What", [line(_what(item)), line(_recorded(item))])]
    if claims["merchant"] or claims["amount"]:
        rows.append(("For", [line(", ".join(
            f'"{v}"' for v in (claims["merchant"], claims["amount"]) if v), "caller")]))
    elif item["is_card"]:
        rows.append(("For", [line("shop and amount not given")]))
    why = [line(f'"{claims["reason"]}"', "caller")]
    if weak:
        why.append(line("This does not say what the task is."))
    rows.append(("Why", why))
    rows.append(("If not", [line(f'"{claims["if_refused"]}"', "caller") if claims["if_refused"]
                            else line("the requester did not say what happens")]))
    unverified = "name not verified" + (", first request under this name" if first_request else "")
    rows.append(("Who", [line(f'"{claims["requester"]}" ({unverified})', "caller"),
                         line(_saw(origin))]))
    rows.append(("Access", [line(facts["access"])]))
    source = [line(f"{x['host']} ({x['url']})", "caller", x["url"]) for x in links]
    if origin["thread"]:
        source.append(line(f"T3 thread {origin['thread']}"))
    rows.append(("Source", source or [line("No ticket or thread linked")]))
    if vault:
        rows.append(("Vault", [line(f"a test vault in {vault}, not your real one")]))
    rows.append(("Request", [line(req.id)]))
    view = {
        "id": req.id, "kind": kind, "status": req.status, "name": req.name,
        "title": f"{TEST_VAULT}: Portunus approval" if vault else "Portunus approval",
        "question": f"{TEST_VAULT}: {question}" if vault else question,
        "facts": facts, "claims": claims,
        "rows": [{"label": label, "lines": lines} for label, lines in rows],
        "details_url": details_url,
        "details_command": _show_command(req.id, vault),
    }
    view["text"] = render(view)
    return view


def _show_command(request_id: str, vault: str) -> str:
    where = f" --home {shlex.quote(str(home_path()))}" if vault else ""
    return f"portunus{where} requests show {request_id}"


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
    """One line for places that show nothing else, such as a card's heading."""
    claims = view["claims"]
    extra = " to ".join(v for v in (claims["amount"], claims["merchant"]) if v)
    return clean(view["question"] + (f" ({extra})" if extra else ""), limit)


# --- the dashboard link -------------------------------------------------------

DEFAULT_UI_PORT = 7781
_PROBE_SECONDS = 4.0


def dashboard_url(env: Optional[Mapping[str, str]] = None) -> str:
    """Where this machine's dashboard would be, or "". The variables come from
    the caller, so only a loopback address counts: a window that asks for an
    authenticator code must never send the owner to another machine."""
    env = os.environ if env is None else env
    port = (env.get("PORTUNUS_UI_PORT") or "").strip() or str(DEFAULT_UI_PORT)
    base = (env.get("PORTUNUS_UI_URL") or "").strip() or f"http://127.0.0.1:{port}"
    try:
        parts = urlsplit(base)
        host = parts.hostname or ""
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        if not loopback or parts.scheme not in ("http", "https") or "@" in parts.netloc:
            return ""
        return f"{parts.scheme}://{parts.netloc}" if parts.port != 0 else ""
    except ValueError:
        return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def dashboard_answers(base: str, request_id: str) -> bool:
    """True when the dashboard is up, reads this vault and can show this very
    request. A listening port alone would still give a dead link."""
    try:
        parts = urlsplit(base)
        socket.create_connection((parts.hostname, parts.port or 80), timeout=1).close()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        with opener.open(f"{base}/api/request?id={url_quote(request_id)}",
                         timeout=_PROBE_SECONDS) as answer:
            return json.loads(answer.read(256 * 1024))["view"]["id"] == request_id
    except Exception:  # noqa: BLE001 -- no link is a normal answer
        return False


def details_url(request_id: str, env: Optional[Mapping[str, str]] = None) -> str:
    base = dashboard_url(env)
    return f"{base}/?request={request_id}" if base and dashboard_answers(base, request_id) else ""


def since(ts: int, now: Optional[float] = None) -> str:
    seconds = int((time.time() if now is None else now) - ts)
    return human_time(max(60, seconds - seconds % 60))

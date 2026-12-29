# SPDX-License-Identifier: Apache-2.0
"""The item's public identity, the key, and the one HTTPS request.

What leaves the computer: the fields of Item.query() and the key, to https://ruggedx.si only.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import stat
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from . import __version__

SITE = "https://ruggedx.si"
MAX_ANSWER = 1024 * 1024
PAUSES = (1.5, 3.0)  # seconds before asking again when the site's network answered with a web page instead of Triage
RANK = {"clean": 1, "caution": 2, "insecure": 3, "suspicious": 4, "malicious": 5}
MEANING = {
    "malicious": "Triage rates it harmful. Do not install or use it.",
    "suspicious": "Triage rates it suspicious. Look closer before you use it.",
    "insecure": "Triage found a security weakness; it is not known to be harmful.",
    "caution": "Triage has a notice about it; it is not known to be harmful.",
    "clean": "No Triage check found anything. That is evidence, not a guarantee.",
}

_ESCAPES = re.compile(
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"  # OSC: titles, links
    r"|[\x1b\x9b]\[?[0-?]*[ -/]*[@-~]"  # CSI and two-character escapes
)


def clean_text(value, limit: int = 300) -> str:
    """One line of printable text: no terminal escapes, control, direction-changing or invisible characters."""
    text = _ESCAPES.sub("", str(value)[: limit * 8])
    text = "".join(" " if c in "\r\n\t" or unicodedata.category(c) in ("Zl", "Zp") else c for c in text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn"))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


class LookupProblem(Exception):
    """A plain message for the person: wrong target, unusable key."""


# ---------- identity ----------
_NPM = re.compile(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*")
_NPM_VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?")
_PYPI = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_PYPI_VERSION = re.compile(r"[0-9][0-9A-Za-z.!+_-]{0,63}")
_OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
_PART = re.compile(r"[A-Za-z0-9._+-]{1,200}")
_COMMIT = re.compile(r"[0-9a-f]{40}")

TARGET_HELP = (
    "npm:NAME[@VERSION], pypi:NAME[==VERSION], github:OWNER/REPO/FOLDER[@COMMIT], "
    "or https://github.com/OWNER/REPO/tree/COMMIT/FOLDER"
)


@dataclass(frozen=True)
class Item:
    kind: str  # npm, pypi or github
    name: str  # the package, or owner/repo
    path: str | None = None
    pin: str | None = None  # an exact version, or a full commit
    note: str = ""

    def query(self) -> dict[str, str]:
        """Everything that is sent about the item."""
        if self.kind == "github":
            q = {"service": "skill", "repo": self.name, "path": self.path or ""}
            return {**q, "commit": self.pin} if self.pin else q
        q = {"service": "mcp", "ecosystem": self.kind, "name": self.name}
        return {**q, "version": self.pin} if self.pin else q

    @property
    def label(self) -> str:
        if self.kind == "github":
            return f"GitHub skill {self.name}/{self.path}" + (f" at {self.pin[:12]}" if self.pin else "")
        shop = "npm" if self.kind == "npm" else "PyPI"
        return f"{shop} package {self.name}" + (f" {self.pin}" if self.pin else "")

    @property
    def page(self) -> str:
        if self.kind == "github":
            return f"{SITE}/skill-triage.html"
        return f"{SITE}/triage-catalogue.html?" + urllib.parse.urlencode({"service": "mcp", "q": self.name[:100]})


def _package(kind: str, spec: str) -> Item:
    if kind == "npm":
        at = spec.rfind("@")
        name, version = (spec[:at], spec[at + 1 :]) if at > 0 else (spec, None)
        name_ok, version_ok, longest = _NPM, _NPM_VERSION, 214
    else:
        name, _, version = spec.partition("==") if "==" in spec else spec.partition("@")
        version = version if name != spec else None
        name_ok, version_ok, longest = _PYPI, _PYPI_VERSION, 100
    if not name_ok.fullmatch(name) or len(name) > longest:
        raise LookupProblem(f"That is not a valid {kind} package name.")
    if version is not None and (not version_ok.fullmatch(version) or len(version) > 64):
        raise LookupProblem("Give an exact version, such as 1.2.3, or leave the version out (a tag such as latest can move).")
    if kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return Item(kind, name, None, version)


def _github(owner: str, repo: str, path: str, ref: str | None) -> Item:
    repo = repo[:-4] if repo.endswith(".git") else repo
    parts = [p for p in path.split("/") if p]
    if parts and parts[-1].lower() == "skill.md":
        parts.pop()
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo) or repo in (".", ".."):
        raise LookupProblem("That is not a valid GitHub owner and repository.")
    if not parts:
        raise LookupProblem(
            "Name the skill's folder: github:OWNER/REPO/FOLDER. "
            "Triage cannot look up a whole repository, or a skill at its top level."
        )
    path = "/".join(parts)
    if len(path) > 255 or any(p in (".", "..") or not _PART.fullmatch(p) for p in parts):
        raise LookupProblem("Triage cannot look up a folder with that name.")
    note = ""
    if ref is not None and not _COMMIT.fullmatch(ref.lower()):
        ref, note = None, "A branch or tag can move, so it was not sent; the answer is about recent commits."
    return Item("github", f"{owner}/{repo}", path, ref.lower() if ref else None, note)


def parse_target(text: str) -> Item:
    """The public identity in a target. A local path is refused, so it can never be sent."""
    text = text.strip()
    if len(text) > 600:
        raise LookupProblem("The target is too long.")
    kind, colon, rest = text.partition(":")
    if colon and kind in ("npm", "pypi"):
        return _package(kind, rest)
    if colon and kind == "github":
        body, at, commit = rest.partition("@")
        if at and not _COMMIT.fullmatch(commit.lower()):
            raise LookupProblem("After @, give the full 40-digit commit, or leave it out.")
        owner, _, tail = body.partition("/")
        repo, _, path = tail.partition("/")
        return _github(owner, repo, path, commit if at else None)
    if text.startswith("https://"):
        try:
            url = urllib.parse.urlsplit(text)
            host, plain = url.hostname, url.username is None and url.port is None
        except ValueError:
            host, plain = None, False
        if host == "github.com" and plain:
            p = url.path.strip("/").split("/")
            if len(p) >= 4 and p[2] in ("tree", "blob"):
                return _github(p[0], p[1], "/".join(p[4:]), p[3])
            if len(p) == 2:
                return _github(p[0], p[1], "", None)
    raise LookupProblem(f"The target must be a public name: {TARGET_HELP}. A local path is never sent.")


# ---------- the key ----------
def default_key_file() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "ruggedx", "triage-key")


def load_key(path: str | None = None) -> str:
    """The key from --key-file, else RUGGEDX_API_KEY, else the default file. No message ever contains it."""
    key = "" if path else os.environ.get("RUGGEDX_API_KEY", "").strip()
    if not key:
        where = path or default_key_file()
        if os.name != "posix":
            raise LookupProblem("No key. On this system, set RUGGEDX_API_KEY (key files need Linux or macOS).")
        try:
            fd = os.open(where, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise LookupProblem(
                "No key. Set RUGGEDX_API_KEY, or put the key in ~/.config/ruggedx/triage-key (chmod 600). "
                f"A free key: {SITE}/triage-account.html"
            ) from None
        except OSError:
            raise LookupProblem("The key file could not be opened (it must be an ordinary file, not a link).") from None
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise LookupProblem("The key file must be yours and readable only by you: chmod 600 it.")
            key = f.read(1000).decode("ascii", "replace").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", key):
        raise LookupProblem("The key does not look like a ruggedx API key (rxs_live_ and 32 hex digits).")
    return key


# ---------- the lookup ----------
@dataclass(frozen=True)
class Answer:
    item: Item
    verdict: str | None = None  # None: not checked
    reason: str = ""  # why not checked
    exact: bool = False
    rated: str | None = None
    scanned: str | None = None
    summary: str = ""  # shown on the terminal only, never written to a report
    stop: bool = False  # further lookups in this run would fail the same way

    @property
    def word(self) -> str:
        return (self.verdict or "not checked").upper()

    @property
    def message(self) -> str:
        if self.verdict is None:
            return f"{self.reason} Not checked does not mean safe."
        text = MEANING[self.verdict]
        if not self.exact:
            what = "commit" if self.item.kind == "github" else "version"
            about = f" ({self.rated[:40]})" if self.rated else ""
            text += f" This is about the worst rated recent {what}{about}, which may not be the one you have."
        return text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a 3xx is then an ordinary HTTPError: the key never follows a redirect


class Client:
    """site and context exist for the tests; the command line cannot change them."""

    def __init__(self, key: str, timeout: float = 10, site: str = SITE, context: ssl.SSLContext | None = None):
        if not site.startswith("https://"):
            raise ValueError("https only")
        self._key, self._timeout, self._site = key, timeout, site
        self._open = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=context or ssl.create_default_context())
        ).open
        self._seen: dict[Item, Answer] = {}
        self._stopped = ""

    def __repr__(self) -> str:
        return "<ruggedx Triage client>"

    def lookup(self, item: Item) -> Answer:
        if item not in self._seen:
            if self._stopped:
                return Answer(item, reason=f"Not asked: {self._stopped}")
            self._seen[item] = answer = self._ask(item)
            if answer.stop:
                self._stopped = answer.reason
        return self._seen[item]

    def _ask(self, item: Item) -> Answer:
        for pause in PAUSES:
            answer = self._ask_once(item)
            if answer is not None:
                return answer
            time.sleep(pause)
        return self._ask_once(item) or Answer(
            item, reason="The network in front of ruggedx.si stopped this lookup. It is not about your key. Try again later.", stop=True
        )

    def _ask_once(self, item: Item) -> Answer | None:
        """None: a 403 web page from the network in front of the site ("checking your browser"). Triage never saw the request."""
        def no(reason: str, stop: bool = False) -> Answer:
            return Answer(item, reason=reason, stop=stop)

        request = urllib.request.Request(
            f"{self._site}/api/v1/lookup?{urllib.parse.urlencode(item.query())}",
            headers={"Accept": "application/json", "User-Agent": f"ruggedx-triage-lookup/{__version__}"},
        )
        request.add_unredirected_header("Authorization", f"Bearer {self._key}")
        end = time.monotonic() + self._timeout
        try:
            with self._open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    return no(f"ruggedx Triage answered HTTP {response.status}.", True)
                body = b""
                while chunk := response.read1(65536):
                    body += chunk
                    if len(body) > MAX_ANSWER:
                        return no("The answer from ruggedx Triage was too large to read.")
                    if time.monotonic() > end:
                        raise TimeoutError
        except urllib.error.HTTPError as e:
            code, wait = e.code, e.headers.get("Retry-After", "") if e.headers else ""
            page = "html" in (e.headers.get("Content-Type", "") if e.headers else "").lower()
            e.close()
            if code == 403 and page:
                return None
            if code in (401, 403):
                return no("ruggedx Triage did not accept the key.", True)
            if code == 402:
                return no("The key's lookups for this month are used up (free: 10,000 a month). More: sales@ruggedx.si.", True)
            if code == 429:
                when = f"in {wait} seconds" if re.fullmatch(r"\d{1,6}", wait) else "in a minute"
                return no(f"Too many lookups at once (60 a minute at most). Try again {when}.", True)
            if code == 400:
                return no("ruggedx Triage does not take this kind of name.")
            if 300 <= code < 400:
                return no("The answer was a redirect, which was not followed.", True)
            return no(f"ruggedx Triage answered HTTP {code}. Try again later.", True)
        except (OSError, http.client.HTTPException, ValueError) as e:  # URLError and timeouts are OSErrors
            why = getattr(e, "reason", e)
            if isinstance(why, TimeoutError):
                return no(f"ruggedx Triage did not answer within {self._timeout:g} seconds.", True)
            if isinstance(why, ssl.SSLError):
                return no("The secure connection to ruggedx Triage could not be verified.", True)
            return no("ruggedx Triage could not be reached.", True)
        return self._read(item, body)

    @staticmethod
    def _read(item: Item, body: bytes) -> Answer:
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("found"), bool):
            return Answer(item, reason="The answer from ruggedx Triage could not be read.")
        if not data["found"]:
            return Answer(item, reason="ruggedx Triage has no scan of it from the last 30 days.")
        result = data.get("result")
        result = result if isinstance(result, dict) else {}
        verdict = result.get("verdict")
        if not isinstance(verdict, str) or verdict not in RANK:
            return Answer(item, reason="ruggedx Triage has seen it but has no verdict on it.")
        rated = clean_text(data["rated"], 80) if isinstance(data.get("rated"), str) else None
        exact = item.pin is not None and data.get("match", "exact") == "exact"
        if item.pin and (not exact or (rated and rated.lower() != item.pin.lower())):
            return Answer(item, reason="ruggedx Triage answered about a different version, so this one is not checked.")
        day = result.get("scannedAt")
        day = day[:10] if isinstance(day, str) and re.match(r"\d{4}-\d\d-\d\d", day) else None
        summary = result.get("summary")
        summary = clean_text(summary) if isinstance(summary, str) else ""
        return Answer(item, verdict, exact=exact, rated=rated or item.pin, scanned=day, summary=summary)

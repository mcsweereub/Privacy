"""Have I Been Pwned lookups.

Passwords use the k-anonymity range API: the page hashes the password (SHA-1) itself and sends only the
first 5 characters of the hash here; this server fetches every hash suffix that starts with them (padded, so
even the answer's size gives nothing away) and the page compares them. The password never leaves the page.

Email addresses can only be checked with your own HIBP API key, and only when you ask.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

UA = {"User-Agent": "privacy-module-breach-check"}
PREFIX = re.compile(r"^[0-9A-F]{5}$")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,}$")


class BreachError(Exception):
    pass


def password_range(prefix: str, client: httpx.Client | None = None) -> str:
    prefix = prefix.upper()
    if not PREFIX.match(prefix):
        raise BreachError("A 5-character hash prefix is needed.")
    c = client or httpx.Client(timeout=15)
    try:
        r = c.get(f"https://api.pwnedpasswords.com/range/{prefix}", headers={**UA, "Add-Padding": "true"})
    except httpx.HTTPError as e:
        raise BreachError(f"Couldn't reach Have I Been Pwned ({e.__class__.__name__}).") from e
    finally:
        if client is None:
            c.close()
    if r.status_code != 200:
        raise BreachError(f"Have I Been Pwned answered {r.status_code}.")
    return r.text


def email_breaches(email: str, key: str, client: httpx.Client | None = None) -> list[dict[str, Any]]:
    if not EMAIL.match(email):
        raise BreachError("That doesn't look like an email address.")
    if not key:
        raise BreachError("Checking an email address needs your own Have I Been Pwned API key (see Settings).")
    c = client or httpx.Client(timeout=20)
    try:
        r = c.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='@')}", params={"truncateResponse": "false"}, headers={**UA, "hibp-api-key": key})
    except httpx.HTTPError as e:
        raise BreachError(f"Couldn't reach Have I Been Pwned ({e.__class__.__name__}).") from e
    finally:
        if client is None:
            c.close()
    if r.status_code == 404:
        return []
    if r.status_code == 401:
        raise BreachError("Have I Been Pwned didn't accept the API key.")
    if r.status_code == 429:
        raise BreachError("Too many checks; wait a few seconds and try again.")
    if r.status_code != 200:
        raise BreachError(f"Have I Been Pwned answered {r.status_code}.")
    return [{"name": b.get("Title") or b.get("Name"), "domain": b.get("Domain"), "date": b.get("BreachDate"),
             "data": b.get("DataClasses", []), "verified": b.get("IsVerified", False)} for b in r.json()]

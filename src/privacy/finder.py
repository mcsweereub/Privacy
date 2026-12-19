"""Finds files that hold personal or financial details: National Insurance numbers, card numbers, bank details,
passwords and keys, and documents named like passports or payslips.

Files are read on this PC only. What was found is stored masked (a card number becomes "card ending 4242"),
never in full. A file in a synced folder (OneDrive, Dropbox, Google Drive) or a git repository gets a higher score,
since copies of it live elsewhere.
"""

from __future__ import annotations

import os
import re
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .store import Store, now

TEXT_EXT = {".txt", ".csv", ".md", ".json", ".env", ".ini", ".cfg", ".conf", ".log", ".xml", ".html", ".htm", ".yaml",
            ".yml", ".toml", ".tsv", ".rtf", ".eml", ".ps1", ".py", ".js", ".sql", ""}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".odt", ".ods"}
PDF_EXT = {".pdf"}
KEY_EXT = {".pem", ".key", ".pfx", ".p12", ".ppk", ".kdbx", ".ovpn"}
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "appdata", "$recycle.bin", "bin", "obj", "dist",
             "build", ".cache", "site-packages", "program files", "windows", ".nuget", ".gradle", ".m2"}
MAX_BYTES = 20 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024
MAX_FILES = 50000

FILENAME_WORDS = re.compile(
    r"(?i)(passport|payslip|pay[\s_-]?slip|\bp60\b|\bp45\b|\bp11d\b|bank[\s_-]?statement|statement|tax[\s_-]?return|"
    r"self[\s_-]?assessment|driving[\s_-]?licen[cs]e|birth[\s_-]?certificate|marriage[\s_-]?certificate|mortgage|"
    r"salary|contract[\s_-]?of[\s_-]?employment|medical|prescription|\bnhs\b|visa|residence[\s_-]?permit|"
    r"password|passwords|recovery[\s_-]?codes?|backup[\s_-]?codes?|seed[\s_-]?phrase|wallet)")

NI = re.compile(r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z])\s?(\d{2})\s?(\d{2})\s?(\d{2})\s?([A-D])\b")
# Not part of a longer run of letters or digits (hashes and IDs in hex would otherwise match by chance).
CARD = re.compile(r"(?<![\w-])(?:[3-6]\d{3})(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?(?![\w-])")
IBAN = re.compile(r"\b([A-Z]{2}\d{2})((?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?)\b")
SORT_ACCOUNT = re.compile(r"\b(\d{2})-(\d{2})-(\d{2})\b.{0,40}?\b(\d{8})\b|\b(\d{8})\b.{0,40}?\b(\d{2})-(\d{2})-(\d{2})\b")
SECRETS: list[tuple[str, re.Pattern[str]]] = [
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("API key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_\-]{20,}|sk-(?:proj-)?[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{36}|"
                           r"AKIA[A-Z0-9]{16}|AIza[0-9A-Za-z_\-]{35}|xox[abprs]-[A-Za-z0-9-]{10,}|[rs]k_live_[A-Za-z0-9]{20,})")),
    ("Password", re.compile(r"(?i)\b(?:password|passwd|pwd|passcode|pin)\b\s*[:=]\s*(\S{6,})")),
]
SYNCED = re.compile(r"(?i)[\\/](onedrive[^\\/]*|dropbox|google drive|my drive|icloud ?drive|box)[\\/]")


# -- detectors ----------------------------------------------------------------------------------------

def luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


IBAN_LENGTHS = {"GB": 22, "IE": 22, "DE": 22, "FR": 27, "ES": 24, "IT": 27, "NL": 18, "BE": 16, "PT": 25, "CH": 21,
                "AT": 20, "PL": 28, "SE": 24, "DK": 18, "NO": 15, "FI": 18, "LU": 20}


def iban_ok(iban: str) -> bool:
    s = iban.replace(" ", "")
    want = IBAN_LENGTHS.get(s[:2])
    if want and len(s) != want:
        return False
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def detect(text: str) -> list[tuple[str, str]]:
    """(kind, masked sample) for each personal detail in the text. At most a few of each kind."""
    hits: list[tuple[str, str]] = []
    per: dict[str, int] = {}

    def add(kind: str, sample: str) -> None:
        if per.get(kind, 0) < 3 and (kind, sample) not in hits:
            hits.append((kind, sample))
        per[kind] = per.get(kind, 0) + 1

    for m in NI.finditer(text):
        add("National Insurance number", f"{m.group(1)} •• •• •• {m.group(5)}")
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn(digits) and len(set(digits)) > 1:
            add("Card number", f"card ending {digits[-4:]}")
    for m in IBAN.finditer(text):
        if iban_ok(m.group(0)):
            s = m.group(0).replace(" ", "")
            add("IBAN", f"{s[:2]}•• … {s[-4:]}")
    for m in SORT_ACCOUNT.finditer(text):
        acct = m.group(4) or m.group(5)
        add("Sort code and account number", f"account ending {acct[-4:]}")
    for kind, rx in SECRETS:
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if kind == "Password" and re.fullmatch(r"(?i)[*x•.]+|none|null|\{.*\}|<.*>|\$\w+", value):
                continue
            add(kind, "private key block" if kind == "Private key" else f"{value[:3]}… ({len(value)} characters)")
    # Keep the count so "3 of 41 card numbers" can be shown.
    return [(k, s) for k, s in hits] + [(k, f"{n} in total") for k, n in per.items() if n > 3]


WEIGHT = {"National Insurance number": 3, "Card number": 3, "IBAN": 3, "Sort code and account number": 3,
          "Private key": 3, "API key": 3, "Password": 2, "Key or password file": 3, "Name suggests personal document": 1}


def read_text(path: Path) -> str:
    ext = path.suffix.lower()
    try:
        if ext in TEXT_EXT:
            with path.open("rb") as f:
                raw = f.read(MAX_TEXT)
            if b"\0" in raw[:4096]:
                return ""
            return raw.decode("utf-8", errors="ignore")
        if ext in OFFICE_EXT:
            parts = []
            with zipfile.ZipFile(path) as z:
                for n in z.namelist():
                    if n.endswith(".xml") and (n.startswith(("word/", "xl/sharedStrings", "xl/worksheets", "ppt/slides/"))
                                               or n == "content.xml"):
                        parts.append(re.sub(r"<[^>]+>", " ", z.read(n)[:MAX_TEXT].decode("utf-8", errors="ignore")))
                    if sum(len(p) for p in parts) > MAX_TEXT:
                        break
            return " ".join(parts)
        if ext in PDF_EXT:
            from pypdf import PdfReader

            reader = PdfReader(str(path))
            if reader.is_encrypted:
                return ""
            out = []
            for page in reader.pages[:30]:
                out.append(page.extract_text() or "")
            return "\n".join(out)[:MAX_TEXT]
    except Exception:  # noqa: BLE001 - a damaged file just isn't readable
        return ""
    return ""


def places(path: Path, git_roots: dict[str, bool]) -> list[str]:
    out = []
    p = str(path)
    if SYNCED.search(p):
        out.append("synced to the cloud")
    if p.lower().startswith(os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "").lower()):
        out.append("in the Public folder (every account on this PC can read it)")
    parent = path.parent
    chain = []
    while True:
        key = str(parent).lower()
        if key in git_roots:
            in_git = git_roots[key]
            break
        chain.append(key)
        if (parent / ".git").exists():
            in_git = True
            break
        if parent.parent == parent:
            in_git = False
            break
        parent = parent.parent
    for k in chain:
        git_roots[k] = in_git
    if in_git:
        out.append("inside a git repository (it could be committed and pushed)")
    return out


def inspect(path: Path, git_roots: dict[str, bool] | None = None) -> dict[str, Any] | None:
    """What a file holds, or None if nothing personal was found."""
    kinds: list[tuple[str, str]] = []
    ext = path.suffix.lower()
    if ext in KEY_EXT or path.name.lower() in (".env", "id_rsa", "id_ed25519") or path.name.lower().startswith(".env."):
        kinds.append(("Key or password file", f"{ext or path.name} file"))
    if FILENAME_WORDS.search(path.stem):
        kinds.append(("Name suggests personal document", FILENAME_WORDS.search(path.stem).group(0)))
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size <= MAX_BYTES:
        kinds.extend(detect(read_text(path)))
    if not kinds:
        return None
    where = places(path, git_roots if git_roots is not None else {})
    score = sum(WEIGHT.get(k, 1) for k in {k for k, _ in kinds}) + (2 if where else 0)
    return {"path": str(path), "name": path.name, "size": st.st_size, "mtime": st.st_mtime, "score": score,
            "kinds": sorted({k for k, _ in kinds}), "samples": [f"{k}: {s}" for k, s in kinds][:12], "places": where}


def walk(folders: list[str]) -> Iterator[Path]:
    count = 0
    for folder in folders:
        for root, dirs, names in os.walk(folder):
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith(".")]
            for n in names:
                if n.startswith("~$"):
                    continue
                count += 1
                if count > MAX_FILES:
                    return
                yield Path(root) / n


SCANNED_EXT = TEXT_EXT | OFFICE_EXT | PDF_EXT | KEY_EXT


def scan(store: Store, folders: list[str], progress: Callable[[str], None] = lambda _m: None) -> dict[str, Any]:
    t = now()
    git_roots: dict[str, bool] = {}
    seen: set[str] = set()
    new: list[dict[str, Any]] = []
    existing = {r["path"]: r for r in store.rows("SELECT id, path, status, mtime FROM found")}
    checked = 0
    for i, p in enumerate(walk(folders)):
        if i % 200 == 0:
            progress(f"{i} files looked at")
        if p.suffix.lower() not in SCANNED_EXT and not FILENAME_WORDS.search(p.stem):
            continue
        checked += 1
        rec = inspect(p, git_roots)
        if not rec:
            continue
        seen.add(rec["path"])
        old = existing.get(rec["path"])
        args = (rec["name"], rec["size"], rec["mtime"], rec["score"], _j(rec["kinds"]), _j(rec["samples"]), _j(rec["places"]), t)
        if old is None:
            store.exec("INSERT INTO found (name, size, mtime, score, kinds, samples, places, last_seen, first_seen, path) "
                       "VALUES (?,?,?,?,?,?,?,?,?,?)", (*args, t, rec["path"]))
            new.append(rec)
        else:
            store.exec("UPDATE found SET name=?, size=?, mtime=?, score=?, kinds=?, samples=?, places=?, last_seen=? WHERE path=?",
                       (*args, rec["path"]))
            if old["status"] == "gone":
                store.exec("UPDATE found SET status='open' WHERE path=?", (rec["path"],))
    roots = [os.path.join(f, "").lower() for f in folders]
    for path, r in existing.items():
        if path not in seen and r["status"] == "open" and any(path.lower().startswith(x) for x in roots):
            store.exec("UPDATE found SET status='gone' WHERE id=?", (r["id"],))
    result = {"checked_at": t, "files_read": checked, "found": len(seen), "new": len(new), "folders": folders}
    store.put("scan_last", result)
    return {**result, "new_items": new}


def _j(v: Any) -> str:
    import json

    return json.dumps(v)


# -- actions --------------------------------------------------------------------------------------------

def private_folder_problem(folder: str) -> str | None:
    """Why a folder is a poor place for private files (synced to the cloud, public, or in a git repo), if it is."""
    p = Path(folder)
    if SYNCED.search(str(p) + os.sep):
        return "That folder is synced to the cloud, so files moved there would still be copied online."
    if str(p).lower().startswith(os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "").lower()):
        return "That folder is inside the Public folder, which every account on this PC can read."
    for parent in [p, *p.parents]:
        if (parent / ".git").exists():
            return "That folder is inside a git repository, so files there could be committed and pushed."
    return None


def move_private(path: str, private_folder: str) -> str:
    """Moves a file into your private folder: on this PC only, not synced, not public, not in a git repo."""
    import shutil

    problem = private_folder_problem(private_folder)
    if problem:
        raise ValueError(problem + " Choose another private folder in Settings.")
    folder = Path(private_folder)
    folder.mkdir(parents=True, exist_ok=True)
    src = Path(path)
    dest = folder / src.name
    n = 1
    while dest.exists():
        dest = folder / f"{src.stem} ({n}){src.suffix}"
        n += 1
    shutil.move(str(src), dest)
    return str(dest)

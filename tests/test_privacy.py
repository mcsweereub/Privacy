import base64
import io
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from privacy import breach, finder, metadata, permissions
from privacy.api.app import create_app
from privacy.store import Store
from privacy.winutil import ps_quote

TOKEN = "t" * 32


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("PRIVACY_DATA_DIR", str(tmp_path / "data"))
    return Store(tmp_path / "p.sqlite3")


@pytest.fixture
def no_git_above_tmp(tmp_path, monkeypatch):
    """Hides .git markers above tmp_path, so a test passes when the temp folder is inside a git repository.
    A .git inside tmp_path is still seen."""
    exists = Path.exists

    def fake_exists(path, **kwargs):
        if path.name == ".git" and path.parent in tmp_path.parents:
            return False
        return exists(path, **kwargs)

    monkeypatch.setattr(Path, "exists", fake_exists)


# -- detectors ----------------------------------------------------------------------------------------

def kinds(text):
    return [k for k, _ in finder.detect(text)]


def test_card_numbers_need_luhn():
    assert kinds("card 4242 4242 4242 4242 exp") == ["Card number"]
    assert kinds("order 4242 4242 4242 4241") == []
    assert finder.detect("4242-4242-4242-4242")[0][1] == "card ending 4242"


def test_ni_number_masked():
    hits = finder.detect("NI: AB 12 34 56 C")
    assert hits == [("National Insurance number", "AB •• •• •• C")]
    assert kinds("GB123456A") == []  # GB isn't a valid prefix


def test_iban_checksum():
    assert kinds("Pay to GB82 WEST 1234 5698 7654 32 please") == ["IBAN"]
    assert kinds("GB82 WEST 1234 5698 7654 33") == []


def test_sort_code_and_account():
    assert kinds("Sort code 12-34-56 account 12345678") == ["Sort code and account number"]


def test_secrets_and_placeholders():
    assert kinds("password: hunter2hunter") == ["Password"]
    assert kinds("password: ********") == []
    assert kinds("-----BEGIN OPENSSH PRIVATE KEY-----") == ["Private key"]


def test_inspect_files_and_places(tmp_path):
    repo = tmp_path / "proj"
    (repo / ".git").mkdir(parents=True)
    f = repo / "notes.txt"
    f.write_text("card 4111 1111 1111 1111")
    rec = finder.inspect(f)
    assert rec["kinds"] == ["Card number"] and any("git" in p for p in rec["places"])
    assert "4111 1111" not in str(rec)
    doc = tmp_path / "My Passport scan.pdf"
    doc.write_bytes(b"not really a pdf")
    assert finder.inspect(doc)["kinds"] == ["Name suggests personal document"]
    plain = tmp_path / "shopping.txt"
    plain.write_text("eggs, milk")
    assert finder.inspect(plain) is None


def test_docx_text_is_read(tmp_path):
    p = tmp_path / "letter.docx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("word/document.xml", "<w:document><w:t>NI number AB123456C</w:t></w:document>")
    assert finder.inspect(p)["kinds"] == ["National Insurance number"]


def test_scan_records_and_marks_gone(store, tmp_path):
    (tmp_path / "a.txt").write_text("password = supersecret1")
    (tmp_path / "b.txt").write_text("nothing")
    r = finder.scan(store, [str(tmp_path)])
    assert r["found"] == 1 and r["new"] == 1
    assert finder.scan(store, [str(tmp_path)])["new"] == 0
    (tmp_path / "a.txt").unlink()
    finder.scan(store, [str(tmp_path)])
    assert store.found() == [] and store.found(include_closed=True)[0]["status"] == "gone"


# -- metadata -------------------------------------------------------------------------------------------

def jpeg_with_gps():
    im = Image.new("RGB", (8, 8), "red")
    exif = Image.Exif()
    exif[0x013B] = "Jane Doe"  # Artist
    exif[0x0110] = "Pixel 9"  # Model
    exif[0x8825] = {1: "N", 2: (51.0, 30.0, 0.0), 3: "W", 4: (0.0, 7.0, 0.0)}
    out = io.BytesIO()
    im.save(out, format="JPEG", exif=exif)
    return out.getvalue()


def test_image_metadata_and_clean():
    data = jpeg_with_gps()
    info = metadata.info(data, "photo.jpg")
    names = [f["name"] for f in info["fields"]]
    assert "GPS location" in names and "Artist" in names
    assert info["fields"][0]["value"] == "51.50000, -0.11667"
    cleaned, report = metadata.clean(data, "photo.jpg")
    assert report["name"] == "photo (clean).jpg"
    assert {"GPS location", "Artist", "Model"} <= {f["name"] for f in report["removed"]}
    assert metadata.info(cleaned, "photo.jpg")["fields"] == []


def test_pdf_metadata_and_clean():
    from pypdf import PdfWriter

    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.add_metadata({"/Author": "Jane Doe", "/Title": "Secret plan"})
    out = io.BytesIO()
    w.write(out)
    info = metadata.info(out.getvalue(), "plan.pdf")
    assert "Author" in info["sensitive"]
    cleaned, report = metadata.clean(out.getvalue(), "plan.pdf")
    assert "Author" in [f["name"] for f in report["removed"]]
    assert "Jane Doe" not in str(metadata.info(cleaned, "plan.pdf"))


def test_office_metadata_and_clean():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("docProps/core.xml", '<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>Jane Doe</dc:creator>'
                   "<cp:lastModifiedBy>Bob</cp:lastModifiedBy></cp:coreProperties>")
        z.writestr("docProps/app.xml", "<Properties><Company>Acme Ltd</Company><Application>Word</Application></Properties>")
    info = metadata.info(out.getvalue(), "cv.docx")
    assert {"Author", "Last modified by", "Company"} <= set(info["sensitive"])
    cleaned, report = metadata.clean(out.getvalue(), "cv.docx")
    after = metadata.info(cleaned, "cv.docx")
    assert after["sensitive"] == [] and [f["name"] for f in after["fields"]] == ["Application"]
    assert zipfile.ZipFile(io.BytesIO(cleaned)).read("word/document.xml") == b"<w:document/>"


def test_unsupported_type():
    with pytest.raises(metadata.Unsupported):
        metadata.info(b"x", "song.mp3")


# -- permissions ----------------------------------------------------------------------------------------

def test_app_names():
    assert permissions.app_name("Microsoft.WindowsCamera_8wekyb3d8bbwe", True) == "Windows Camera"
    assert permissions.app_name("C:#Program Files#Zoom#bin#Zoom.exe", False) == "Zoom.exe"


def test_changes_report_new_access_and_regressions():
    old = {"capabilities": [{"key": "webcam", "allowed": [{"id": "a", "name": "A"}]}],
           "settings": [{"key": "adid", "title": "Advertising ID", "sharing": False}]}
    new = {"capabilities": [{"key": "webcam", "title": "Camera", "allowed": [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}]}],
           "settings": [{"key": "adid", "title": "Advertising ID", "sharing": True}]}
    assert permissions.changes(old, new) == ["B can now use your camera.", "Advertising ID was switched back on."]
    assert permissions.changes(None, new) == []


def test_report_runs_on_this_pc():
    r = permissions.report()
    assert {s["key"] for s in r["settings"]} >= {"adid", "speech", "diagnostic"}


# -- breach ---------------------------------------------------------------------------------------------

def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_password_range_sends_only_prefix():
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, text="0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n")

    assert "0018A45C" in breach.password_range("21bd1", mock_client(handler))
    assert str(seen[0].url) == "https://api.pwnedpasswords.com/range/21BD1"
    assert seen[0].headers["Add-Padding"] == "true"
    with pytest.raises(breach.BreachError):
        breach.password_range("21bd1x", mock_client(handler))


def test_email_needs_key_and_parses():
    def handler(req):
        assert req.headers["hibp-api-key"] == "k"
        return httpx.Response(200, json=[{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Passwords"]}])

    with pytest.raises(breach.BreachError):
        breach.email_breaches("a@b.com", "", mock_client(handler))
    assert breach.email_breaches("a@b.com", "k", mock_client(handler))[0]["name"] == "Adobe"
    assert breach.email_breaches("a@b.com", "k", mock_client(lambda r: httpx.Response(404))) == []


# -- API ------------------------------------------------------------------------------------------------

@pytest.fixture
def client(store, tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<!DOCTYPE html>")
    http = mock_client(lambda r: httpx.Response(200, text="ABC:1"))
    app = create_app(store, token=TOKEN, static_dir=ui, background=False, http_client=http)
    with TestClient(app, base_url="http://127.0.0.1") as c:
        c.headers["X-Hub-Token"] = TOKEN
        yield c


def test_health_and_token(client):
    assert client.get("/health", headers={"X-Hub-Token": ""}).json()["app"] == "privacy"
    assert client.get("/api/overview", headers={"X-Hub-Token": "x"}).status_code == 401
    assert client.get("/api/breach/range/ABCDE").text == "ABC:1"
    assert client.get("/api/breach/range/xyz").status_code == 400


def test_metadata_clean_saves_to_downloads(client, tmp_path):
    r = client.post("/api/metadata/clean?name=photo.jpg", content=jpeg_with_gps())
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["path"].endswith("photo (clean).jpg") and (tmp_path / "home" / "Downloads" / "photo (clean).jpg").is_file()
    assert client.post("/api/metadata/clean?name=photo.jpg", content=jpeg_with_gps()).json()["path"].endswith("photo (clean) 2.jpg")
    assert client.post("/api/metadata/inspect?name=a.mp3", content=b"x").status_code == 415
    assert client.post("/api/metadata/reveal", json={"path": "C:\\Windows\\notepad.exe"}).status_code == 404


@pytest.mark.usefixtures("no_git_above_tmp")
def test_file_actions(client, store, tmp_path):
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "bank.txt").write_text("Sort code 12-34-56 account 12345678")
    client.put("/api/settings", json={"scan_folders": [str(folder)], "private_folder": str(tmp_path / "Private")})
    finder.scan(store, [str(folder)])
    f = client.get("/api/files").json()["files"][0]
    assert f["samples"] == ["Sort code and account number: account ending 5678"]
    r = client.post(f"/api/files/{f['id']}/private").json()
    assert (tmp_path / "Private" / "bank.txt").is_file() and r["path"].endswith("bank.txt")
    assert client.get("/api/files").json()["files"] == []


@pytest.mark.usefixtures("no_git_above_tmp")
def test_private_folder_must_be_local(client, tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert client.put("/api/settings", json={"private_folder": str(repo / "Private")}).status_code == 400
    assert client.put("/api/settings", json={"private_folder": str(tmp_path / "OneDrive" / "Private")}).status_code == 400
    assert client.put("/api/settings", json={"private_folder": str(tmp_path / "Private")}).status_code == 200
    assert finder.private_folder_problem(str(tmp_path / "Dropbox" / "x")) is not None


def test_settings_validation(client, tmp_path):
    assert client.put("/api/settings", json={"scan_folders": [str(tmp_path / "nope")]}).status_code == 400
    assert client.put("/api/settings", json={"private_folder": "relative"}).status_code == 400
    r = client.put("/api/settings", json={"hibp_key": "secret"}).json()
    assert r["hibp_key"] == "" and r["hibp_key_set"]
    assert client.post("/api/open", json={"uri": "file:///c:/x"}).status_code == 422


def test_notifications(client, store):
    store.notify("files", "A", "b")
    assert client.get("/api/notifications?after=0&limit=50").json()["notifications"][0]["title"] == "A"


def test_card_inside_hash_is_ignored():
    assert kinds("d41d8cd98f00b204e9800998ecf8427e 4242424242424242ab") == []
    assert kinds("a4242424242424242") == []


# -- PowerShell quoting ---------------------------------------------------------------------------------

QUOTES = ["'", "\u2018", "\u2019", "\u201a", "\u201b"]


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")
@pytest.mark.parametrize("quote", QUOTES, ids=lambda q: f"U+{ord(q):04X}")
def test_powershell_keeps_quoted_text_as_text(quote):
    # A file name that would end the string early and run 'ran' if a quote style were missed.
    name = f"a{quote}; 'ran'; {quote}b"
    # Base64 keeps the console's code page from changing the curly quotes on the way back.
    script = f"[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes({ps_quote(name)}))"
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                       text=True, timeout=60, check=True)
    assert base64.b64decode(r.stdout.strip()).decode("utf-8") == name


def test_recycle_quotes_the_file_path(client, store, tmp_path, monkeypatch):
    f = tmp_path / f"password {''.join(QUOTES)}.txt"
    f.write_text("password = supersecret1")
    finder.scan(store, [str(tmp_path)])
    fid = next(x["id"] for x in store.found() if x["path"] == str(f))
    calls = []
    # PowerShell is never started here, so nothing is recycled.
    monkeypatch.setattr(subprocess, "run", lambda args, **_kw: calls.append(args))
    assert client.post(f"/api/files/{fid}/recycle").status_code == 409  # the file is still there
    assert f"DeleteFile({ps_quote(str(f))}, " in calls[0][-1]
    assert f.is_file()

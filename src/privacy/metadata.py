"""Hidden details in photos, PDFs and Office files, and making a clean copy without them.

- Photos (JPEG, PNG, WebP, TIFF, HEIC is not supported): EXIF, including GPS location, camera, owner name,
  date taken and editing software. The clean copy keeps only the pixels (and the orientation, applied).
- PDFs: author, creator, producer, title, subject, keywords, dates and XMP metadata.
- Word, Excel and PowerPoint: author, last modified by, company, manager, comments, revision count,
  template, custom properties.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff"}
PDF_EXT = {".pdf"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
SUPPORTED = IMAGE_EXT | PDF_EXT | OFFICE_EXT


class Unsupported(ValueError):
    pass


def kind_of(name: str) -> str:
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if ext in IMAGE_EXT:
        return "image"
    if ext in PDF_EXT:
        return "pdf"
    if ext in OFFICE_EXT:
        return "office"
    raise Unsupported("Photos (JPEG, PNG, WebP, TIFF), PDFs and Word, Excel or PowerPoint files are supported.")


def clean_name(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    return f"{stem} (clean).{ext}" if dot else f"{name} (clean)"


# -- photos ---------------------------------------------------------------------------------------------

def _gps(gps: dict) -> str | None:
    def deg(v, ref):
        try:
            d, m, s = (float(x) for x in v)
        except (TypeError, ValueError):
            return None
        val = d + m / 60 + s / 3600
        return -val if ref in ("S", "W") else val

    lat = deg(gps.get(2), gps.get(1))
    lon = deg(gps.get(4), gps.get(3))
    if lat is None or lon is None:
        return None
    return f"{lat:.5f}, {lon:.5f}"


def image_info(data: bytes) -> list[dict[str, str]]:
    from PIL import ExifTags, Image

    out = []
    with Image.open(io.BytesIO(data)) as im:
        exif = im.getexif()
        for tag, value in exif.items():
            name = ExifTags.TAGS.get(tag, f"Tag {tag}")
            if name in ("ExifOffset", "GPSInfo"):
                continue
            out.append({"name": name, "value": _short(value)})
        try:
            gps = exif.get_ifd(0x8825)
        except Exception:  # noqa: BLE001
            gps = {}
        if gps:
            where = _gps(gps)
            out.insert(0, {"name": "GPS location", "value": where or "present", "sensitive": "yes"})
        try:
            for tag, value in exif.get_ifd(0x8769).items():
                name = ExifTags.TAGS.get(tag, f"Tag {tag}")
                if name not in ("MakerNote", "UserComment") or value:
                    out.append({"name": name, "value": _short(value)})
        except Exception:  # noqa: BLE001
            pass
        for k, v in (im.info or {}).items():
            if k in ("exif", "icc_profile", "dpi", "gamma", "transparency", "duration", "loop", "background", "progressive",
                     "progression", "adobe", "adobe_transform") or k.startswith("jfif"):
                continue
            out.append({"name": f"{k}", "value": _short(v)})
        if im.info.get("xmp") or "XML:com.adobe.xmp" in im.info:
            out.append({"name": "XMP", "value": "present"})
    for o in out:
        if o["name"] in ("Artist", "Copyright", "XPAuthor", "CameraOwnerName", "BodySerialNumber", "LensSerialNumber",
                         "HostComputer", "OwnerName"):
            o["sensitive"] = "yes"
    return out


def image_clean(data: bytes, name: str) -> bytes:
    from PIL import Image, ImageOps

    with Image.open(io.BytesIO(data)) as im:
        fmt = im.format or "PNG"
        # A plain copy (not the file object), rotated upright so dropping the orientation tag changes nothing.
        clean = ImageOps.exif_transpose(im) or im.copy()
    if fmt == "JPEG" and clean.mode not in ("RGB", "L", "CMYK"):
        clean = clean.convert("RGB")
    clean.info = {}
    kwargs: dict[str, Any] = {"quality": 95} if fmt == "JPEG" else {}
    out = io.BytesIO()
    clean.save(out, format=fmt, **kwargs)
    return out.getvalue()


# -- PDFs -----------------------------------------------------------------------------------------------

def pdf_info(data: bytes) -> list[dict[str, str]]:
    from pypdf import PdfReader

    r = PdfReader(io.BytesIO(data))
    if r.is_encrypted:
        raise Unsupported("This PDF is password-protected.")
    out = [{"name": k.lstrip("/"), "value": _short(v)} for k, v in (r.metadata or {}).items()]
    if "/Metadata" in r.trailer["/Root"]:
        out.append({"name": "XMP metadata", "value": "present"})
    for o in out:
        if o["name"] in ("Author", "Creator", "Producer", "XMP metadata"):
            o["sensitive"] = "yes" if o["name"] == "Author" else ""
    return out


def pdf_clean(data: bytes, name: str) -> bytes:
    from pypdf import PdfReader, PdfWriter

    r = PdfReader(io.BytesIO(data))
    if r.is_encrypted:
        raise Unsupported("This PDF is password-protected.")
    w = PdfWriter(clone_from=r)
    w.metadata = None
    root = w._root_object  # noqa: SLF001
    if "/Metadata" in root:
        del root["/Metadata"]
    for page in w.pages:
        if "/Metadata" in page:
            del page["/Metadata"]
        if "/PieceInfo" in page:
            del page["/PieceInfo"]
    w.add_metadata({"/Producer": ""})
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


# -- Office ---------------------------------------------------------------------------------------------

CORE_FIELDS = {"creator": "Author", "lastModifiedBy": "Last modified by", "title": "Title", "subject": "Subject",
               "description": "Comments", "keywords": "Keywords", "category": "Category", "created": "Created",
               "modified": "Modified", "revision": "Revision", "lastPrinted": "Last printed", "contentStatus": "Status"}
APP_FIELDS = {"Company": "Company", "Manager": "Manager", "Template": "Template", "TotalTime": "Editing time (minutes)",
              "Application": "Application", "HyperlinkBase": "Hyperlink base"}
PERSONAL = {"Author", "Last modified by", "Company", "Manager", "Comments"}


def _xml_fields(text: str, fields: dict[str, str]) -> list[dict[str, str]]:
    out = []
    for tag, label in fields.items():
        m = re.search(rf"<(?:\w+:)?{tag}\b[^>]*>(.*?)</(?:\w+:)?{tag}>", text, re.S)
        if m and m.group(1).strip():
            out.append({"name": label, "value": _short(re.sub(r"<[^>]+>", "", m.group(1)).strip()),
                        "sensitive": "yes" if label in PERSONAL else ""})
    return out


def office_info(data: bytes) -> list[dict[str, str]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise Unsupported("This doesn't look like a Word, Excel or PowerPoint file.") from e
    out: list[dict[str, str]] = []
    names = set(z.namelist())
    if "docProps/core.xml" in names:
        out += _xml_fields(z.read("docProps/core.xml").decode("utf-8", "ignore"), CORE_FIELDS)
    if "docProps/app.xml" in names:
        out += _xml_fields(z.read("docProps/app.xml").decode("utf-8", "ignore"), APP_FIELDS)
    if "docProps/custom.xml" in names:
        for m in re.finditer(r'<property[^>]*name="([^"]+)"[^>]*>(.*?)</property>', z.read("docProps/custom.xml").decode("utf-8", "ignore"), re.S):
            out.append({"name": f"Custom: {m.group(1)}", "value": _short(re.sub(r"<[^>]+>", "", m.group(2))), "sensitive": ""})
    comments = [n for n in names if re.search(r"(comments\d*\.xml|commentsExtended|people\.xml|threadedComments)", n)]
    if comments:
        out.append({"name": "Comments and reviewers", "value": f"{len(comments)} part(s): names of people who commented",
                    "sensitive": "yes"})
    return out


EMPTY_CORE = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
              '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
              'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
              'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>')


def office_clean(data: bytes, name: str) -> bytes:
    """Empties the core properties, removes the personal fields from app.xml and drops custom properties.
    Comments are left in place (removing them would change the document), but flagged in the report."""
    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            body = src.read(info.filename)
            if info.filename == "docProps/core.xml":
                body = EMPTY_CORE.encode()
            elif info.filename == "docProps/app.xml":
                text = body.decode("utf-8", "ignore")
                for tag in ("Company", "Manager", "Template", "TotalTime", "HyperlinkBase"):
                    text = re.sub(rf"<{tag}>.*?</{tag}>|<{tag}/>", "", text, flags=re.S)
                body = text.encode()
            elif info.filename == "docProps/custom.xml":
                body = re.sub(rb"<property\b.*?</property>", b"", body, flags=re.S)
            dst.writestr(info, body)
    return out.getvalue()


# -- entry points ---------------------------------------------------------------------------------------

def info(data: bytes, name: str) -> dict[str, Any]:
    kind = kind_of(name)
    try:
        fields = {"image": image_info, "pdf": pdf_info, "office": office_info}[kind](data)
    except Unsupported:
        raise
    except Exception as e:  # noqa: BLE001
        raise Unsupported(f"Couldn't read this file ({e.__class__.__name__}).") from e
    return {"name": name, "kind": kind, "fields": fields,
            "sensitive": [f["name"] for f in fields if f.get("sensitive") == "yes"]}


def clean(data: bytes, name: str) -> tuple[bytes, dict[str, Any]]:
    kind = kind_of(name)
    before = info(data, name)
    try:
        cleaned = {"image": image_clean, "pdf": pdf_clean, "office": office_clean}[kind](data, name)
    except Unsupported:
        raise
    except Exception as e:  # noqa: BLE001
        raise Unsupported(f"Couldn't clean this file ({e.__class__.__name__}).") from e
    after = info(cleaned, name)
    left = {f["name"] for f in after["fields"]}
    removed = [f for f in before["fields"] if f["name"] not in left]
    return cleaned, {"removed": removed, "kept": after["fields"], "name": clean_name(name)}


def _short(v: Any) -> str:
    if isinstance(v, bytes):
        try:
            v = v.decode("utf-8").strip("\0 ")
        except UnicodeDecodeError:
            return f"{len(v)} bytes of data"
    s = str(v)
    return s if len(s) <= 120 else s[:117] + "…"

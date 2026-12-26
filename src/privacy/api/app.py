"""Privacy's local API (hub backend contract v1: loopback only, /health open, token on the rest)."""

from __future__ import annotations

import os
import subprocess
import threading
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .. import APP_ID, breach, finder, metadata, permissions, settings
from ..hubcontract import HubGuard, SecurityHeaders
from ..store import Store
from ..winutil import ps_quote

MAX_UPLOAD = 100 * 1024 * 1024


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SettingsIn(Strict):
    scan_folders: list[str] | None = Field(default=None, max_length=20)
    private_folder: str | None = Field(default=None, max_length=300)
    scan_every_days: int | None = Field(default=None, ge=0, le=90)
    permissions_every_days: int | None = Field(default=None, ge=0, le=30)
    hibp_key: str | None = Field(default=None, max_length=100)


class EmailIn(Strict):
    email: str = Field(max_length=320)


class PathIn(Strict):
    path: str = Field(max_length=500)


class OpenIn(Strict):
    uri: str = Field(max_length=200, pattern=r"^ms-settings:[a-z\-]*$")


class ReadIn(Strict):
    up_to: int = Field(ge=0)


class Background:
    """The periodic file search and permissions check, each on its own thread."""

    def __init__(self, store: Store, enabled: bool):
        self.store = store
        self.enabled = enabled
        self.stop = threading.Event()
        self.busy: dict[str, str] = {}

    def start(self) -> None:
        if self.enabled:
            threading.Thread(target=self._loop, daemon=True, name="privacy-jobs").start()

    def _due(self, last_key: str, days_key: str) -> bool:
        days = int(self.store.settings().get(days_key) or 0)
        last = (self.store.get(last_key) or {}).get("checked_at")
        return days > 0 and (not last or datetime.fromisoformat(last) < datetime.now(UTC) - timedelta(days=days))

    def _loop(self) -> None:
        self.stop.wait(30)
        while not self.stop.is_set():
            try:
                if self._due("permissions", "permissions_every_days"):
                    self.run_permissions()
                if self._due("scan_last", "scan_every_days"):
                    self.run_scan()
            except Exception as e:  # noqa: BLE001
                self.store.put("last_error", {"at": datetime.now(UTC).isoformat(), "error": repr(e)[:300]})
            self.stop.wait(1800)

    def run_permissions(self) -> dict[str, Any]:
        old = self.store.get("permissions")
        new = permissions.report()
        self.store.put("permissions", new)
        for text in permissions.changes(old, new)[:8]:
            self.store.notify("permissions", "Privacy setting changed", text, "permissions")
        return new

    def run_scan(self) -> dict[str, Any]:
        self.busy["scan"] = "Looking for personal files"
        try:
            r = finder.scan(self.store, self.store.settings()["scan_folders"],
                            progress=lambda m: self.busy.__setitem__("scan", f"Looking for personal files: {m}"))
            new = r.pop("new_items")
            first = self.store.get("scan_count", 0) == 0
            self.store.put("scan_count", self.store.get("scan_count", 0) + 1)
            risky = [n for n in new if n["places"] or n["score"] >= 3]
            if risky and not first:
                self.store.notify("files", f"{len(risky)} new file(s) with personal details",
                                  ", ".join(n["name"] for n in risky[:4]), "files")
            return r
        finally:
            self.busy.pop("scan", None)

    def run_in_background(self, job: str) -> bool:
        if job in self.busy:
            return False
        fn = {"scan": self.run_scan, "permissions": self.run_permissions}[job]
        self.busy[job] = "Starting"

        def once() -> None:
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                self.store.put("last_error", {"at": datetime.now(UTC).isoformat(), "error": repr(e)[:300]})
            finally:
                self.busy.pop(job, None)

        threading.Thread(target=once, daemon=True).start()
        return True


def create_app(store: Store, *, token: str, origins: list[str] | None = None, docs: bool = False,
               static_dir: Path | None = None, background: bool = True, http_client=None):
    jobs = Background(store, background)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        jobs.start()
        yield
        jobs.stop.set()
        store.close()

    app = FastAPI(title="Privacy API", version=version("privacy"), lifespan=lifespan,
                  docs_url="/docs" if docs else None, redoc_url=None, openapi_url="/openapi.json" if docs else None)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "app": APP_ID, "version": version("privacy")}

    @app.get("/api/status")
    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        found = store.found()
        perms = store.get("permissions")
        return {"files": {"count": len(found), "risky": sum(1 for f in found if f["places"]), "last": store.get("scan_last")},
                "permissions": {"sharing": perms["sharing"] if perms else None, "checked_at": perms["checked_at"] if perms else None},
                "busy": dict(jobs.busy)}

    @app.post("/api/run/{job}")
    def run(job: str) -> dict[str, Any]:
        if job not in ("scan", "permissions"):
            raise HTTPException(404, "unknown job")
        return {"started": jobs.run_in_background(job), "busy": dict(jobs.busy)}

    # -- sensitive files ----------------------------------------------------------------------------
    @app.get("/api/files")
    def files(closed: bool = False) -> dict[str, Any]:
        return {"files": store.found(include_closed=closed), "last": store.get("scan_last"),
                "folders": store.settings()["scan_folders"], "busy": jobs.busy.get("scan")}

    def _found(fid: int) -> dict[str, Any]:
        f = store.found_one(fid)
        if not f:
            raise HTTPException(404, "no such file")
        if not Path(f["path"]).is_file():
            store.exec("UPDATE found SET status='gone' WHERE id=?", (fid,))
            raise HTTPException(409, "The file isn't there any more.")
        return f

    @app.post("/api/files/{fid}/reveal")
    def reveal(fid: int) -> dict[str, Any]:
        f = _found(fid)
        subprocess.Popen(["explorer.exe", f"/select,{f['path']}"])  # noqa: S603,S607
        return {"ok": True}

    @app.post("/api/files/{fid}/recycle")
    def recycle(fid: int) -> dict[str, Any]:
        f = _found(fid)
        script = ("Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile("
                  + ps_quote(f["path"]) + ", 'OnlyErrorDialogs', 'SendToRecycleBin')")
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                       timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if Path(f["path"]).exists():
            raise HTTPException(409, "Windows didn't move it to the Recycle Bin (it may be open in another program).")
        store.exec("UPDATE found SET status='deleted' WHERE id=?", (fid,))
        return {"ok": True}

    @app.post("/api/files/{fid}/private")
    def private(fid: int) -> dict[str, Any]:
        f = _found(fid)
        try:
            dest = finder.move_private(f["path"], store.settings()["private_folder"])
        except ValueError as e:
            raise HTTPException(409, str(e)) from e
        except OSError as e:
            raise HTTPException(409, f"Couldn't move it ({e.strerror or e}).") from e
        store.exec("UPDATE found SET status='moved', path=? WHERE id=?", (dest, fid))
        return {"ok": True, "path": dest}

    @app.post("/api/files/{fid}/ignore")
    def ignore(fid: int) -> dict[str, Any]:
        if not store.exec("UPDATE found SET status='ignored' WHERE id=?", (fid,)):
            raise HTTPException(404, "no such file")
        return {"ok": True}

    @app.post("/api/files/{fid}/reopen")
    def reopen(fid: int) -> dict[str, Any]:
        if not store.exec("UPDATE found SET status='open' WHERE id=? AND status='ignored'", (fid,)):
            raise HTTPException(404, "no such file")
        return {"ok": True}

    # -- metadata cleaner (the file is sent as the raw body; nothing is saved) ----------------------
    async def _body(request: Request) -> bytes:
        if int(request.headers.get("content-length") or 0) > MAX_UPLOAD:
            raise HTTPException(413, "Files up to 100 MB can be cleaned.")
        data = await request.body()
        if not data:
            raise HTTPException(400, "No file was sent.")
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, "Files up to 100 MB can be cleaned.")
        return data

    @app.post("/api/metadata/inspect")
    async def meta_inspect(request: Request, name: str) -> dict[str, Any]:
        data = await _body(request)
        try:
            return metadata.info(data, name)
        except metadata.Unsupported as e:
            raise HTTPException(415, str(e)) from e

    cleaned_files: set[str] = set()

    @app.post("/api/metadata/clean")
    async def meta_clean(request: Request, name: str) -> dict[str, Any]:
        """Cleans the file and saves the copy in your Downloads folder as "<name> (clean).<ext>"."""
        data = await _body(request)
        try:
            cleaned, report = metadata.clean(data, name)
        except metadata.Unsupported as e:
            raise HTTPException(415, str(e)) from e
        folder = settings.home() / "Downloads"
        folder.mkdir(exist_ok=True)
        safe = Path(report["name"]).name.strip() or "file (clean)"
        dest = folder / safe
        n = 2
        while dest.exists():
            stem, dot, ext = safe.rpartition(".")
            dest = folder / (f"{stem} {n}.{ext}" if dot else f"{safe} {n}")
            n += 1
        dest.write_bytes(cleaned)
        cleaned_files.add(str(dest))
        return {**report, "path": str(dest), "size": len(cleaned)}

    @app.post("/api/metadata/reveal")
    def meta_reveal(body: PathIn) -> dict[str, Any]:
        if body.path not in cleaned_files or not Path(body.path).is_file():
            raise HTTPException(404, "Only copies cleaned in this session can be shown.")
        subprocess.Popen(["explorer.exe", f"/select,{body.path}"])  # noqa: S603,S607
        return {"ok": True}

    # -- permissions ----------------------------------------------------------------------------------
    @app.get("/api/permissions")
    def perms(refresh: bool = False) -> dict[str, Any]:
        r = store.get("permissions")
        if refresh or not r:
            r = jobs.run_permissions()
        return r

    @app.post("/api/permissions/fix/{key}")
    def fix(key: str) -> dict[str, Any]:
        try:
            permissions.fix(key)
        except KeyError as e:
            raise HTTPException(404, "no such setting") from e
        except OSError as e:
            raise HTTPException(409, f"Windows refused the change ({e.strerror or e}).") from e
        r = permissions.report()
        store.put("permissions", r)
        return r

    @app.post("/api/open")
    def open_settings(body: OpenIn) -> dict[str, Any]:
        os.startfile(body.uri)  # type: ignore[attr-defined]  # noqa: S606
        return {"ok": True}

    # -- breach check ---------------------------------------------------------------------------------
    @app.get("/api/breach/range/{prefix}")
    def pwned_range(prefix: str) -> Response:
        try:
            return Response(breach.password_range(prefix, http_client), media_type="text/plain")
        except breach.BreachError as e:
            raise HTTPException(502 if "answered" in str(e) or "reach" in str(e) else 400, str(e)) from e

    @app.post("/api/breach/email")
    def pwned_email(body: EmailIn) -> dict[str, Any]:
        try:
            return {"breaches": breach.email_breaches(body.email.strip(), store.settings().get("hibp_key", ""), http_client)}
        except breach.BreachError as e:
            raise HTTPException(400, str(e)) from e

    # -- settings ---------------------------------------------------------------------------------------
    @app.get("/api/settings")
    def get_settings() -> dict[str, Any]:
        s = store.settings()
        return {**s, "hibp_key": "", "hibp_key_set": bool(s.get("hibp_key"))}

    @app.put("/api/settings")
    def put_settings(body: SettingsIn) -> dict[str, Any]:
        patch = body.model_dump(exclude_none=True)
        if "scan_folders" in patch:
            bad = [p for p in patch["scan_folders"] if not Path(p).is_dir()]
            if bad:
                raise HTTPException(400, f"Folder not found: {bad[0]}")
            patch["scan_folders"] = [str(Path(p)) for p in patch["scan_folders"] if p.strip()]
        if "private_folder" in patch and not Path(patch["private_folder"]).is_absolute():
            raise HTTPException(400, "The private folder needs a full path, like C:\\Users\\you\\Private.")
        if "private_folder" in patch and (problem := finder.private_folder_problem(patch["private_folder"])):
            raise HTTPException(400, problem)
        if patch.get("hibp_key") == "":
            patch.pop("hibp_key")
        store.save_settings(patch)
        return get_settings()

    @app.delete("/api/settings/hibp-key")
    def forget_key() -> dict[str, Any]:
        store.save_settings({"hibp_key": ""})
        return get_settings()

    # -- notifications (read by MyHub) ------------------------------------------------------------------
    @app.get("/api/notifications")
    def notifications(after: int = 0, limit: int = 50) -> dict[str, Any]:
        rows = store.notifications(after, min(max(limit, 1), 200))
        unread = store.rows("SELECT COUNT(*) n FROM notifications WHERE read=0")[0]["n"]
        return {"notifications": rows, "unread": unread}

    @app.post("/api/notifications/read")
    def mark_read(body: ReadIn) -> dict[str, Any]:
        store.exec("UPDATE notifications SET read=1 WHERE id<=?", (body.up_to,))
        return {"ok": True}

    if static_dir and (static_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="ui")
    guarded = HubGuard(app, token, open_paths={"/", "/index.html", "/app.js", "/styles.css", "/favicon.svg"})
    origins = list(origins or [])
    secured = SecurityHeaders(guarded, origins=origins)
    if not origins:
        return secured
    return CORSMiddleware(secured, allow_origins=origins, allow_methods=["GET", "POST", "PUT", "DELETE"],
                          allow_headers=["X-Hub-Token", "Content-Type"], expose_headers=["X-Removed", "X-Removed-Count"])

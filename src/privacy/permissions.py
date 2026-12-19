"""Which apps can use your camera, microphone, location and other private things, when they last did, and
how Windows' own privacy settings are set.

Read from your part of the registry (no administrator rights needed). Settings that live in your part of
the registry can be switched to the private choice from here; the rest link to the right Settings page.
"""

from __future__ import annotations

import re
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

if sys.platform == "win32":
    import winreg
else:  # tests on other systems
    winreg = None  # type: ignore[assignment]

CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
CAPABILITIES = [
    ("webcam", "Camera", "ms-settings:privacy-webcam"),
    ("microphone", "Microphone", "ms-settings:privacy-microphone"),
    ("location", "Location", "ms-settings:privacy-location"),
    ("graphicsCaptureProgrammatic", "Screen capture", "ms-settings:privacy-graphicscaptureprogrammatic"),
    ("contacts", "Contacts", "ms-settings:privacy-contacts"),
    ("appointments", "Calendar", "ms-settings:privacy-calendar"),
    ("email", "Email", "ms-settings:privacy-email"),
    ("phoneCallHistory", "Call history", "ms-settings:privacy-callhistory"),
    ("userAccountInformation", "Account info", "ms-settings:privacy-accountinfo"),
    ("broadFileSystemAccess", "All your files", "ms-settings:privacy-broadfilesystemaccess"),
]

# Each setting: where it's read, which values mean "sharing", and the private value it can be set to.
SETTINGS: list[dict[str, Any]] = [
    {"key": "adid", "title": "Advertising ID", "path": r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
     "name": "Enabled", "on": {1, None}, "private": 0,
     "explain": "Gives apps an ID so ads can follow you between them.", "link": "ms-settings:privacy-general"},
    {"key": "tailored", "title": "Tailored experiences", "path": r"Software\Microsoft\Windows\CurrentVersion\Privacy",
     "name": "TailoredExperiencesWithDiagnosticDataEnabled", "on": {1, None}, "private": 0,
     "explain": "Lets Microsoft use your diagnostic data for personalised tips and ads.", "link": "ms-settings:privacy-feedback"},
    {"key": "language", "title": "Websites see your language list", "path": r"Control Panel\International\User Profile",
     "name": "HttpAcceptLanguageOptOut", "on": {0, None}, "private": 1,
     "explain": "Lets websites read the languages you've installed, which helps fingerprint you.", "link": "ms-settings:privacy-general"},
    {"key": "applaunch", "title": "Tracking app launches", "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
     "name": "Start_TrackProgs", "on": {1, None}, "private": 0,
     "explain": "Windows records which apps you open to rank Start and search results.", "link": "ms-settings:privacy-general"},
    {"key": "settings_ads", "title": "Suggested content in Settings",
     "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "name": "SubscribedContent-338393Enabled",
     "also": ["SubscribedContent-353694Enabled", "SubscribedContent-353696Enabled"], "on": {1, None}, "private": 0,
     "explain": "Promotions and suggestions shown inside the Settings app.", "link": "ms-settings:privacy-general"},
    {"key": "start_ads", "title": "Suggestions in Start", "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
     "name": "SubscribedContent-338388Enabled", "also": ["SystemPaneSuggestionsEnabled"], "on": {1, None}, "private": 0,
     "explain": "App suggestions (adverts) in the Start menu.", "link": "ms-settings:personalization-start"},
    {"key": "lock_ads", "title": "Tips and adverts on the lock screen",
     "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "name": "RotatingLockScreenOverlayEnabled",
     "also": ["SubscribedContent-338387Enabled"], "on": {1, None}, "private": 0,
     "explain": "Fun facts, tips and offers on the lock screen.", "link": "ms-settings:lockscreen"},
    {"key": "silent_apps", "title": "Apps installed without asking",
     "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "name": "SilentInstalledAppsEnabled",
     "on": {1, None}, "private": 0, "explain": "Lets Windows install suggested apps (like games) by itself.", "link": None},
    {"key": "tips", "title": "Tips and suggestions notifications",
     "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "name": "SubscribedContent-338389Enabled",
     "on": {1, None}, "private": 0, "explain": "Notifications suggesting ways to 'get the most out of Windows'.",
     "link": "ms-settings:notifications"},
    {"key": "speech", "title": "Online speech recognition", "path": r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy",
     "name": "HasAccepted", "on": {1}, "private": 0,
     "explain": "Sends your voice to Microsoft's servers when you dictate or talk to apps.", "link": "ms-settings:privacy-speech"},
    {"key": "inking", "title": "Inking and typing personalisation", "path": r"Software\Microsoft\InputPersonalization",
     "name": "RestrictImplicitTextCollection", "on": {0, None}, "private": 1, "also_private": {"RestrictImplicitInkCollection": 1},
     "explain": "Builds a personal dictionary from what you type and write.", "link": "ms-settings:privacy-speechtyping"},
    {"key": "web_search", "title": "Web results in Start search", "path": r"Software\Policies\Microsoft\Windows\Explorer",
     "name": "DisableSearchBoxSuggestions", "on": {0, None}, "private": 1,
     "explain": "Sends what you type into Start search to Bing.", "link": "ms-settings:search-permissions",
     "note": "Takes effect after you sign out and back in."},
]
READ_ONLY: list[dict[str, Any]] = [
    {"key": "diagnostic", "title": "Optional diagnostic data", "hive": "HKLM",
     "path": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "name": "AllowTelemetry", "on": {3},
     "explain": "Sends extra details about how you use Windows and apps to Microsoft.", "link": "ms-settings:privacy-feedback"},
    {"key": "activity", "title": "Activity history", "hive": "HKLM", "path": r"SOFTWARE\Policies\Microsoft\Windows\System",
     "name": "PublishUserActivities", "on": {1, None},
     "explain": "Keeps a history of the apps, files and sites you use on this PC.", "link": "ms-settings:privacy-activityhistory"},
    {"key": "findmydevice", "title": "Find my device", "hive": "HKLM", "path": r"SOFTWARE\Microsoft\MdmCommon\SettingValues",
     "name": "LocationSyncEnabled", "on": {1},
     "explain": "Sends this PC's location to Microsoft so you can find it if lost (useful, but it's sharing).",
     "link": "ms-settings:findmydevice"},
]


def _hive(name: str):
    return winreg.HKEY_LOCAL_MACHINE if name == "HKLM" else winreg.HKEY_CURRENT_USER


def read_value(path: str, name: str, hive: str = "HKCU") -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(_hive(hive), path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def filetime(v: Any) -> datetime | None:
    if not isinstance(v, int) or v <= 0:
        return None
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=v / 10)


def app_name(key: str, packaged: bool) -> str:
    if not packaged:
        path = key.replace("#", "\\")
        return path.rsplit("\\", 1)[-1]
    family = key.split("_")[0]
    parts = family.split(".")
    name = parts[-1] if len(parts) > 1 else family
    if len(parts) > 2 and parts[-1].lower() in ("app", "desktop"):
        name = parts[-2]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)


def _apps(path: str, packaged: bool) -> list[dict[str, Any]]:
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if sub == "NonPackaged":
                    continue
                full = f"{path}\\{sub}"
                value = read_value(full, "Value")
                start, stop = filetime(read_value(full, "LastUsedTimeStart")), filetime(read_value(full, "LastUsedTimeStop"))
                out.append({"id": sub, "name": app_name(sub, packaged), "path": sub.replace("#", "\\") if not packaged else None,
                            "allowed": value != "Deny", "packaged": packaged,
                            "last_used": (stop or start).isoformat() if (stop or start) else None,
                            "in_use": bool(start and (not stop or start > stop))})
    except OSError:
        pass
    return out


def capabilities() -> list[dict[str, Any]]:
    out = []
    if winreg is None:
        return out
    for cap, label, link in CAPABILITIES:
        base = f"{CONSENT}\\{cap}"
        user = read_value(base, "Value")
        device = read_value(base, "Value", "HKLM")
        if user is None and device is None:
            continue
        apps = _apps(base, True) + _apps(base + "\\NonPackaged", False)
        apps.sort(key=lambda a: a["last_used"] or "", reverse=True)
        out.append({"key": cap, "title": label, "link": link, "on": user != "Deny" and device != "Deny",
                    "allowed": [a for a in apps if a["allowed"]], "denied": sum(1 for a in apps if not a["allowed"]),
                    "in_use": [a["name"] for a in apps if a["in_use"]]})
    return out


def setting_states() -> list[dict[str, Any]]:
    out = []
    for s in SETTINGS:
        v = read_value(s["path"], s["name"])
        sharing = v in s["on"]
        for extra in s.get("also", []):
            sharing = sharing or read_value(s["path"], extra) in s["on"]
        out.append({"key": s["key"], "title": s["title"], "explain": s["explain"], "link": s.get("link"),
                    "sharing": sharing, "fixable": True, "note": s.get("note")})
    for s in READ_ONLY:
        v = read_value(s["path"], s["name"], s["hive"])
        out.append({"key": s["key"], "title": s["title"], "explain": s["explain"], "link": s["link"],
                    "sharing": v in s["on"], "fixable": False, "note": None})
    return out


def fix(key: str) -> None:
    """Sets one of your own settings to the private choice."""
    s = next((x for x in SETTINGS if x["key"] == key), None)
    if s is None:
        raise KeyError(key)
    values = {s["name"]: s["private"], **{n: s["private"] for n in s.get("also", [])}, **s.get("also_private", {})}
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, s["path"], 0, winreg.KEY_SET_VALUE) as k:
        for name, value in values.items():
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))


def report() -> dict[str, Any]:
    caps = capabilities()
    sets = setting_states()
    return {"checked_at": datetime.now(UTC).isoformat(timespec="seconds"), "capabilities": caps, "settings": sets,
            "sharing": sum(1 for s in sets if s["sharing"])}


def changes(old: dict[str, Any] | None, new: dict[str, Any]) -> list[str]:
    """What got less private since the last report: apps newly allowed sensitive access, settings switched back on."""
    if not old:
        return []
    out = []
    old_caps = {c["key"]: {a["id"] for a in c["allowed"]} for c in old.get("capabilities", [])}
    for c in new["capabilities"]:
        if c["key"] not in ("webcam", "microphone", "location", "graphicsCaptureProgrammatic", "broadFileSystemAccess"):
            continue
        before = old_caps.get(c["key"], set())
        for a in c["allowed"]:
            if a["id"] not in before:
                out.append(f"{a['name']} can now use your {c['title'].lower()}.")
    old_sets = {s["key"]: s["sharing"] for s in old.get("settings", [])}
    for s in new["settings"]:
        if s["sharing"] and old_sets.get(s["key"]) is False:
            out.append(f"{s['title']} was switched back on.")
    return out

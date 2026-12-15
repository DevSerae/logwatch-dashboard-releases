"""Update checks against the releases repo, and update requests for the host updater.

Release channel: builds from the private source repo check and update from that repo (needs a read-only GitHub token,
secret GITHUB_TOKEN here and LW_GITHUB_TOKEN in /etc/default/logwatch-dashboard for update.sh); the public build is
scrubbed to the public releases repo, which needs no token.

The board never updates itself: it writes /data/update-request.json ({version, at}) when an admin clicks Update (now or
scheduled), or when they allowed automatic updates. update.sh on the host (systemd logwatch-update.path/.timer, run as
root) picks the request up, downloads that release from the repo configured on the host (never from the request),
verifies its checksum, backs up, rebuilds and rolls back if the board doesn't come back. It reports in
/data/update-status.json and leaves a heartbeat in /data/updater.json.
"""
import datetime as dt
import json
import re
import time
from pathlib import Path

import httpx

import db
from settings import DATA, secret, section

UPD = section("updates")
CHANNEL_REPO = "DevSerae/logwatch-dashboard-releases"   # release channel (public build)
REPO = str(UPD.get("repo") or CHANNEL_REPO).strip("/")
CHECK = UPD.get("check", True) is not False
CHECK_HOURS = float(UPD.get("check_hours") or 12)
AUTO_AT = str(UPD.get("auto_at") or "03:00")
REQUEST, STATUS, BEAT = DATA / "update-request.json", DATA / "update-status.json", DATA / "updater.json"
VER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def current():
    for p in (Path(__file__).with_name("VERSION"), Path(__file__).parent.parent / "VERSION"):
        if p.exists():
            return p.read_text().strip()
    return "0.0.0"


def vt(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


def _read(p):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def auto_on(con):
    v = db.kv_get(con, "update_auto", None)
    return bool(UPD.get("auto", False)) if v is None else bool(v)


def next_auto_at(now=None):
    """Next local AUTO_AT (HH:MM) as epoch seconds."""
    now = dt.datetime.fromtimestamp(now or time.time())
    try:   # a typo like "25:00" or "3" falls back to 03:00 instead of failing every check
        h, m = (int(x) for x in AUTO_AT.split(":"))
        t = now.replace(hour=h, minute=m, second=0, microsecond=0)
    except ValueError:
        t = now.replace(hour=3, minute=0, second=0, microsecond=0)
    return (t if t > now else t + dt.timedelta(days=1)).timestamp()


def _headers():
    h = {"Accept": "application/vnd.github+json", "User-Agent": "logwatch-dashboard/" + current()}
    tok = secret("GITHUB_TOKEN") or str(UPD.get("token") or "")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def check(timeout=20):
    """Ask GitHub for the latest release; queue it when automatic updates are allowed. Worker job, and the panel's
    "Check now" (which waits for the answer). A failed check is kept so the panel can say why."""
    try:
        r = httpx.get(f"https://api.github.com/repos/{REPO}/releases/latest", timeout=timeout, follow_redirects=True, headers=_headers())
        r.raise_for_status()
    except Exception as e:
        code = getattr(getattr(e, "response", None), "status_code", 0)
        why = ("the repo is private or missing: set a read-only GITHUB_TOKEN" if code == 404 and REPO == CHANNEL_REPO
               else "GitHub refused the token (expired?)" if code in (401, 403) and "Authorization" in _headers()
               else "GitHub rate limit, try again later" if code in (403, 429)
               else f"HTTP {code}" if code else "can't reach GitHub" if isinstance(e, httpx.ConnectError)
               else "GitHub didn't answer in time" if isinstance(e, httpx.TimeoutException) else type(e).__name__)
        with db.connect() as con:
            info = db.kv_get(con, "update", {}) or {}
            db.kv_set(con, "update", {**info, "error": why, "error_at": time.time()})
        print(f"updates: check failed: {why}", flush=True)
        raise
    j = r.json()
    latest = str(j.get("tag_name") or "").lstrip("v")
    info = {"latest": latest if VER_RE.match(latest) else "", "url": j.get("html_url") or "",
            "notes": str(j.get("body") or "")[:4000], "published": j.get("published_at") or "", "checked": time.time()}
    with db.connect() as con:
        db.kv_set(con, "update", info)
        if info["latest"] and vt(info["latest"]) > vt(current()) and auto_on(con) and not REQUEST.exists() \
                and db.kv_get(con, "update_skip", "") != info["latest"]:
            request(info["latest"], next_auto_at(), "automatic")
    print(f"updates: running {current()}, latest {latest or '?'}", flush=True)


def request(version, at, by):
    if not VER_RE.match(version):
        raise ValueError("bad version")
    if vt(version) <= vt(current()):
        raise ValueError(f"{version} is not newer than {current()}")
    _write_request({"action": "update", "version": version, "at": int(at), "by": by, "requested": int(time.time())})


def _write_request(d):
    tmp = REQUEST.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    tmp.replace(REQUEST)


def request_rollback(by):
    """Go back to the version before this one: update.sh restores its newest backup of that version (code, config,
    secrets; data/ stays as it is), rebuilds and health-checks, and puts this version back if that fails."""
    beat = _read(BEAT) or {}
    prev = str(beat.get("prev") or "")
    if not VER_RE.match(prev) or vt(prev) >= vt(current()):
        raise ValueError("there's no older version backed up on the board's VM")
    if REQUEST.exists():
        raise ValueError("an update is already queued: cancel it first")
    _write_request({"action": "rollback", "version": prev, "at": int(time.time()), "by": by, "requested": int(time.time())})
    return prev


def cancel():
    REQUEST.unlink(missing_ok=True)


def state(con):
    info = db.kv_get(con, "update", {}) or {}
    beat = _read(BEAT) or {}
    status = _read(STATUS) or {}
    latest = info.get("latest") or ""
    return {"current": current(), "latest": latest, "available": bool(latest) and vt(latest) > vt(current()),
            "url": info.get("url", ""), "notes": info.get("notes", ""), "checked": info.get("checked", 0),
            "published": info.get("published", ""), "error": info.get("error", "") if info.get("error_at", 0) > info.get("checked", 0) else "",
            "check": CHECK, "auto": auto_on(con), "auto_at": AUTO_AT, "repo": REPO,
            "skip": db.kv_get(con, "update_skip", ""), "later": db.kv_get(con, "update_later", 0),
            "request": _read(REQUEST), "status": status if status.get("at", 0) > time.time() - 7 * 86400 else {},
            "updater": bool(beat) and beat.get("at", 0) > time.time() - 3600, "check_hours": CHECK_HOURS,
            "seen": beat.get("at", 0), "agent": str(beat.get("agent") or ""),
            "prev": prev if VER_RE.match(prev := str(beat.get("prev") or "")) and vt(prev) < vt(current()) else ""}

"""Themes and extensions ("add-ons"), the same format as Synapse's (synapse-addon.json, docs/addons.md).

They live outside the source tree, in $LOGWATCH_DATA/addons/<id>/, so an update never touches them. Add-ons shipped with
Logwatch sit in <repo>/addons (/app/builtin-addons in the image) and are "built-in"; a user add-on with the same id
overrides the built-in one. The manifest's "apps" field says which apps an add-on is for: missing = a theme works in both,
an extension is Synapse-only (Synapse add-ons written before the field talk to Synapse's browser API).

Extensions may carry Python server code (manifest "server": "server.py", activate(ctx)). It runs inside the board, so it
only loads once an admin allows it, and that permission resets on every install or update.
"""
import asyncio
import importlib.util
import inspect
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import db
import updates
from settings import DATA

API_VERSION = 1
APP = "logwatch"
APPS = ("synapse", "logwatch")
ID = re.compile(r"[a-z0-9][a-z0-9-]{1,47}")
HERE = Path(__file__).resolve().parent
log = logging.getLogger("addons")


def builtin_dir():
    env = os.environ.get("LOGWATCH_ADDONS_BUILTIN")
    if env:
        return Path(env)
    return HERE / "builtin-addons" if (HERE / "builtin-addons").is_dir() else HERE.parent / "addons"


def user_dir():
    return DATA / "addons"


def data_dir_for(aid):
    return DATA / "addon-data" / aid


def safe_mode():
    """LOGWATCH_SAFE_MODE=1: every add-on off (server code included), for when one breaks the board."""
    return os.environ.get("LOGWATCH_SAFE_MODE") == "1"


class AddonError(ValueError):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


# ---------------------------------------------------------------- event bus
# One poller for the whole board instead of one per browser: it publishes {t: board} / {t: ai} when the signatures move,
# add-ons publish {t: addon, id, data} and {t: addons} after a reload. SSE streams and server add-ons subscribe.

class Bus:
    def __init__(self):
        self._lock = threading.Lock()
        self._queues = set()      # (loop, asyncio.Queue)
        self._fns = set()

    def publish(self, ev):
        with self._lock:
            queues, fns = list(self._queues), list(self._fns)
        for loop, q in queues:
            try:
                loop.call_soon_threadsafe(q.put_nowait, ev)
            except RuntimeError:   # that loop is gone
                pass
        for fn in fns:
            try:
                fn(ev)
            except Exception as e:
                log.warning("event handler failed: %s", e)

    def queue(self):
        q = asyncio.Queue(maxsize=200)
        item = (asyncio.get_running_loop(), q)
        with self._lock:
            self._queues.add(item)
        return q, lambda: self._drop(item)

    def _drop(self, item):
        with self._lock:
            self._queues.discard(item)

    def on(self, fn):
        with self._lock:
            self._fns.add(fn)
        return lambda: self._fns.discard(fn)


bus = Bus()
_watching = threading.Event()


def watch(sigs, every=3):
    """Start the board/AI change poller once (sigs() -> (board_sig, ai_sig))."""
    if _watching.is_set():
        return
    _watching.set()

    def loop():
        last = None
        while True:
            try:
                now = sigs()
                if last is not None:
                    if now[0] != last[0]:
                        bus.publish({"t": "board"})
                    if now[1] != last[1]:
                        bus.publish({"t": "ai"})
                last = now
            except Exception:   # database busy for a moment
                pass
            time.sleep(every)

    threading.Thread(target=loop, name="addon-bus", daemon=True).start()


# ---------------------------------------------------------------- versions

def _pv(v):
    p = [int(x) if x.isdigit() else 0 for x in re.split(r"[-+]", str(v).lstrip("v"))[0].split(".")]
    return (p + [0, 0, 0])[:3]


def _cmp(a, b):
    x, y = _pv(a), _pv(b)
    return (x > y) - (x < y)


def satisfies(version, rng):
    """Space-separated >=, >, <=, <, =, ^ and ~ comparators, all must hold; "*" or empty = any."""
    rng = (rng or "").strip()
    if not rng or rng == "*":
        return True
    for c in rng.split():
        m = re.fullmatch(r"(>=|<=|>|<|=|\^|~)?\s*v?([\d.]+)", c)
        if not m:
            continue
        op, v = m.group(1) or "=", m.group(2)
        d, (maj, mi, _) = _cmp(version, v), _pv(v)
        ok = {">=": d >= 0, ">": d > 0, "<=": d <= 0, "<": d < 0, "=": d == 0,
              "^": d >= 0 and (_pv(version)[0] == maj if maj > 0 else _pv(version)[1] == mi),
              "~": d >= 0 and _pv(version)[:2] == [maj, mi]}[op]
        if not ok:
            return False
    return True


# ---------------------------------------------------------------- state

def _all_state():
    with db.connect() as con:
        return db.kv_get(con, "addons", {}) or {}


def state_of(aid):
    return _all_state().get(aid, {})


def set_state(aid, patch):
    with db.connect() as con:
        s = db.kv_get(con, "addons", {}) or {}
        if patch is None:
            s.pop(aid, None)
        else:
            s[aid] = {**s.get(aid, {}), **patch}
        db.kv_set(con, "addons", s)


# ---------------------------------------------------------------- scan

def _rel(f):
    return isinstance(f, str) and f and not os.path.isabs(f) and ".." not in re.split(r"[\\/]", f)


def apps_of(m):
    a = m.get("apps")
    if isinstance(a, list) and a:
        return [x for x in a if isinstance(x, str)]
    return list(APPS) if m.get("type") == "theme" else ["synapse"]


def _newest(d, depth=0):
    t = d.stat().st_mtime
    if depth > 3:
        return t
    for e in d.iterdir():
        if e.name.startswith(".") or e.name in ("node_modules", "__pycache__"):
            continue
        t = max(t, _newest(e, depth + 1) if e.is_dir() else e.stat().st_mtime)
    return t


def read_addon(d: Path, builtin: bool):
    f = d / "synapse-addon.json"
    if not f.exists():
        return None
    try:
        raw = json.loads(f.read_text())
        if not isinstance(raw, dict):
            raise ValueError("not an object")
    except Exception as e:
        return {"m": {"id": d.name, "name": d.name, "version": "0.0.0", "type": "extension"}, "dir": d, "builtin": builtin,
                "overrides": False, "problems": [f"synapse-addon.json is not valid JSON: {e}"], "compatible": False, "mtime": 0}
    m = {**raw, "id": str(raw.get("id") or ""), "name": str(raw.get("name") or raw.get("id") or ""), "version": str(raw.get("version") or "0.0.0")}
    probs, hard = [], []
    if not ID.fullmatch(m["id"]):
        hard.append("id must be 2–48 lowercase letters, digits or dashes")
    if m.get("type") not in ("theme", "extension"):
        hard.append('type must be "theme" or "extension"')
    icon = m.get("icon") if isinstance(m.get("icon"), str) and re.search(r"\.(svg|png|jpe?g|gif|webp)$", m["icon"], re.I) else None
    for x in [*(m.get("styles") or []), m.get("main"), m.get("server"), icon]:
        if x is None:
            continue
        if not _rel(x):
            hard.append(f'bad path "{x}" (must be relative, inside the add-on)')
        elif not (d / x).exists():
            hard.append(f"missing file {x}")
    if m.get("type") == "theme" and (m.get("main") or m.get("server")):
        hard.append("themes are CSS and colours only; make it an extension to run code")
    if m.get("server") and not str(m["server"]).endswith(".py"):
        probs.append("server code in Logwatch is Python (server.py); this one is for Synapse")
    if (m.get("api") or 1) > API_VERSION:
        probs.append(f"needs add-on API {m['api']}; this Logwatch has API {API_VERSION}, update Logwatch")
    rng = (m.get("engines") or {}).get(APP) if isinstance(m.get("engines"), dict) else None
    if not satisfies(updates.current(), rng):
        probs.append(f"made for Logwatch {rng}; this is {updates.current()}")
    if APP not in apps_of(m):
        probs.append("made for Synapse only (its manifest's apps field doesn't list logwatch)")
    try:
        mtime = int(_newest(d) * 1000)
    except OSError:
        mtime = 0
    return {"m": m, "dir": d, "builtin": builtin, "overrides": False, "problems": hard + probs,
            "compatible": not hard and not probs, "mtime": mtime}


_cache = None


def scan():
    global _cache
    out = {}
    for root, builtin in ((builtin_dir(), True), (user_dir(), False)):
        try:
            names = sorted(n for n in os.listdir(root) if not n.startswith("."))
        except OSError:
            continue
        for n in names:
            d = root / n
            if not d.is_dir():
                continue
            a = read_addon(d, builtin)
            if not a:
                continue
            if not builtin and a["m"]["id"] != n:
                a["problems"].append(f'folder name "{n}" should match the id "{a["m"]["id"]}"')
            prev = out.get(a["m"]["id"])
            if prev and not prev["builtin"]:
                continue
            a["overrides"] = bool(prev and prev["builtin"])
            out[a["m"]["id"]] = a
    _cache = out
    return out


def addons():
    return _cache if _cache is not None else scan()


def available(a):
    return state_of(a["m"]["id"]).get("available") is not False


def view(a, owner):
    s, m = state_of(a["m"]["id"]), a["m"]
    sets = m.get("settings") or []
    server_cfg = {d["key"]: (s.get("config") or {}).get(d["key"], d.get("default")) for d in sets if isinstance(d, dict) and d.get("scope") == "server"}
    out = {"id": m["id"], "name": m["name"], "version": m["version"], "type": m.get("type"), "description": m.get("description") or "",
           "author": m.get("author") or "", "homepage": m.get("homepage") or "", "icon": m.get("icon"),
           "styles": m.get("styles") or [], "main": m.get("main"), "theme": m.get("theme"), "settings": sets,
           "serverConfig": server_cfg, "apps": apps_of(m), "builtin": a["builtin"], "overrides": a["overrides"],
           "compatible": a["compatible"], "problems": a["problems"], "rev": a["mtime"], "available": available(a),
           "forced": bool(s.get("forced"))}
    if owner:
        out |= {"hasServer": bool(m.get("server")), "trustServer": bool(s.get("trustServer")), "server": _status.get(m["id"]),
                "source": s.get("source") or {"kind": "builtin" if a["builtin"] else "folder"}, "dir": str(a["dir"]),
                "installed": s.get("installed"), "updated": s.get("updated")}
    return out


# ---------------------------------------------------------------- server code

_loaded = {}    # id -> {"routes": [...], "off": [callables], "deactivate": fn|None, "stop": Event}
_status = {}    # id -> {status, error?, at}
_lock = threading.RLock()


def _stop(aid):
    with _lock:
        lo = _loaded.pop(aid, None)
    if not lo:
        return
    lo["stop"].set()
    for f in lo["off"]:
        try:
            f()
        except Exception:
            pass
    if lo.get("deactivate"):
        try:
            lo["deactivate"]()
        except Exception as e:
            log.warning("[addon %s] deactivate failed: %s", aid, e)
    sys.modules.pop(f"lw_addon_{aid.replace('-', '_')}", None)
    _status[aid] = {"status": "stopped", "at": time.time() * 1000}


def _start(a):
    aid, m = a["m"]["id"], a["m"]
    _stop(aid)
    s = state_of(aid)
    if not m.get("server") or not s.get("trustServer") or not a["compatible"] or safe_mode() or s.get("available") is False:
        return
    lo = {"routes": [], "off": [], "deactivate": None, "stop": threading.Event()}
    ddir = data_dir_for(aid)
    ddir.mkdir(parents=True, exist_ok=True)
    alog = logging.getLogger(f"addon.{aid}")

    def route(method, path, handler, owner=False):
        """Mounted at /api/x/<id>/<path>; ":name" segments are passed in params. owner=True: admins only."""
        lo["routes"].append({"method": method.upper(), "parts": [p for p in path.strip("/").split("/") if p], "fn": handler, "owner": owner})

    def timer(fn, secs):
        secs = max(1.0, float(secs))

        def run():
            while not lo["stop"].wait(secs):
                try:
                    fn()
                except Exception as e:
                    alog.warning("timer: %s", e)
        threading.Thread(target=run, name=f"addon-{aid}-timer", daemon=True).start()

    def on(fn):
        def safe(ev):
            try:
                fn(ev)
            except Exception as e:
                alog.warning("event handler: %s", e)
        off = bus.on(safe)
        lo["off"].append(off)
        return off

    def kv_get(k, default=None):
        with db.connect() as con:
            return db.kv_get(con, f"addon:{aid}:{k}", default)

    def kv_set(k, v):
        with db.connect() as con:
            db.kv_set(con, f"addon:{aid}:{k}", v)

    def emit(data):
        """Push data to this extension's browser side (events.on, t === 'addon')."""
        bus.publish({"t": "addon", "id": aid, "data": data})

    ctx = SimpleNamespace(
        id=aid, api=API_VERSION, version=updates.current(), app=APP, data_dir=ddir, log=alog,
        kv=SimpleNamespace(get=kv_get, set=kv_set),
        connect=db.connect,                      # the board's SQLite database (read what the board shows)
        route=route, timer=timer, on=on, emit=emit,
        settings=lambda: view(a, True)["serverConfig"],
    )

    try:
        name = f"lw_addon_{aid.replace('-', '_')}"
        spec = importlib.util.spec_from_file_location(name, a["dir"] / m["server"])
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        act = getattr(mod, "activate", None)
        if not callable(act):
            raise RuntimeError("server.py must define activate(ctx)")
        r = act(ctx)
        lo["deactivate"] = r if callable(r) else getattr(mod, "deactivate", None)
        with _lock:
            _loaded[aid] = lo
        _status[aid] = {"status": "running", "at": time.time() * 1000}
    except Exception as e:
        lo["stop"].set()
        for f in lo["off"]:
            try:
                f()
            except Exception:
                pass
        _status[aid] = {"status": "error", "error": f"{type(e).__name__}: {e}"[:400], "at": time.time() * 1000}
        log.warning("[addon %s] server code failed: %s", aid, e)


def reload_all():
    lst = scan()
    for aid in list(_loaded):
        if aid not in lst:
            _stop(aid)
    for a in lst.values():
        _start(a)
    bus.publish({"t": "addons"})


def route_for(aid, method, path):
    """(handler, params, owner_only) for /api/x/<aid>/<path>, or None."""
    lo = _loaded.get(aid)
    if not lo:
        raise AddonError("extension not running", 404)
    parts = [p for p in path.split("/") if p]
    for r in lo["routes"]:
        if r["method"] not in ("ALL", method) or len(r["parts"]) != len(parts):
            continue
        params, ok = {}, True
        for p, v in zip(r["parts"], parts):
            if p.startswith(":"):
                params[p[1:]] = v
            elif p != v:
                ok = False
                break
        if ok:
            return r["fn"], params, r["owner"]
    raise AddonError("no such route", 404)


async def call(fn, req, params):
    if inspect.iscoroutinefunction(fn):
        return await fn(req, params)
    return await asyncio.to_thread(fn, req, params)


# ---------------------------------------------------------------- install / update / remove

def _manifest_dir(root: Path):
    if (root / "synapse-addon.json").exists():
        return root
    for s in sorted(root.iterdir()):
        if s.is_dir() and not s.name.startswith(".") and s.name != "__MACOSX" and (s / "synapse-addon.json").exists():
            return s
    raise AddonError("no synapse-addon.json found (at the top level or one folder down)")


def _strip_links(d: Path):
    for e in d.iterdir():
        if e.is_symlink():
            e.unlink()
        elif e.is_dir():
            _strip_links(e)


def _adopt(staged: Path, source):
    d = _manifest_dir(staged)
    _strip_links(d)
    a = read_addon(d, False)
    if not a:
        raise AddonError("no synapse-addon.json")
    bad = [p for p in a["problems"] if p.startswith(("id ", "type ", "bad path", "missing file", "themes are")) or "not valid JSON" in p]
    if bad:
        raise AddonError("; ".join(bad))
    aid = a["m"]["id"]
    user_dir().mkdir(parents=True, exist_ok=True)
    dest = user_dir() / aid
    old = dest.with_name(f"{aid}.old-{int(time.time())}")
    _stop(aid)
    if dest.exists():
        dest.rename(old)
    try:
        shutil.copytree(d, dest)
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        if old.exists():
            old.rename(dest)
        raise
    shutil.rmtree(old, ignore_errors=True)
    prev = state_of(aid)
    # server code never runs after an install or update until an admin allows it again
    set_state(aid, {"source": source, "installed": prev.get("installed") or time.time() * 1000, "updated": time.time() * 1000,
                    "trustServer": False})
    reload_all()
    return view(addons()[aid], True)


def install_git(url, ref=None):
    if not re.fullmatch(r"(https://|git@|ssh://)\S+", url or ""):
        raise AddonError("use an https:// or git@ URL")
    if ref and not re.fullmatch(r"[\w./-]{1,100}", ref) or (ref or "").startswith("-"):
        raise AddonError("bad branch or tag")
    if not shutil.which("git"):
        raise AddonError("git isn't installed in the board container; upload a .zip instead")
    with tempfile.TemporaryDirectory(prefix="lw-addon-") as tmp:
        src = Path(tmp) / "src"
        try:
            subprocess.run(["git", "clone", "--depth", "1", *(["--branch", ref] if ref else []), "--", url, str(src)],
                           check=True, capture_output=True, text=True, timeout=120, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
            commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip()
        except subprocess.CalledProcessError as e:
            raise AddonError("git clone failed: " + ((e.stderr or str(e)).strip().splitlines() or ["error"])[-1])
        except subprocess.TimeoutExpired:
            raise AddonError("git clone took over 2 minutes")
        shutil.rmtree(src / ".git", ignore_errors=True)
        return _adopt(src, {"kind": "git", "url": url, "ref": ref, "commit": commit})


MAX_UPLOAD, MAX_UNPACKED = 64 << 20, 256 << 20


def install_archive(buf: bytes, name="addon.zip"):
    if len(buf) > MAX_UPLOAD:
        raise AddonError("archive over 64 MB", 413)
    with tempfile.TemporaryDirectory(prefix="lw-addon-") as tmp:
        out = Path(tmp) / "x"
        out.mkdir()
        try:
            if buf[:2] == b"PK":
                with zipfile.ZipFile(io.BytesIO(buf)) as z:
                    infos = z.infolist()
                    if sum(i.file_size for i in infos) > MAX_UNPACKED:
                        raise AddonError("archive unpacks to over 256 MB")
                    for i in infos:
                        p = Path(i.filename)
                        if p.is_absolute() or ".." in p.parts or (i.external_attr >> 16) & 0o170000 == 0o120000:
                            continue   # outside the folder, or a symlink
                        if i.is_dir():
                            (out / p).mkdir(parents=True, exist_ok=True)
                        else:
                            (out / p).parent.mkdir(parents=True, exist_ok=True)
                            with z.open(i) as s, open(out / p, "wb") as d:
                                shutil.copyfileobj(s, d)
            else:
                with tarfile.open(fileobj=io.BytesIO(buf), mode="r:*") as t:
                    if sum(m.size for m in t.getmembers()) > MAX_UNPACKED:
                        raise AddonError("archive unpacks to over 256 MB")
                    t.extractall(out, filter="data")
        except AddonError:
            raise
        except Exception as e:
            raise AddonError(f"couldn't unpack the archive (zip or .tar.gz): {str(e).splitlines()[0] if str(e) else type(e).__name__}")
        return _adopt(out, {"kind": "upload", "file": (name or "")[:120]})


def update_addon(aid):
    s = state_of(aid)
    src = s.get("source") or {}
    if src.get("kind") != "git":
        raise AddonError("only add-ons installed from git can update themselves; upload the new archive instead")
    return install_git(src["url"], src.get("ref"))


def remove_addon(aid):
    a = addons().get(aid)
    if not a:
        raise AddonError("not found", 404)
    if a["builtin"]:
        raise AddonError("built-in add-ons ship with Logwatch; turn them off instead")
    _stop(aid)
    shutil.rmtree(a["dir"], ignore_errors=True)
    set_state(aid, None)
    reload_all()


def patch_addon(aid, body):
    a = addons().get(aid)
    if not a:
        raise AddonError("not found", 404)
    p = {k: body[k] for k in ("available", "forced", "trustServer") if isinstance(body.get(k), bool)}
    if isinstance(body.get("config"), dict):
        keys = {d.get("key") for d in a["m"].get("settings") or [] if isinstance(d, dict) and d.get("scope") == "server"}
        p["config"] = {**(state_of(aid).get("config") or {}), **{k: v for k, v in body["config"].items() if k in keys}}
    set_state(aid, p)
    _start(a)
    bus.publish({"t": "addons"})
    return view(a, True)


def _tpl(kind, aid, name):
    v = updates.current()
    if kind == "theme":
        return {
            "synapse-addon.json": json.dumps({
                "id": aid, "name": name, "version": "0.1.0", "type": "theme", "description": "A new theme for Logwatch and Synapse.",
                "apps": list(APPS), "engines": {APP: f">={v}"}, "api": API_VERSION, "styles": ["theme.css"],
                "theme": {"modes": ["dark", "light"],
                          "palette": {"dark": {"bg": "#101418", "side": "#141a20", "panel": "#1a2129", "text": "#e8eef4", "dim": "#a9b4c0", "mute": "#6f7b88"}},
                          "vars": {"all": {"--r": "10px"}}},
                "settings": [{"key": "radius", "label": "Corner radius", "type": "number", "default": 10, "min": 0, "max": 20, "var": "--r", "unit": "px"}],
            }, indent=2),
            "theme.css": f"/* {name}: scoped to this theme. Stable hooks: docs/addons.md (\"Styling hooks\"). */\n"
                         f"html[data-addon-theme='{aid}'] .side {{ border-right: 1px solid var(--stroke); }}\n",
        }
    return {
        "synapse-addon.json": json.dumps({
            "id": aid, "name": name, "version": "0.1.0", "type": "extension", "description": "A new Logwatch extension.",
            "apps": [APP], "engines": {APP: f">={v}"}, "api": API_VERSION, "main": "main.js", "styles": ["style.css"],
            "settings": [{"key": "greeting", "label": "Greeting", "type": "string", "default": f"Hello from {name}"}],
        }, indent=2),
        "main.js": f"// {name}: browser side. The full API is in docs/addons.md.\n"
                   "export default function activate(app) {\n  const { h } = app;\n"
                   f"  app.ui.command({{ id: 'hello', label: '{name}: say hello', run: () => app.toast(app.settings.get('greeting')) }});\n"
                   f"  app.ui.page({{ id: 'main', title: '{name}', sidebar: true, render: () => h('div', {{ className: 'page-pad' }}, h('h1', null, '{name}'), h('p', null, app.settings.get('greeting'))) }});\n"
                   "}\n",
        "style.css": f"/* {name} */\n",
    }


def scaffold(kind, name):
    name = (name or "").strip()[:60]
    aid = re.sub(r"^-+|-+$", "", re.sub(r"[^a-z0-9]+", "-", name.lower()))[:48] or f"my-{kind}"
    if not ID.fullmatch(aid):
        raise AddonError("pick a longer name")
    d = user_dir() / aid
    if d.exists() or aid in addons():
        raise AddonError(f"an add-on called {aid} already exists", 409)
    d.mkdir(parents=True)
    for f, body in _tpl(kind, aid, name or aid).items():
        (d / f).write_text(body)
    set_state(aid, {"source": {"kind": "folder"}, "installed": time.time() * 1000, "updated": time.time() * 1000})
    reload_all()
    return view(addons()[aid], True)


MIME = {".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon", ".woff": "font/woff",
        ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf", ".md": "text/plain; charset=utf-8", ".txt": "text/plain; charset=utf-8"}


def file_for(a, rel):
    """The file under the add-on's folder, or None (no dot-files, nothing outside, no .py: server code stays private)."""
    if not rel or any(s in ("..", "") or s.startswith(".") for s in rel.split("/")) or rel.endswith(".py"):
        return None
    base = a["dir"].resolve()
    f = (base / rel).resolve()
    if not str(f).startswith(str(base) + os.sep) or not f.is_file():
        return None
    return f

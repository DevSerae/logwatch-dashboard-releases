"""Self-check: is Logwatch itself working? Two lists the board page runs on its own:

  load    every page load, fast (each check has a few seconds at most): worker, update helper, database, disk,
          VictoriaLogs, AI runner, clock (the browser adds its own: tab version, sign-in, panel APIs, script errors)
  hourly  at most once an hour per browser: the integrations' credentials, collector results, built-in queries, config,
          WAF agents, CrowdSec bouncers, the board's public URL + certificate, database integrity

Only Logwatch's own parts and what it talks to; the monitored servers have their own items on the board. Each check
returns {level ok|warn|fail, msg, fix: [{text, cmd}], act}; act names a safe automatic fix the board may run
("rerun": collectors again, at most once an hour). Admins switch checks off (kv selfcheck_off) and add their own
(kv selfcheck_custom: HTTP URL, TCP port, or a LogsQL query that must / must not return rows).
"""
import datetime as dt
import re
import shutil
import sqlite3
import socket
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed
from pathlib import Path
from urllib.parse import urlsplit

import httpx

import db
import features
import updates
import users
from settings import CONFIG, DATA, MODULES, SECRETS_PATH, VL, mod, secret, ssh_hosts

OK, WARN, FAIL = "ok", "warn", "fail"
HERE = Path(__file__).resolve().parent
RERUN_EVERY = 3600
LOCK = threading.Lock()
_HOURLY = {"at": 0, "res": None}   # a second tab right after the first gets the same run


def _r(level, msg, fix=None, act=None):
    return {"level": level, "msg": msg, "fix": fix or [], "act": act}


def _ago(t):
    return features._ago(t)


def _err(e):
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        hint = {401: "wrong or expired credentials", 403: "the key lacks a permission", 404: "wrong URL or ID", 408: "the service timed out",
                429: "rate-limited"}.get(code, "server error" if code >= 500 else "")
        return f"HTTP {code}{' (' + hint + ')' if hint else ''}"
    if isinstance(e, httpx.ConnectError):
        return "can't connect: address, port or firewall?"
    if isinstance(e, httpx.TimeoutException):
        return "timed out: address or firewall?"
    return f"{type(e).__name__}: {str(e)[:200]}"


SETTINGS_FIX = {"text": "Fix the setting with Edit settings (Features page), then reload."}
RETRY_FIX = {"text": "The service didn't answer in time or had a hiccup on its side. The next hourly run tries again; re-run this check to try now."}


def _transient(e):
    """Timeouts, 408/429 and 5xx: the other side is slow or busy, the setting is most likely fine."""
    if isinstance(e, httpx.HTTPStatusError):
        return e.response.status_code in (408, 429) or e.response.status_code >= 500
    return isinstance(e, (httpx.TimeoutException, FutureTimeout, TimeoutError))


# ---------------------------------------------------------------- every load

def worker(con):
    last, req = db.kv_get(con, "last_collect", 0) or 0, db.kv_get(con, "collect_requested", 0) or 0
    fix = [{"text": "The worker container runs every check. Restart the dashboard (Settings › Updates › Restart), or on the board VM:",
            "cmd": f"cd {features.ROOT} && docker compose restart worker && docker compose logs --tail 50 worker"}]
    if not last:
        return _r(WARN, "The checks have never run yet (a fresh install runs them within a minute).", fix)
    age = time.time() - last
    if req > last and time.time() - req > 1800:
        return _r(FAIL, f"A check run was asked for {_ago(req)} ago and hasn't finished: the worker is stuck or stopped.", fix)
    if age > 1500:   # every 10 min; a run itself takes a few
        return _r(FAIL, f"The checks last ran {_ago(last)} ago (every 10 min): the worker is stopped or stuck.", fix)
    return _r(OK, f"Checks ran {_ago(last)} ago.")


def helper(con):
    beat = features._read(features.BEAT) or {}
    if beat and beat.get("at", 0) > time.time() - 3600:
        return _r(OK, f"Host helper checked in {_ago(beat['at'])} ago.")
    return _r(WARN, "The host helper on the board VM hasn't checked in" + (f" for {_ago(beat['at'])}" if beat.get("at") else "") +
              ": updates, feature installs, Restart and Edit settings from the board don't work until it runs.",
              [{"text": "On the board VM:", "cmd": features.INSTALL}])


def database(con):
    t0 = time.time()
    db.kv_set(con, "selfcheck_probe", t0)
    con.commit()
    if db.kv_get(con, "selfcheck_probe") != t0:
        return _r(FAIL, "The database didn't keep a test write.")
    ms = (time.time() - t0) * 1000
    return _r(WARN if ms > 2000 else OK, f"Writable ({ms:.0f} ms)" + (": slow, the disk may be saturated" if ms > 2000 else "."))


def disk(con):
    u = shutil.disk_usage(DATA)
    free, pct = u.free / 2**30, u.free / u.total * 100
    msg = f"{free:.1f} GiB free ({pct:.0f}%) on the data disk."
    fix = [{"text": "Free space on the board VM (old Docker images, VictoriaLogs retention) or grow the disk:",
            "cmd": "docker system prune -f && df -h"}]
    if free < 0.5 or pct < 3:
        return _r(FAIL, msg + " The database and logs stop writing when it fills up.", fix)
    return _r(WARN, msg, fix) if pct < 10 else _r(OK, msg)


def victorialogs(con):
    try:
        r = httpx.post(f"{VL}/select/logsql/query", timeout=4,
                       data={"query": "_time:10m | stats count() n", "limit": "1"})
        r.raise_for_status()
        n = int((r.json() if r.text.strip() else {}).get("n") or 0)
    except Exception as e:
        return _r(FAIL, f"VictoriaLogs doesn't answer: {_err(e)}. Charts, Logs and every log-based check are blank.",
                  [{"text": "On the board VM:", "cmd": f"cd {features.ROOT} && docker compose ps && docker compose restart victorialogs"}])
    if not n:
        return _r(WARN, "VictoriaLogs answers but got no logs in the last 10 minutes: syslog/pull ingestion stopped?",
                  [{"text": "Check that hosts still send logs (Hosts tab) and the collector container runs:",
                    "cmd": f"cd {features.ROOT} && docker compose ps"}])
    return _r(OK, f"{n:,} logs in the last 10 min.")


def runner(con):
    a = features.ai_health(con)
    if not a:
        info = db.kv_get(con, "ai_runner", {}) or {}
        v = info.get("version")
        if v and updates.vt(v) < updates.vt(updates.current()):
            fix = [{"text": "On the runner machine, replace runner.py with this board's ai-runner/runner.py and restart it:",
                    "cmd": features.RUNNER_SVC}]
            if info.get("update_err"):
                return _r(WARN, f"The AI runner is on {v}, the board on {updates.current()}, and it couldn't update "
                                f"itself: {info['update_err']}", fix)
            if info.get("autoupdate"):
                return _r(OK, f"AI runner online ({v}); it updates itself to {updates.current()} within 5 minutes once idle.")
            why = f" Self-update is off: {info['update_off']}." if info.get("update_off") else ""
            return _r(WARN, f"The AI runner is on {v}, the board on {updates.current()}.{why}", fix + (
                [] if info.get("update_off") else
                [{"text": "From 3.3.0 the runner updates itself from the board, so this is the last manual update."}]))
        return _r(OK, "AI runner online" + (f" ({v})." if v else "."))
    return _r(WARN if a[0] == "setup" else FAIL, a[1], a[2])


# ---------------------------------------------------------------- hourly: integrations

def _pve():
    from collect import pve_get
    v = pve_get("/version")
    nodes = pve_get("/nodes")
    if not nodes:
        return _r(FAIL, "Proxmox token works but sees no nodes: give it PVEAuditor on /.")
    off = [n["node"] for n in nodes if n.get("status") != "online"]
    note = ""
    try:   # backups need VM.Backup to be listed; without it the board reads them from the backup task logs
        st = next((s for s in pve_get("/storage") if "backup" in (s.get("content") or "")), None)
        n0 = next(n["node"] for n in nodes if n.get("status") == "online")
        if st and not pve_get(f"/nodes/{n0}/storage/{st['storage']}/content?content=backup") and \
                pve_get(f"/nodes/{n0}/tasks?typefilter=vzdump&limit=1"):
            note = " Backup files aren't visible to the token (no VM.Backup), so backups come from task logs."
    except Exception:
        pass
    return _r(OK, f"Proxmox VE {v.get('version')}, {len(nodes)} nodes" + (f" ({', '.join(off)} offline)" if off else "") + "." + note)


def _unifi():
    from collect import unifi_get
    d = unifi_get("integration/v1/sites")
    return _r(OK, f"UniFi API ok, {len(d.get('data') or [])} site(s).")


def _action1():
    a = mod("action1")
    base = (a.get("base_url") or "https://app.action1.com/api/3.0").rstrip("/")
    t = httpx.post(f"{base}/oauth2/token", timeout=20, data={"client_id": secret("ACTION1_CLIENT_ID"),
                                                             "client_secret": secret("ACTION1_CLIENT_SECRET")})
    t.raise_for_status()
    return _r(OK, "Action1 sign-in ok.")


def _wazuh():
    from collect import _wz_api
    info = _wz_api(mod("wazuh"))("/")
    return _r(OK, f"Wazuh manager {info.get('api_version', '?')} sign-in ok.")


def _cloudflare():
    r = httpx.get("https://api.cloudflare.com/client/v4/user/tokens/verify", timeout=20,
                  headers={"Authorization": f"Bearer {secret('CLOUDFLARE_API_TOKEN')}"})
    d = r.json() if r.content else {}
    if not d.get("success"):
        return _r(FAIL, "Cloudflare rejects the API token: " + ("; ".join(e.get("message", "") for e in d.get("errors") or []) or f"HTTP {r.status_code}"),
                  [{"text": "Create a new token (Zone WAF edit + Account filter lists edit), then on the board VM:",
                    "cmd": f"cd {features.ROOT} && sudo python3 setup.py secret CLOUDFLARE_API_TOKEN"}])
    res = d.get("result") or {}
    if res.get("status") != "active":
        return _r(FAIL, f"The Cloudflare token is {res.get('status')}.")
    exp = res.get("expires_on")
    if exp:
        left = (dt.datetime.fromisoformat(exp.replace("Z", "+00:00")).timestamp() - time.time()) / 86400
        fix = [{"text": "Roll the token in Cloudflare (My Profile → API Tokens) or make a new one, then on the board VM:",
                "cmd": f"cd {features.ROOT} && sudo python3 setup.py secret CLOUDFLARE_API_TOKEN"}]
        if left < 0:
            return _r(FAIL, "The Cloudflare token has expired: bans and rules don't reach Cloudflare.", fix)
        if left < 14:
            return _r(WARN, f"The Cloudflare token expires in {left:.0f} day{'s' if round(left) != 1 else ''} ({exp[:10]}).", fix)
        return _r(OK, f"Cloudflare token active, expires {exp[:10]}.")
    return _r(OK, "Cloudflare token active.")


def _instatus():
    r = httpx.get(f"https://api.instatus.com/v1/{(mod('instatus') or {}).get('page_id')}/components", timeout=20,
                  headers={"Authorization": f"Bearer {secret('INSTATUS_API_KEY')}"})
    r.raise_for_status()
    return _r(OK, f"Instatus ok, {len(r.json())} components.")


def _cf_on():
    w = mod("waf") or {}
    return bool((w.get("cloudflare") or {}).get("zone") and secret("CLOUDFLARE_API_TOKEN"))


CREDS = [("proxmox", "Proxmox API", _pve, lambda: mod("proxmox")), ("unifi", "UniFi API", _unifi, lambda: mod("unifi")),
         ("action1", "Action1 API", _action1, lambda: mod("action1")), ("wazuh", "Wazuh API", _wazuh, lambda: mod("wazuh")),
         ("cloudflare", "Cloudflare API token", _cloudflare, _cf_on), ("instatus", "Instatus API", _instatus, lambda: mod("instatus"))]


def _cred(fn):
    def run(con):
        try:
            return fn()
        except Exception as e:
            if _transient(e):
                return _r(WARN, _err(e) + " (temporary, most likely)", [RETRY_FIX])
            return _r(FAIL, _err(e), [SETTINGS_FIX])
    return run


# ---------------------------------------------------------------- hourly: logwatch's own logic

def collectors(con):
    runs = db.kv_get(con, "collectors", {}) or {}
    bad = {n: r for n, r in runs.items() if not r.get("ok")}
    if bad:
        return _r(FAIL, "Failing: " + "; ".join(f"{n}: {r.get('err') or 'error'}" for n, r in bad.items())[:600],
                  [{"text": "The automatic fix runs the checks again (once an hour). If it keeps failing, fix what the error says "
                            "(address, key, permission) with Edit settings."}], act="rerun")
    slow = [f"{n} {r['secs']:.0f} s" for n, r in runs.items() if (r.get("secs") or 0) > 240]
    if slow:
        return _r(WARN, f"All {len(runs)} ran, but slowly: {', '.join(slow)} (the next run waits for them).")
    return _r(OK, f"All {len(runs)} checks succeeded on the last run." if runs else "No collector has run yet.")


def outputs(con):
    """Collectors that ran fine but came back with nothing where there must be something (e.g. every backup 'never')."""
    probs = []
    if mod("proxmox"):
        b = db.kv_get(con, "backups", {}) or {}
        gs = b.get("guests") or []
        if b.get("jobs") and any(g.get("covered") for g in gs) and not any(g.get("last") for g in gs):
            probs.append("backups: jobs exist but no guest has any backup (the token may not see them)")
        if not (db.kv_get(con, "proxmox", {}) or {}).get("nodes"):
            probs.append("proxmox: no nodes in the last result")
    if mod("crowdsec") and not (db.kv_get(con, "crowdsec", {}) or {}).get("status") and (mod("crowdsec") or {}).get("hosts"):
        probs.append("crowdsec: no edge node status")
    vol = db.kv_get(con, "volume", {}) or {}
    kinds = vol.get("kinds") or {}
    if kinds and not any(sum(v[-2:]) for v in kinds.values() if isinstance(v, list)):
        probs.append("log volume: no logs counted in the last 2 hours")
    if probs:
        return _r(WARN, "; ".join(probs) + ".", [{"text": "Run checks again; if it stays, the integration's settings or permissions changed."}],
                  act="rerun")
    return _r(OK, "Collector results look complete.")


def queries(con):
    if not mod("waf"):
        return _r(OK, "No built-in WAF queries (Edge WAF off).")
    if victorialogs(con)["level"] != OK:
        return _r(WARN, "Skipped: VictoriaLogs doesn't answer (see the VictoriaLogs check).")
    import waf
    s = waf.suggestions(con)
    errs = s.get("errs") or []
    if errs:
        return _r(FAIL, "Suggestion queries failing: " + "; ".join(errs)[:500],
                  [{"text": "A LogsQL query in this version doesn't work with your VictoriaLogs; update Logwatch or report it."}])
    return _r(OK, "WAF suggestion queries ran without errors.")


def config(con):
    probs = [f"{m}: {', '.join(miss)} missing" for m in MODULES if mod(m) for miss in [features._missing(m)] if miss]
    if not CONFIG:
        return _r(FAIL, "config.yaml is empty or missing.", [{"text": "Re-run the installer on the board VM:", "cmd": f"cd {features.ROOT} && sudo .venv/bin/python -m installer"}])
    if not SECRETS_PATH.exists():
        probs.append("secrets.env is missing")
    for m in MODULES:
        c = mod(m) or {}
        for k in ("url", "api_url", "indexer_url", "base_url"):
            u = c.get(k)
            if u and not urlsplit(str(u)).netloc:
                probs.append(f"{m}.{k} isn't a URL")
    if probs:
        return _r(WARN, "; ".join(probs) + ".", [SETTINGS_FIX])
    n = sum(1 for m in MODULES if mod(m))
    return _r(OK, f"{n} feature{'s' if n != 1 else ''} on, all required settings present.")


def _want(name):
    try:
        m = re.search(r"^VERSION = (\d+)", (HERE / name).read_text(), re.M)
        return int(m.group(1)) if m else None
    except OSError:
        return None


def agents(con):
    import waf
    jobs = [(n, "waf", _want("logwatch-wafctl")) for n in waf.NODES] + [(n, "l4waf", _want("logwatch-nfwafctl")) for n in waf.L4_NODES]
    if not jobs:
        return _r(OK, "No WAF agents configured.")
    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda j: (j, waf.wafctl(j[0], "status", timeout=30, role=j[1])), jobs))
    bad, old = [], []
    for (n, role, want), s in res:
        if not s.get("ok"):
            bad.append(f"{n} ({role}): {s.get('err') or 'no answer'}")
        elif want and int(s.get("v") or 1) < want:
            old.append(f"{n} v{s.get('v') or 1} (current v{want})")
    fix = [{"text": "On that host, re-run install-agent.sh with the same roles (it updates the agent and its SSH key), then reload."}]
    if bad:
        return _r(FAIL, "Can't reach: " + "; ".join(bad)[:500], fix)
    if old:
        return _r(WARN, "Old agent: " + ", ".join(old) + ".", fix)
    return _r(OK, f"{len(jobs)} agent{'s' if len(jobs) != 1 else ''} answered on the current version.")


def bouncers(con):
    st = (db.kv_get(con, "crowdsec", {}) or {}).get("status") or []
    bad = [f"{s['name']}: {'; '.join(s.get('problems') or [])}" for s in st if not s.get("ok")]
    if bad:
        return _r(FAIL, " · ".join(bad)[:600], [{"text": "On that node:", "cmd": "sudo cscli bouncers list && sudo cscli lapi status"}])
    return _r(OK, f"{len(st)} edge node{'s' if len(st) != 1 else ''}: engine, LAPI and bouncer pulls fine." if st else "No edge nodes reported yet.")


def public_url(con):
    url = users.policy(con).get("public_url")
    if not url:
        return _r(OK, "No public URL set (Users & sign-in); SSO and links use the address you opened.")
    u = urlsplit(url)
    msg = []
    try:
        r = httpx.get(url.rstrip("/") + "/healthz", timeout=10, follow_redirects=False)
        msg.append(f"{u.netloc} answers (HTTP {r.status_code})")
        if r.status_code >= 500:
            return _r(FAIL, f"{u.netloc} answers HTTP {r.status_code}: the tunnel/proxy can't reach the board.")
    except httpx.ConnectError as e:
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            return _r(FAIL, f"{u.netloc}'s certificate isn't trusted.")
        return _r(FAIL, f"{u.netloc}: {_err(e)}")
    except Exception as e:
        return _r(FAIL, f"{u.netloc}: {_err(e)}")
    if u.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((u.hostname, u.port or 443), timeout=8) as s, ctx.wrap_socket(s, server_hostname=u.hostname) as t:
                left = (ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]) - time.time()) / 86400
            if left < 7:
                return _r(FAIL if left < 0 else WARN, f"{u.netloc}'s certificate expires in {left:.0f} days.")
            msg.append(f"certificate valid {left:.0f} more days")
        except Exception as e:
            return _r(WARN, f"{u.netloc}: couldn't read the certificate ({_err(e)}).")
    return _r(OK, ", ".join(msg) + ".")


def integrity(con):
    r = con.execute("PRAGMA quick_check(3)").fetchall()
    if [x[0] for x in r] != ["ok"]:
        return _r(FAIL, "Database damaged: " + "; ".join(str(x[0]) for x in r)[:300],
                  [{"text": "Restore data/ from the last update backup, or ask for help with the message above."}])
    return _r(OK, "Database intact.")


# ---------------------------------------------------------------- custom checks

KINDS = ("http", "tcp", "logsql")


def clean_custom(c):
    kind, name, target = c.get("kind"), str(c.get("name") or "").strip()[:60], str(c.get("target") or "").strip()[:500]
    tier = c.get("tier") if c.get("tier") in ("load", "hourly") else "hourly"
    if kind not in KINDS or not name or not target:
        raise ValueError("name, kind (http/tcp/logsql) and target are needed")
    if kind == "http" and urlsplit(target).scheme not in ("http", "https"):
        raise ValueError("HTTP checks need a http(s):// URL")
    if kind == "tcp":
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("TCP checks need host:port")
    expect = str(c.get("expect") or "").strip()[:20]
    if kind == "logsql" and expect not in ("rows", "none"):
        expect = "rows"
    if kind == "http" and expect and not re.fullmatch(r"\d{3}", expect):
        raise ValueError("expected status must be a 3-digit code (empty = any below 400)")
    try:
        mins = max(1, min(1440, int(c.get("mins") or 60))) if kind == "logsql" else None
    except (TypeError, ValueError):
        raise ValueError("the time window must be a number of minutes (1-1440)")
    return {"id": "c:" + uuid.uuid4().hex[:8], "name": name, "kind": kind, "target": target, "expect": expect, "tier": tier, "mins": mins}


def run_custom(c):
    t = 4 if c["tier"] == "load" else 15
    try:
        if c["kind"] == "http":
            r = httpx.get(c["target"], timeout=t, follow_redirects=False, verify=False)
            good = r.status_code == int(c["expect"]) if c.get("expect") else r.status_code < 400
            return _r(OK if good else FAIL, f"HTTP {r.status_code}" + ("" if good else f" (expected {c.get('expect') or 'below 400'})"))
        if c["kind"] == "tcp":
            host, _, port = c["target"].rpartition(":")
            socket.create_connection((host.strip("[]"), int(port)), timeout=t).close()
            return _r(OK, "port open")
        r = httpx.post(f"{VL}/select/logsql/query", timeout=t,
                       data={"query": f"_time:{c.get('mins') or 60}m ({c['target']}) | stats count() n", "limit": "1"})
        r.raise_for_status()
        n = int((r.json() if r.text.strip() else {}).get("n") or 0)
        good = n > 0 if c.get("expect", "rows") == "rows" else n == 0
        return _r(OK if good else FAIL, f"{n:,} matching logs in {c.get('mins') or 60} min" +
                  ("" if good else " (expected " + ("some" if c.get("expect", "rows") == "rows" else "none") + ")"))
    except Exception as e:
        return _r(FAIL, _err(e))


# ---------------------------------------------------------------- lists + runner

LOAD = [("worker", "Worker (background checks)", worker, lambda: True),
        ("helper", "Host helper (updates, restart)", helper, lambda: True),
        ("database", "Database", database, lambda: True),
        ("disk", "Data disk space", disk, lambda: True),
        ("victorialogs", "VictoriaLogs", victorialogs, lambda: True),
        ("runner", "AI runner", runner, lambda: mod("ai"))]
HOURLY = [(f"cred:{k}", t, _cred(f), on) for k, t, f, on in CREDS] + [
    ("collectors", "Collector runs", collectors, lambda: True),
    ("outputs", "Collector results", outputs, lambda: True),
    ("queries", "Built-in queries", queries, lambda: mod("waf")),
    ("config", "Configuration", config, lambda: True),
    ("agents", "WAF agents", agents, lambda: mod("waf") and (ssh_hosts("waf") or ssh_hosts("l4waf"))),
    ("bouncers", "CrowdSec bouncers", bouncers, lambda: mod("crowdsec")),
    ("public_url", "Public URL + certificate", public_url, lambda: True),
    ("integrity", "Database integrity", integrity, lambda: True)]
# checks the browser runs itself (listed so they can be switched off too)
CLIENT = [("c_version", "Tab version", "load"), ("c_session", "Sign-in", "load"), ("c_apis", "Panel data", "load"),
          ("c_js", "Page script errors", "load"), ("c_clock", "Clock", "load")]


def catalog(con):
    off = set(db.kv_get(con, "selfcheck_off", []) or [])
    rows = [{"id": i, "title": t, "tier": "load", "builtin": True, "off": i in off} for i, t, _, on in LOAD if on()]
    rows += [{"id": i, "title": t, "tier": tier, "builtin": True, "off": i in off, "client": True} for i, t, tier in CLIENT]
    rows += [{"id": i, "title": t, "tier": "hourly", "builtin": True, "off": i in off} for i, t, _, on in HOURLY if on()]
    rows += [{**c, "title": c["name"], "builtin": False, "off": c["id"] in off} for c in db.kv_get(con, "selfcheck_custom", []) or []]
    return rows


def _one(i, title, fn, con_factory):
    t0 = time.time()
    try:
        with con_factory() as con:
            r = fn(con)
    except Exception as e:
        r = _r(FAIL, f"check crashed: {_err(e)}")
    return {"id": i, "title": title, **r, "secs": round(time.time() - t0, 2)}


def _plan(tier, only=None):
    with db.connect() as con:
        off = set(db.kv_get(con, "selfcheck_off", []) or [])
        custom = [c for c in db.kv_get(con, "selfcheck_custom", []) or [] if c["tier"] == tier and c["id"] not in off]
    todo = [(i, t, f) for i, t, f, on in (LOAD if tier == "load" else HOURLY) if on() and i not in off]
    if only:
        todo, custom = [x for x in todo if x[0] == only], [c for c in custom if c["id"] == only]
    return todo, custom


def _custom(c):
    t0 = time.time()
    return {"id": c["id"], "title": c["name"], "custom": True, **run_custom(c), "secs": round(time.time() - t0, 2)}


def run_iter(tier, only=None):
    """Yields the plan first ({"plan": [{id, title}]}), then each result the moment its check finishes. A hung check
    reports as slow at the deadline instead of holding up the rest."""
    todo, custom = _plan(tier, only)
    ex = ThreadPoolExecutor(8)
    futs = {ex.submit(_one, i, t, f, db.connect): (i, t) for i, t, f in todo}
    futs.update({ex.submit(_custom, c): (c["id"], c["name"]) for c in custom})
    yield {"plan": [{"id": i, "title": t} for i, t in futs.values()]}
    end, seen = time.time() + (12 if tier == "load" else 45), set()
    try:
        for f in as_completed(futs, timeout=max(0.1, end - time.time())):
            seen.add(f)
            yield f.result()
    except FutureTimeout:
        for f, (i, t) in futs.items():
            if f not in seen:
                yield {"id": i, "title": t, **_r(WARN, "Didn't finish in time: the part it checks is very slow or hanging."), "secs": None}
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def run(tier, only=None):
    order = {}
    res = []
    for r in run_iter(tier, only):
        if "plan" in r:
            order = {p["id"]: n for n, p in enumerate(r["plan"])}
        else:
            res.append(r)
    return sorted(res, key=lambda r: order.get(r["id"], 0))


def remember_hourly(res, merge=False):
    """Keep the hourly results as the panel's cache (merge = one re-run check replaces its old row)."""
    if merge and _HOURLY["res"] is not None:
        new = {r["id"]: r for r in res}
        res = [new.pop(r["id"], r) for r in _HOURLY["res"]] + list(new.values())
    _HOURLY.update(at=time.time(), res=res)
    try:   # only a cache for the panel: a busy database must not fail the page
        with db.connect() as con:
            db.kv_set(con, "selfcheck_hourly", {"at": _HOURLY["at"], "res": res})
    except sqlite3.OperationalError:
        pass


def cached_hourly():
    return _HOURLY["res"] if _HOURLY["res"] is not None and time.time() - _HOURLY["at"] < 120 else None


def hourly():
    """One run at a time; a second tab within 2 minutes gets the same results."""
    with LOCK:
        if cached_hourly() is not None:
            return _HOURLY["res"]
        res = run("hourly")
        remember_hourly(res)
        return res


def auto_fix(res):
    """Safe fixes: run the collectors again, at most once an hour. Returns what was done."""
    done = []
    if any(r.get("act") == "rerun" and r["level"] != OK for r in res):
        with db.connect() as con:
            if time.time() - (db.kv_get(con, "selfcheck_rerun_at", 0) or 0) > RERUN_EVERY:
                db.kv_set(con, "selfcheck_rerun_at", time.time())
                db.kv_set(con, "collect_requested", time.time())
                db.add_event(con, "logwatch", "Self-check ran the checks again", "a collector failed or came back empty")
                done.append("rerun")
    return done


def set_off(con, cid, off):
    ids = set(db.kv_get(con, "selfcheck_off", []) or [])
    known = {r["id"] for r in catalog(con)}
    if cid not in known:
        raise ValueError("unknown check")
    (ids.add if off else ids.discard)(cid)
    db.kv_set(con, "selfcheck_off", sorted(ids))


def add_custom(con, c):
    cur = db.kv_get(con, "selfcheck_custom", []) or []
    if len(cur) >= 30:
        raise ValueError("30 custom checks at most")
    c = clean_custom(c)
    db.kv_set(con, "selfcheck_custom", cur + [c])
    return c


def del_custom(con, cid):
    cur = db.kv_get(con, "selfcheck_custom", []) or []
    if not any(c["id"] == cid for c in cur):
        raise ValueError("unknown check")
    db.kv_set(con, "selfcheck_custom", [c for c in cur if c["id"] != cid])
    db.kv_set(con, "selfcheck_off", [x for x in db.kv_get(con, "selfcheck_off", []) or [] if x != cid])

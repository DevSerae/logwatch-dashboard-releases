"""Knowns: facts from the operator, and what the board does with what they cover.

A known is the fact in the operator's words (it goes into AI runs and briefs) plus, optionally, a rule:

  rule    which things it covers; every field set must hold (AND), all optional:
            source    one or more sources, comma-separated ("proxmox, backups")
            host      a host name: a word in the key or title (items, events) or the log line's host
            key       a glob on the item key ("disk:*:/var") — items only
            text      contained in the title (items, events) or the log message; regex when text_re is true
            severity  list of severities (critical, error, warning, info)
            any       the 3.x "covers" text: a source, part of the key or title, or a glob on the key
  action  expected  open items it covers move to Expected (off Needs action)            [default]
          suppress  hidden; counted, and listed under Suppressed / "N hidden by knowns"
          lower     shown at a lower severity (lower_to)
          resolve   open items it covers are resolved automatically (they reopen if they fire again)
  timing  always | expires (until) | recurring (days 0=Mon..6, from/to "HH:MM" in board time, may cross midnight)
  scope   which of items, events, logs it applies to

A known without a rule only informs the AI. The browser has a copy of the matcher (web/src/lib/knowns.ts) for the
Events and Logs tabs; keep the two in step.
"""
import fnmatch
import json
import re
import time

import db

ACTIONS = ("expected", "suppress", "lower", "resolve")
SCOPES = ("items", "events", "logs")
SEVS = ("critical", "error", "warning", "info")
RULE_KEYS = ("source", "host", "key", "text", "text_re", "severity", "any")


def _j(s, default):
    try:
        v = json.loads(s or "")
        return v if isinstance(v, type(default)) else default
    except Exception:
        return default


def row(r):
    k = dict(r)
    k["rule"] = _j(k.get("rule"), {})
    if k.get("match") and not k["rule"].get("any"):
        k["rule"]["any"] = k["match"]
    k["timing"] = _j(k.get("timing"), {}) or {"kind": "always"}
    k["scope"] = [s for s in (k.get("scope") or "items").split(",") if s in SCOPES] or ["items"]
    k["action"] = k.get("action") if k.get("action") in ACTIONS else "expected"
    k["enabled"] = bool(k.get("enabled", 1))
    k["has_rule"] = has_rule(k["rule"])
    return k


def load(con):
    return [row(r) for r in con.execute("SELECT * FROM knowns ORDER BY id")]


def has_rule(rule):
    return any(rule.get(f) for f in ("source", "host", "key", "text", "severity", "any"))


# ---------------------------------------------------------------- timing

def _hm(s):
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(s or ""))
    return int(m.group(1)) * 60 + int(m.group(2)) if m else None


def active(k, now=None):
    """Is the known in force right now? (disabled, expired or outside its recurring window = no)"""
    if not k.get("enabled", True):
        return False
    now = now or time.time()
    t = k.get("timing") or {}
    kind = t.get("kind") or "always"
    if kind == "expires":
        return not t.get("until") or now < float(t["until"])
    if kind == "recurring":
        lt = time.localtime(now)
        days = t.get("days") or list(range(7))
        a, b, m = _hm(t.get("from")), _hm(t.get("to")), lt.tm_hour * 60 + lt.tm_min
        if a is None or b is None or a == b:
            return lt.tm_wday in days
        if a < b:
            return lt.tm_wday in days and a <= m < b
        # crosses midnight: the window belongs to the day it starts on
        return (m >= a and lt.tm_wday in days) or (m < b and (lt.tm_wday - 1) % 7 in days)
    return True


def status(k, now=None):
    now = now or time.time()
    if not k.get("enabled", True):
        return "off"
    t = k.get("timing") or {}
    if t.get("kind") == "expires" and t.get("until") and now >= float(t["until"]):
        return "expired"
    if t.get("kind") == "recurring" and not active(k, now):
        return "waiting"
    return "active"


# ---------------------------------------------------------------- matching

def _words(s):
    return set(re.findall(r"[a-z0-9][a-z0-9._-]*", (s or "").lower()))


def _text_ok(rule, hay):
    t = rule.get("text")
    if not t:
        return True
    if rule.get("text_re"):
        try:
            return re.search(t, hay or "", re.I) is not None
        except re.error:
            return False
    return t.lower() in (hay or "").lower()


def matches(rule, o):
    """o: {kind: item|event|log, source, key?, host?, title, detail?, severity?}"""
    if not has_rule(rule):
        return False
    kind = o.get("kind", "item")
    src = (o.get("source") or "").lower()
    if rule.get("source"):
        if src not in {s.strip().lower() for s in str(rule["source"]).split(",") if s.strip()}:
            return False
    if rule.get("key"):
        if kind != "item" or not fnmatch.fnmatchcase((o.get("key") or "").lower(), str(rule["key"]).lower()):
            return False
    if rule.get("host"):
        h = str(rule["host"]).lower()
        if o.get("host") is not None:
            if (o.get("host") or "").lower() != h and not (o.get("host") or "").lower().startswith(h + "."):
                return False
        elif h not in _words(" ".join((o.get("key") or "", o.get("title") or "")).replace(":", " ")):   # not detail: it names neighbours
            return False
    if not _text_ok(rule, o.get("title")):
        return False
    sevs = rule.get("severity") or []
    if sevs and (o.get("severity") or "").lower() not in sevs:
        return False
    if rule.get("any"):
        m, k, t = str(rule["any"]).strip().lower(), (o.get("key") or "").lower(), (o.get("title") or "").lower()
        if not (m == src or m in k or m in t or (("*" in m or "?" in m) and fnmatch.fnmatchcase(k, m))):
            return False
    return True


def first(knowns, o, scope="items", now=None):
    """The first active known with a rule that covers o in that scope (knowns are applied in id order)."""
    for k in knowns:
        if scope in k["scope"] and k["has_rule"] and active(k, now) and matches(k["rule"], o):
            return k
    return None


def _item(i):
    return {"kind": "item", "source": i["source"], "key": i["key"], "title": i["title"], "detail": i.get("detail") or "",
            "severity": i.get("severity")}


def apply_items(con, knowns, items, now, by="known"):
    """Split open items by what covers them. Returns (items, expected, suppressed, resolved); lowered items stay in
    items with severity changed and `lowered` set. Counts a hit once per item a known newly covers."""
    keep, expected, suppressed, resolved = [], [], [], []
    seen = db.kv_get(con, "known_seen", {}) or {}
    dirty, hits = False, {}
    for i in items:
        k = i["kind"] != "todo" and first(knowns, _item(i), "items", now)
        if not k:
            keep.append(i)
            continue
        sid = str(k["id"])
        s = seen.setdefault(sid, [])
        if i["key"] not in s or k["action"] == "resolve":
            if i["key"] not in s:
                s.append(i["key"])
                del s[:-500]
            hits[k["id"]] = hits.get(k["id"], 0) + 1
            dirty = True
        brief = {"id": k["id"], "text": k["text"], "action": k["action"]}
        if k["action"] == "suppress":
            suppressed.append(dict(i, known=brief))
        elif k["action"] == "lower":
            to = k.get("lower_to") or "info"
            if i["severity"] not in SEVS or SEVS.index(to) > SEVS.index(i["severity"]):
                keep.append(dict(i, severity=to, lowered=i["severity"], known=brief))
            else:
                keep.append(dict(i, known=brief))
        elif k["action"] == "resolve":
            db.history(con, i["key"], "resolved", f"automatically, by the known: {k['text'][:200]}", by)
            con.execute("UPDATE items SET state='resolved', closed_at=? WHERE key=?", (now, i["key"]))
            resolved.append(dict(i, known=brief))
        else:
            expected.append(dict(i, known=brief))
    for kid, n in hits.items():
        con.execute("UPDATE knowns SET hits=hits+?, last_hit=? WHERE id=?", (n, now, kid))
    if dirty:
        db.kv_set(con, "known_seen", seen)
    return keep, expected, suppressed, resolved


WORDS = {"expected": "expected, not a problem", "suppress": "hidden as noise", "lower": "lower priority",
         "resolve": "resolved automatically"}


def describe(k):
    """"board items with source=proxmox, host=pve2: expected, not a problem", or "" for a known without a rule."""
    r = k["rule"]
    cover = ", ".join(f"{f}={'/'.join(r[f]) if f == 'severity' else r[f]}" for f in ("source", "host", "key", "text", "severity", "any") if r.get(f))
    what = " and ".join({"items": "board items", "events": "events", "logs": "log lines"}[x] for x in k.get("scope") or ["items"])
    return f"{what} with {cover}: {WORDS[k['action']]}" if cover else ""


def text_for_ai(knowns, now=None):
    """Markdown list for prompts (AI runs, briefs): knowns in force only; empty string when there are none."""
    return "\n".join(f"- {k['text']}" + (f" ({describe(k)})" if describe(k) else "")
                     for k in knowns if status(k, now) not in ("off", "expired"))


# ---------------------------------------------------------------- input

def clean(b):
    """Validate a known from the browser/API. Raises ValueError."""
    text = " ".join(str(b.get("text") or "").split())[:500]
    r = b.get("rule") if isinstance(b.get("rule"), dict) else {}
    rule = {}
    for f in ("source", "host", "key", "text", "any"):
        v = " ".join(str(r.get(f) or "").split())[:200]
        if v:
            rule[f] = v
    if r.get("text_re") and rule.get("text"):
        try:
            re.compile(rule["text"])
        except re.error as e:
            raise ValueError(f"the text pattern isn't a valid regex: {e}")
        rule["text_re"] = True
    sev = [s for s in (r.get("severity") or []) if s in SEVS]
    if sev:
        rule["severity"] = sev
    action = b.get("action") if b.get("action") in ACTIONS else "expected"
    lower_to = b.get("lower_to") if b.get("lower_to") in SEVS else "info"
    scope = [s for s in (b.get("scope") or ["items"]) if s in SCOPES] or ["items"]
    t = b.get("timing") if isinstance(b.get("timing"), dict) else {}
    kind = t.get("kind") if t.get("kind") in ("always", "expires", "recurring") else "always"
    timing = {"kind": kind}
    if kind == "expires":
        try:
            timing["until"] = float(t.get("until"))
        except (TypeError, ValueError):
            raise ValueError("pick when it expires")
    elif kind == "recurring":
        days = sorted({int(d) for d in (t.get("days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
        if not days:
            raise ValueError("pick at least one day")
        if _hm(t.get("from")) is None or _hm(t.get("to")) is None:
            raise ValueError("set the window as HH:MM to HH:MM")
        timing |= {"days": days, "from": t["from"], "to": t["to"]}
    if not text:
        raise ValueError("write the fact first: it's what AI runs and briefs are told")
    if not has_rule(rule) and action != "expected":
        raise ValueError("say what it covers (source, host, key, text or severity)")
    return {"text": text, "rule": rule, "action": action, "lower_to": lower_to, "scope": scope, "timing": timing,
            "enabled": b.get("enabled") is not False}


def save(con, k, kid=None, by=""):
    vals = (k["text"], json.dumps(k["rule"]), k["rule"].get("any", ""), k["action"], k["lower_to"], ",".join(k["scope"]),
            json.dumps(k["timing"]), int(k["enabled"]), time.time())
    if kid:
        con.execute("UPDATE knowns SET text=?, rule=?, match=?, action=?, lower_to=?, scope=?, timing=?, enabled=?, updated=? WHERE id=?",
                    (*vals, kid))
        return kid
    cur = con.execute("INSERT INTO knowns(text, rule, match, action, lower_to, scope, timing, enabled, updated, who, created) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (*vals, by, time.time()))
    return cur.lastrowid


def preview(con, k, now=None):
    """What a (draft) known would cover right now: open items and the last 7 days of events. Logs are counted in the
    browser against the lines it has."""
    now = now or time.time()
    rule = k["rule"]
    out = {"items": [], "items_n": 0, "events": [], "events_n": 0}
    if not has_rule(rule):
        return out
    if "items" in k["scope"]:
        for r in con.execute("SELECT key, source, title, detail, severity, kind, state FROM items WHERE state IN ('open','snoozed') ORDER BY last_seen DESC"):
            i = dict(r)
            if i["kind"] != "todo" and matches(rule, _item(i)):
                out["items_n"] += 1
                if len(out["items"]) < 20:
                    out["items"].append({k_: i[k_] for k_ in ("key", "source", "title", "severity", "state")})
    if "events" in k["scope"]:
        for r in con.execute("SELECT source, severity, title, detail, COUNT(*) n, MAX(ts) last FROM events WHERE ts > ? "
                             "GROUP BY source, title ORDER BY last DESC LIMIT 5000", (now - 7 * 86400,)):
            e = dict(r)
            if matches(rule, {"kind": "event", **e}):
                out["events_n"] += e["n"]
                if len(out["events"]) < 20:
                    out["events"].append({k_: e[k_] for k_ in ("source", "severity", "title", "n", "last")})
    return out

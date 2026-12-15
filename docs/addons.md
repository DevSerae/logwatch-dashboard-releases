# Add-ons: themes and extensions

Logwatch and Synapse share one add-on format, `synapse-addon.json`. A theme made for one app usually works in the
other, and an extension says which apps it runs in. Manage add-ons in **Settings › Themes & extensions** (admins).
Install one from a git URL or an archive (.zip / .tar.gz), or create a skeleton and edit its files in
`data/addons/<id>/`. Built-in add-ons (Paper, Terminal) are in `addons/` in the source and can't be removed.

Start the board with `LOGWATCH_SAFE_MODE=1` to load it with every add-on off. **About** has a button for this too.

## Manifest

```jsonc
{
  "id": "my-theme",                  // 2–48 lowercase letters, digits or dashes; also the folder name
  "name": "My theme",
  "version": "1.0.0",
  "type": "theme",                   // or "extension"
  "description": "One line shown in Settings.",
  "author": "you", "homepage": "https://…",
  "icon": "icon.svg",                // a file, an inline "<svg…>", or text/emoji
  "apps": ["synapse", "logwatch"],   // optional. Default: themes run in both apps, extensions in Synapse only
  "engines": { "synapse": ">=0.9.0", "logwatch": ">=4.0.0" },   // semver ranges, one per app
  "api": 1,
  "styles": ["theme.css"],           // loaded while the add-on is on
  "main": "main.js",                 // extensions: browser ES module
  "server": "server.py",             // Logwatch extensions: Python module run in the board (an admin must allow it)
  "theme": { "modes": ["dark"], "accent": "#4ec97a", "palette": { "dark": { "bg": "#0c0f0d", "text": "#d6e6da" } } },
  "settings": [ { "key": "radius", "label": "Corner radius", "type": "number", "default": 2, "var": "--r", "unit": "px" } ]
}
```

An add-on whose `apps` doesn't list `logwatch`, or whose `engines.logwatch` doesn't match this version, is still
listed. It is marked **Not compatible** and stays off.

Theme palette keys: `bg side panel panel2 hover line line2 text dim mute`. These are the same in both apps, so one
theme gives both the same look. `settings` with a `var` write their value into that CSS custom property.

## Browser side (`main`)

`main.js` is an ES module. Its default export (or `activate`) receives the `logwatch` API and may return a cleanup
function. The API matches Synapse's where the apps overlap:

| Member | What |
|---|---|
| `id`, `app` (`"logwatch"`), `apiVersion`, `version`, `manifest` | who and where |
| `React`, `Fluent` | the board's own React and Fluent UI v9, so components match |
| `ui.page / sidebar / command / slot / settings / replace` | add a page (`/x/<id>/…`), a sidebar entry, a command-palette entry, content in a named slot, a settings section, or replace a built-in piece |
| `style(css)` | inject CSS (removed on disable) |
| `store.get / subscribe` | the board state (`board`, `me`, prefs) |
| `api.board`, `api.server` | GET the board JSON; call your own server routes (`/api/x/<id>/…`) |
| `events.on` | live events: `board`, `ai`, and `addon` messages from your `server.py` |
| `settings.get / all / set / onChange` | this add-on's settings |
| `storage.get / set / remove / all` | per-user data saved on the board (256 KB per add-on) |
| `navigate(to)`, `toast(msg)`, `asset(path)`, `onDispose(fn)` | helpers |

## Server side (`server`, Logwatch: Python)

Server code runs inside the board process with the board's rights, so it is **off until an admin allows it**
(**Allow server code** on the add-on). Each install or update resets that, so new code is never trusted
automatically. Safe mode never starts it.

`server.py` defines `activate(ctx)` and may return a `deactivate` function (or define `deactivate()`):

```python
def activate(ctx):
    def hello(req, params):                    # sync or async; runs in a thread if sync
        return {"hi": params.get("name"), "count": ctx.kv.get("n", 0)}
    ctx.route("GET", "hello/:name", hello)     # → /api/x/<id>/hello/<name>; owner=True for admins only
    ctx.timer(lambda: ctx.emit({"tick": 1}), 60)
    return lambda: ctx.log.info("bye")
```

| `ctx.` | What |
|---|---|
| `id`, `api`, `version`, `app`, `data_dir` | this add-on, API version, board version, `"logwatch"`, a folder of its own under `data/addon-data/` |
| `log` | a `logging` logger (`addon.<id>`) |
| `kv.get(k, default)`, `kv.set(k, v)` | small JSON values in the board database, namespaced per add-on |
| `connect()` | a connection to the board's SQLite database (read what the board shows; write only your own tables) |
| `route(method, path, handler, owner=False)` | HTTP routes under `/api/x/<id>/`; `:name` segments arrive in `params` |
| `timer(fn, secs)` | run `fn` every `secs` seconds (≥ 1) until the add-on stops |
| `on(fn)` | board events (`{"t": "board"}`, `{"t": "ai"}`, …); returns an unsubscribe function |
| `emit(data)` | push `data` to this add-on's browser side (`events.on`, `t === "addon"`) |
| `settings()` | the add-on's `scope: "server"` settings |

View-only accounts can call every route that isn't `owner=True` with any method, so check `req` yourself
before a route changes anything that matters. Same-origin checks apply as for the rest of the board.

Synapse extensions use `server.js` (Node) with the same ideas. An extension that runs in both apps can ship both
files, but `server` names only one of them, so give it one manifest per app branch or keep it browser-only.

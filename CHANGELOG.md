# Changelog

## 4.0.4

**Fixed**
- Edge WAF: switching from All traffic to Threats (or back) no longer blanks the window. The page briefly drew the
  old data with the new layout; it now waits for the right data.
- A page that hits an error now shows the error with Try again and Reload page, instead of a blank window. The
  sidebar and app bar stay usable.

## 4.0.3

**Phones**
- The summary box at the top of each page no longer squeezes its headline to one word per line: on narrow screens it
  stacks the headline over its numbers, which sit in a grid.
- Events: each "What happened" row puts its source and time under the title instead of crowding it.
- Settings: button rows (Updates, Diagnostics…) wrap instead of breaking their labels over several lines.

## 4.0.2

**Updates work like Synapse's**
- Settings › Updates is rebuilt on Synapse's layout: Updater and Status groups, live progress with stages (Download,
  Back up, Build, Restart, Health check), percent where known and a timer, then "What's new".
- **Roll back**: go back to the version that ran before the last update. The host updater (agent 2.0.0) keeps the
  current version, restores the backup (settings, secrets and data stay as they are), rebuilds and health-checks it;
  if it doesn't come up, the newer version is put back. The version you left isn't offered again automatically.
- **Restart** moved here from About, with the same progress view. A failed update still rolls back by itself.

**From 3.3.4, ported over**
- Hover an IP or host for a moment for a card with what the logs say about it (24 h lines by type, errors for hosts,
  the last line).
- Select text anywhere for a small bar: search the logs, add to or exclude from the Logs query, copy.
- Single-key shortcuts: `/` search, `f` filter the page, `1`–`8` pages, `r` refresh, `v` saved views, `?` the list.
  Saved views keep a page with its filters and search in this browser. The list is also in About and the palette.

**Fixes**
- Sidebar: no stray scrollbar, and more room between the item icons and the active-item line.
- "Needs attention" moved from Features to Settings › Diagnostics (renamed from Self-check), next to the other checks.
- Logs: the CSV / VMUI buttons no longer touch.
- Diagnostics no longer shows "Checking…." while checks run.

## 4.0.1

**Right-click menus are back.** 4.0.0 dropped the 3.x context menus; they are now rebuilt on Fluent menus, fitted to
what you click:
- Items: resolve, snooze, mute, AI, select, Mark as known, plus entries for what the item is about: host alerts get
  the host's logs and its Hosts row, certificates open the site / crt.sh, uptime checks open the checked URL, storage
  and backup items go to Infrastructure, CrowdSec vpatch items to their Edge hits, to-dos just Mark done.
- Snoozed / muted / closed rows: Wake up now, Unmute or Reopen.
- Log lines: show fields, lines around it, lines like this one (traffic lines: requests from this source, to this
  target, same path), hide the app, copy line / JSON, Mark as known, WAF rule and ban.
- IPs and hosts anywhere (log messages, source/destination cells, Hosts rows, Proxmox nodes, Top IPs): logs, errors,
  exclude, Edge filter, ipinfo / AbuseIPDB, ssh command, Proxmox web UI, WAF rule, ban / unban. Inside a log row the
  IP or host leads and the row adds only its basics.
- Edge hits, Events rows (filter by source / severity, logs of a host named in the title), Knowns, uptime checks,
  ranked lists, and chart slots (filter, logs in this slot, zoom on Logs, copy values).
- Selected text: search, add to or exclude from the Logs query. Links: open, new tab, copy. Elsewhere: refresh,
  search, sidebar, copy link, back to top. Shift+right-click still gives the browser menu.

**Fixes**
- Rows in a maintenance window no longer show a select box that did nothing.

## 4.0.0

A rewrite of the web app, in the same family as Synapse: they share a layout, look, theme manager and add-on format.

**New look**
- React + Fluent UI v9 app in place of the server-rendered page. It has an app bar with search (Ctrl K command
  palette), a collapsible sidebar with counts, and a settings page with sections. Login, setup and the AI run page are
  restyled too.
- Appearance settings: light/dark/system, accent colour, density and text size, plus glass and motion toggles. They
  are saved per user.
- Live updates over one event stream (`/api/events`); the old page polling is gone.
- Every tab is ported:
  - Needs action, with a filter language, bulk actions, a glance column and the item drawer (`?item=` links);
  - Status, with the check builder;
  - Edge WAF, with the map, rules, lists and the rule builder;
  - Hosts (`?host=`), Infrastructure, Logs (`?q=`), Events and Features.

**Themes & extensions**
- Synapse's `synapse-addon.json` format, with a new `apps` field. Themes work in both apps; extensions say which apps
  they run in.
- Install add-ons from git or an archive, create a skeleton, update or remove them, and allow server code per add-on.
- Python server code: routes under `/api/x/<id>/`, kv storage, timers, board events, and pushing data to the
  browser. Server code stays off until an admin allows it, and every install or update resets that.
- Paper and Terminal are built in. Safe mode is `LOGWATCH_SAFE_MODE=1`, or use the button in About.
- See [docs/addons.md](docs/addons.md).

**Knowns rewrite**
- A known can have a rule: source, host, key glob, text or regex, and severity.
- Four actions: **Expected**, **Suppress** (counted), **Lower severity** and **Auto-resolve**.
- Rules apply to board items, Events and Logs, and the Events and Logs tabs show "hidden by knowns" counts.
- Timing: always, until a date, or recurring (days + a time window).
- **Mark as known…** works on any item, event or log line. The editor previews what a rule covers.
- Each known can be switched on or off, and its list entry shows hits and status.
- `setup.py knowns` takes `--host/--source/--key/--text/--action/--scope`, plus `on|off`.
- Old knowns keep working: their match becomes the rule's "covers" field.

**Fixes** (from the full review)
- Security:
  - the `/select` proxy refuses VictoriaLogs write APIs;
  - sign-in redirects reject backslash/control-character tricks;
  - the CSRF check covers every state-changing method;
  - SSO auto-create on Google/GitHub/Discord requires allowed e-mail domains.
- Robustness:
  - migrations run once per process;
  - the worker survives a locked database;
  - one bad traffic line no longer stalls the pull;
  - GeoIP picks up databases downloaded after start;
  - the series cache race is fixed and the IP-name cache is bounded;
  - fixes to `/expiry`, the uptime UDP payload, `updates.auto_at`, custom self-check minutes and installer
    edit-token parsing.
- Uptime auth secrets are no longer sent in the board JSON.

**Packaging**
- Release tarballs ship the web app prebuilt, so hosts don't need Node.
- The image now includes `git`, which is used to install add-ons from git.
- Jinja templates and the `jinja2` dependency are removed.

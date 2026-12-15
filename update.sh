#!/usr/bin/env bash
# Logwatch Dashboard host updater: applies an update only when the board asked for it (an admin clicked Update or
# Schedule, or allowed automatic updates). Run as root by systemd (logwatch-update.path / .timer, set up by install.sh).
#
# Reads   data/update-request.json  {action: update|rollback, version, at}   written by the board
#         data/feature-request.json, data/installer-request.json, data/restart-request.json (feature installs,
#         Edit settings, Restart dashboard)
# Writes  data/update-status.json   {state, action, version, from, message, at, phase, percent, detail, startedAt}
#         phase = download|backup|build|restart|verify|done, percent 0-100 or -1 (unknown): Settings > Updates shows it
#         data/updater.json         heartbeat (the board disables its Update button without it)
#         /var/log/logwatch-update-<version>.log, backups in /var/backups/logwatch-dashboard (last 3)
# The release always comes from LW_RELEASES in /etc/default/logwatch-dashboard (default: this build's release channel),
# never from the request, and must match its SHA256SUMS. A private releases repo needs LW_GITHUB_TOKEN there too
# (fine-grained, read-only Contents on that repo): assets then come through the GitHub API. Before updating, code + config are backed up to
# /var/backups/logwatch-dashboard; if the board isn't healthy within 3 minutes the backup is restored and rebuilt.
#
# Rollback (Roll back on the board): restores the newest backup of the version before this one (code only: settings,
# secrets and data stay), rebuilds and health-checks; if the old version doesn't come up, this version is put back.
#
# Manual run: sudo ./update.sh            (applies a due request, else just heartbeats)
#             sudo ./update.sh --version 2.1.0   (update now without a request)
# Remove:     systemctl disable --now logwatch-update.path logwatch-update.timer
#             rm /etc/systemd/system/logwatch-update.*
set -euo pipefail

DIR="${LW_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
if [ -z "${LW_UPD_COPY:-}" ]; then   # run from a copy: the update replaces this file
  c="$(mktemp)"; cp "$0" "$c"
  LW_UPD_COPY="$c" LW_DIR="$DIR" exec bash "$c" "$@"
fi
trap 'rm -f "$LW_UPD_COPY"' EXIT
[ -r /etc/default/logwatch-dashboard ] && . /etc/default/logwatch-dashboard
REPO="${LW_RELEASES:-https://github.com/DevSerae/logwatch-dashboard-releases}"   # release channel (public build)
TOKEN="${LW_GITHUB_TOKEN:-}"
DATA="$DIR/data"
REQ="$DATA/update-request.json"
STATUS="$DATA/update-status.json"
OWNER="$(stat -c %u:%g "$DIR")"
PY=python3
FORCE=""
[ "${1:-}" = --version ] && FORCE="${2:-}"

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
mkdir -p "$DATA"
cur="$(cat "$DIR/VERSION")"

jget() { $PY -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2], ""))' "$1" "$2" 2>/dev/null || true; }
put() {  # put <file> <json>: data/ is writable by the containers, so never follow a planted symlink there
  local t; t="$(mktemp "$DATA/.upd.XXXXXX")"
  printf '%s\n' "$2" > "$t" && chown "$OWNER" "$t" && chmod 644 "$t" && mv -fT "$t" "$1"
}
AGENT_VERSION=2.0.0
action=update; phase=""; pct=-1; detail=""; started=$(date +%s)
progress() { phase=$1; pct=${2:--1}; detail=${3:-}; }
status() {  # status <state> <version> <message>
  put "$STATUS" "$($PY -c 'import json,sys,time; a=sys.argv; print(json.dumps({"state": a[1], "version": a[2], "from": a[3], "message": a[4][-400:], "at": int(time.time()), "action": a[5], "phase": a[6], "percent": int(a[7]), "detail": a[8][-200:], "startedAt": int(a[9])}))' "$1" "$2" "$cur" "$3" "$action" "$phase" "$pct" "$detail" "$started")"
}
BK=/var/backups/logwatch-dashboard   # root-only: the backups hold secrets
prev_version() {  # newest backed-up version older than the running one (what Roll back goes to)
  local f v best=""
  for f in "$BK"/code-*.tgz; do
    [ -f "$f" ] || continue
    v="${f##*/code-}"; v="${v%%-*}"
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    newer "$cur" "$v" || continue
    { [ -z "$best" ] || newer "$v" "$best"; } && best="$v"
  done
  echo "$best"
}
beat() {  # beat [version]: heartbeat for the board (Host updater: installed, Roll back target)
  put "$DATA/updater.json" "{\"at\": $(date +%s), \"version\": \"${1:-$cur}\", \"repo\": \"$REPO\", \"agent\": \"$AGENT_VERSION\", \"prev\": \"$(prev_version)\"}"
}
newer() { $PY -c 'import sys,re; t=lambda v: tuple(int(x) for x in re.findall(r"\d+", v)[:3]); sys.exit(0 if t(sys.argv[1]) > t(sys.argv[2]) else 1)' "$1" "$2"; }

beat

port="$(awk -F= '$1=="BOARD_PORT"{print $2}' "$DIR/.env" 2>/dev/null || true)"; port="${port:-8080}"
healthy() {  # healthy [version]: up to 3 minutes for /healthz; reports progress when an update/restart is running
  local i
  for i in $(seq 1 36); do
    if [ -n "${1:-}" ]; then progress verify $(( i * 100 / 36 )) "waiting for the board to answer (try $i of 36)"; status running "$1" "Checking the board starts"; fi
    curl -fsS -m 4 "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && return 0
    sleep 5
  done
  return 1
}
# Build with a progress estimate from BuildKit's step lines (total = Dockerfile instructions, so approximate), then start.
build_progress() {  # build_progress <version> <message>
  local total bl pid rc=0 n p
  bl="$(mktemp)"
  total=$(cat "$DIR"/Dockerfile "$DIR"/*/Dockerfile 2>/dev/null | grep -cE '^[[:space:]]*(FROM|RUN|COPY|ADD)[[:space:]]' || true); total=$(( ${total:-8} + 2 ))
  (cd "$DIR" && docker compose build --progress=plain) >"$bl" 2>&1 & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    n=$(grep -cE '^#[0-9]+ (DONE|CACHED)' "$bl" 2>/dev/null || true); n=${n:-0}
    p=$(( n * 100 / total )); [ "$p" -gt 99 ] && p=99
    progress build "$p" "step $n of about $total"; status running "$1" "$2"
    sleep 2
  done
  wait "$pid" || rc=$?
  tail -n 200 "$bl"; rm -f "$bl"
  return "$rc"
}
SPY="$PY"; [ -x "$DIR/.venv/bin/python" ] && SPY="$DIR/.venv/bin/python"
rebuild() {  # rebuild [version message]: with arguments, builds with progress in update-status.json first
  cd "$DIR"
  chown -R "$OWNER" "$DIR"   # before render: it takes the containers' UID/GID from the install dir
  $SPY setup.py render
  chown -R "$OWNER" "$DIR"
  if [ -n "${1:-}" ]; then
    progress build 0 "starting"; status running "$1" "$2"
    build_progress "$1" "$2" || return 1
    progress restart -1 "swapping the containers"; status running "$1" "Restarting"
    docker compose up -d --remove-orphans
  else
    docker compose up -d --build --remove-orphans
  fi
}

# Feature installs (Install on the board's Settings): data/feature-request.json {enable: [module ids]} switches those
# modules on in config.yaml, renders and restarts; data/feature-status.json reports. config.yaml is restored on failure.
FREQ="$DATA/feature-request.json"
fstatus() {  # fstatus <state> <modules csv> <message>
  put "$DATA/feature-status.json" "$($PY -c 'import json,sys,time; print(json.dumps({"state": sys.argv[1], "modules": [m for m in sys.argv[2].split(",") if m], "message": sys.argv[3][-400:], "at": int(time.time())}))' "$1" "$2" "$3")"
}
unit=/etc/systemd/system/logwatch-update.path   # installs from before 2.1.5 only watch update-request.json
if [ -f "$unit" ] && ! grep -q feature-request "$unit"; then
  sed -i "/^PathChanged=.*update-request.json/a PathChanged=$FREQ" "$unit" && systemctl daemon-reload && systemctl restart logwatch-update.path || true
fi
if [ -z "$FORCE" ] && [ -f "$FREQ" ]; then
  exec 9>/run/logwatch-update.lock
  flock -n 9 || exit 0                             # an update is running: the timer comes back
  mods="$($PY -c 'import json,re,sys; d=json.load(open(sys.argv[1])); print(",".join(x for x in d.get("enable", []) if isinstance(x, str) and re.fullmatch(r"[a-z0-9]+", x)))' "$FREQ" 2>/dev/null || true)"
  rm -f "$FREQ"
  if [ -n "$mods" ]; then
    flog=/var/log/logwatch-features.log
    fstatus running "$mods" "switching on and restarting"
    cp -p "$DIR/config/config.yaml" "$DIR/config/.config.yaml.bak-features"
    if { echo "== $(date -Is) installing $mods"
         (cd "$DIR" && $SPY setup.py modules --enable "$mods") && rebuild && docker compose restart board worker && healthy; } >>"$flog" 2>&1; then
      fstatus "done" "$mods" "installed"
      (cd "$DIR" && "$DIR/.venv/bin/python" -m installer pending) >/dev/null 2>&1 || true
    else
      cp -p "$DIR/config/.config.yaml.bak-features" "$DIR/config/config.yaml"
      { echo "!! install of $mods failed: restoring config.yaml"; rebuild && docker compose restart board worker && healthy; } >>"$flog" 2>&1 || true
      fstatus failed "$mods" "install failed, nothing changed (log: $flog)"
    fi
    rm -f "$DIR/config/.config.yaml.bak-features"
  fi
  exec 9>&-
fi

# Restart dashboard (three-dots menu): data/restart-request.json restarts every container of the stack.
RREQ="$DATA/restart-request.json"
if [ -f "$unit" ] && ! grep -q restart-request "$unit"; then   # installs from before 2.5.0
  sed -i "/^PathChanged=.*feature-request.json/a PathChanged=$RREQ" "$unit" && systemctl daemon-reload && systemctl restart logwatch-update.path || true
fi
if [ -z "$FORCE" ] && [ -f "$RREQ" ]; then
  exec 9>/run/logwatch-update.lock
  if flock -n 9; then                              # else an update is running: it restarts the board anyway
    rm -f "$RREQ"
    action=restart; started=$(date +%s); progress restart -1 "restarting every container"; status running "$cur" "Restarting"
    if ( echo "== $(date -Is) restart requested from the board"; cd "$DIR" && docker compose restart ) >>/var/log/logwatch-restart.log 2>&1 \
       && healthy "$cur"; then
      progress done 100 ""; status "done" "$cur" "Restarted. Complete, nothing more to do."
    else
      progress verify 100 ""; status failed "$cur" "The board didn't answer after the restart (log: /var/log/logwatch-restart.log)"
    fi
    action=update
  fi
  exec 9>&-
fi

# Edit settings on the board: data/installer-request.json {token} starts the web installer in edit mode on
# data/installer.sock (the board proxies /setup/ to it). It saves, restarts the board and exits; 30 minutes at most.
IREQ="$DATA/installer-request.json"
if [ -f "$unit" ] && ! grep -q installer-request "$unit"; then   # installs from before 2.4.0
  sed -i "/^PathChanged=.*feature-request.json/a PathChanged=$IREQ" "$unit" && systemctl daemon-reload && systemctl restart logwatch-update.path || true
fi
if [ -z "$FORCE" ] && [ -f "$IREQ" ]; then
  tokf=/run/logwatch-installer.token
  if [ ! -L "$IREQ" ] && [ -x "$DIR/.venv/bin/python" ] && ! systemctl is-active -q logwatch-installer \
     && (umask 077; $PY -c 'import json,sys; t=json.load(open(sys.argv[1])).get("token", ""); assert len(t) >= 20 and t.isascii(); print(t)' "$IREQ" > "$tokf") 2>/dev/null; then
    systemctl reset-failed logwatch-installer 2>/dev/null || true
    systemd-run --unit logwatch-installer --collect -p RuntimeMaxSec=1800 -p WorkingDirectory="$DIR" \
      "$DIR/.venv/bin/python" -m installer --edit --socket "$DATA/installer.sock" --token-file "$tokf" >/dev/null || rm -f "$tokf"
  fi
  rm -f "$IREQ"
fi

# What's still left to set up (servers not marked installed, empty required settings), for the board's Features page.
# Refreshed when config or the installer's state changed, so work from an older installer or board carries over.
pend="$DATA/setup-pending.json"
if [ -z "$FORCE" ] && [ -x "$DIR/.venv/bin/python" ] && [ -f "$DIR/config/config.yaml" ] \
   && { [ ! -f "$pend" ] || [ "$DIR/config/config.yaml" -nt "$pend" ] || [ "$DATA/installer.json" -nt "$pend" ]; }; then
  (cd "$DIR" && "$DIR/.venv/bin/python" -m installer pending) >/dev/null 2>&1 || true
fi

if [ -n "$FORCE" ]; then
  ver="$FORCE"
else
  [ -f "$REQ" ] || exit 0
  ver="$(jget "$REQ" version)"; at="$(jget "$REQ" at)"
  action="$(jget "$REQ" action)"; [ "$action" = rollback ] || action=update
  [[ "$at" =~ ^[0-9]+$ ]] || at=0
  [ "$at" -le "$(date +%s)" ] || exit 0          # scheduled for later: the timer comes back
fi
[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { status failed "$ver" "bad version in the request"; rm -f "$REQ"; exit 1; }
if [ "$action" = rollback ]; then
  newer "$cur" "$ver" || { status failed "$ver" "$ver isn't older than $cur"; rm -f "$REQ"; exit 1; }
else
  newer "$ver" "$cur" || { status failed "$ver" "not newer than $cur"; rm -f "$REQ"; exit 1; }
fi

exec 9>/run/logwatch-update.lock
flock -n 9 || exit 0
rm -f "$REQ"
started=$(date +%s)
log="/var/log/logwatch-update-$ver.log"
install -d -m 700 "$BK"
backup() {  # backup -> path of a fresh backup of the running version (code + config + secrets + .env, not data/.venv)
  local b="$BK/code-$cur-$(date +%Y%m%d-%H%M%S).tgz"
  tar -C "$DIR" --exclude=./data --exclude=./.venv -czf "$b" . && chmod 600 "$b"
  ls -1t "$BK"/code-*.tgz | tail -n +6 | xargs -r rm -f   # keep the last 5
  echo "$b"
}

# ---------- rollback to the version before this one ----------
if [ "$action" = rollback ]; then
  exec > >(tee -a "$log") 2>&1
  echo "== $(date -Is) rolling back $cur -> $ver"
  src="$(ls -1t "$BK"/code-"$ver"-*.tgz 2>/dev/null | head -1)"
  [ -n "$src" ] || { status failed "$ver" "no backup of $ver on this VM"; exit 1; }
  progress backup -1 "saving $cur first"; status running "$ver" "Backing up $cur"
  bk="$(backup)" || { status failed "$ver" "backup of $cur failed, nothing changed"; exit 1; }
  restore() {  # restore <backup>: code from the backup; this install's settings, secrets and data stay
    find "$DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name .venv ! -name secrets ! -name config ! -name .env ! -name installer-prompts -exec rm -rf {} +
    tar -C "$DIR" --exclude=./data --exclude=./.venv --exclude=./secrets --exclude=./config/config.yaml --exclude=./.env \
        --exclude=./installer-prompts -xzf "$1"
  }
  progress build 0 "unpacking $ver"; status running "$ver" "Restoring $ver"
  restore "$src"
  if rebuild "$ver" "Building $ver" && healthy "$ver"; then
    echo "== $(date -Is) back on $ver"
    progress done 100 ""; status "done" "$ver" "Rolled back to $ver. Complete, nothing more to do."
    cur="$ver"; beat "$ver"
    exit 0
  fi
  echo "!! $ver didn't come up: putting the newer version back"
  restore "$bk"; rebuild || true
  if healthy; then msg="$ver didn't come up; still on the newer version (log: $log)"; else msg="$ver didn't come up and the newer version didn't either: docker compose logs board (backup: $bk)"; fi
  status failed "$ver" "$msg"
  exit 1
fi

progress download -1 "starting"; status running "$ver" "Downloading $ver"
exec > >(tee -a "$log") 2>&1
echo "== $(date -Is) updating $cur -> $ver from $REPO"

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp" "$LW_UPD_COPY"' EXIT
base="$REPO/releases/download/v$ver"
fail() { echo "!! $*"; status failed "$ver" "$*"; exit 1; }   # before anything changed
get() {   # get <asset> <file>: public repo = plain download; with a token = the API's asset endpoint (works for private repos)
  if [ -z "$TOKEN" ]; then curl -fsSL -o "$2" "$base/$1"; return; fi
  local api="https://api.github.com/repos/${REPO#https://github.com/}" id
  id="$(curl -fsSL -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" "$api/releases/tags/v$ver" \
        | $PY -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["assets"] if a["name"] == sys.argv[1]), ""))' "$1")" || return 1
  [ -n "$id" ] || return 1
  curl -fsSL -H "Authorization: Bearer $TOKEN" -H "Accept: application/octet-stream" -o "$2" "$api/releases/assets/$id"
}
get "logwatch-dashboard-$ver.tar.gz" "$tmp/lw.tar.gz" & dlpid=$!
while kill -0 "$dlpid" 2>/dev/null; do
  progress download -1 "$(numfmt --to=iec "$(stat -c %s "$tmp/lw.tar.gz" 2>/dev/null || echo 0)") downloaded"; status running "$ver" "Downloading $ver"
  sleep 1
done
wait "$dlpid" || fail "download failed${TOKEN:+ (check LW_GITHUB_TOKEN)}"
progress download 100 "$(numfmt --to=iec "$(stat -c %s "$tmp/lw.tar.gz")") downloaded, checking"; status running "$ver" "Checking $ver"
get SHA256SUMS "$tmp/SHA256SUMS" || fail "no SHA256SUMS in the release"
want="$(awk -v f="logwatch-dashboard-$ver.tar.gz" '$2 == f || $2 == "*"f {print $1}' "$tmp/SHA256SUMS")"
[ -n "$want" ] && [ "$(sha256sum "$tmp/lw.tar.gz" | cut -d' ' -f1)" = "$want" ] || fail "checksum mismatch"
tar xzf "$tmp/lw.tar.gz" -C "$tmp"
[ "$(cat "$tmp/logwatch-dashboard/VERSION" 2>/dev/null)" = "$ver" ] || fail "tarball doesn't contain $ver"

progress backup -1 "saving $cur"; status running "$ver" "Backing up $cur"
bk="$(backup)" || fail "backup failed, nothing changed"

progress build 0 "unpacking"; status running "$ver" "Installing $ver"
tar -C "$tmp/logwatch-dashboard" --exclude=./.venv -cf - . | tar -C "$DIR" --no-same-owner --no-overwrite-dir -xf -
if [ -x "$DIR/.venv/bin/pip" ] && [ -f "$DIR/installer/requirements.txt" ]; then
  "$DIR/.venv/bin/pip" install -q --disable-pip-version-check -r "$DIR/installer/requirements.txt" || true
fi
if rebuild "$ver" "Building $ver" && healthy "$ver"; then
  echo "== $(date -Is) $ver is up"
  progress done 100 ""; status "done" "$ver" "Updated from $cur. Complete, nothing more to do."
  [ -x "$DIR/.venv/bin/python" ] && (cd "$DIR" && "$DIR/.venv/bin/python" -m installer pending) >/dev/null 2>&1 || true
  cur="$ver"; beat "$ver"
  exit 0
fi

echo "!! $ver didn't come up: rolling back to $cur"
progress restart -1 "putting $cur back"; status running "$ver" "Rolling back to $cur"
find "$DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name .venv -exec rm -rf {} +
tar -C "$DIR" -xzf "$bk"
rebuild || true
healthy && msg="board didn't come back on $ver; rolled back to $cur (log: $log)" \
        || msg="board didn't come back on $ver and the rollback didn't either: docker compose logs board (backup: $bk)"
status failed "$ver" "$msg"
exit 1

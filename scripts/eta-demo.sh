#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
SCRIPT="$ROOT/scripts/eta-demo.sh"
PYTHON="$ROOT/.venv/bin/python"
STATE="$ROOT/.run/eta-demo"
PORT="${ETA_DEMO_PORT:-8001}"
URL="http://127.0.0.1:$PORT"

usage() {
    echo "Usage: $SCRIPT {start|stop|restart|status|logs|help}"
}
die() { echo "$*" >&2; exit 1; }

[[ "$PORT" =~ ^[0-9]+$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) ||
    die "ETA_DEMO_PORT must be an integer from 1 to 65535."
PORT=$((10#$PORT))
URL="http://127.0.0.1:$PORT"
[[ $# == 1 ]] || { usage >&2; exit 2; }

case "$1" in start|stop|restart|status|logs|help) ;; *) usage >&2; exit 2 ;; esac
[[ "$1" != help ]] || { usage; exit 0; }
ACTION="$1"
[[ -x "$PYTHON" ]] || die "Missing project environment: $PYTHON"
FRESH_SINCE_FILE="$STATE/fresh-since"
if [[ -f "$FRESH_SINCE_FILE" ]]; then
    FRESH_SINCE="$(< "$FRESH_SINCE_FILE")"
    [[ "$FRESH_SINCE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
        die "Invalid fresh-data cutoff in $FRESH_SINCE_FILE."
    FRESH_ID="${FRESH_SINCE//[^0-9]/}"
    MAIN_SINCE="$FRESH_SINCE"
    MAIN_SINCE_FILE="$STATE/main-since"
    if [[ -f "$MAIN_SINCE_FILE" ]]; then
        MAIN_SINCE="$(< "$MAIN_SINCE_FILE")"
        [[ "$MAIN_SINCE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ && ! "$MAIN_SINCE" < "$FRESH_SINCE" ]] ||
            die "Invalid main-store cutoff in $MAIN_SINCE_FILE."
    fi
    MAIN_ID="${MAIN_SINCE//[^0-9]/}"
    export ETA_DB_PATH="${ETA_DB_PATH:-$ROOT/data/eta-fresh-$MAIN_ID.sqlite3}"
    export ETA_PURE_LIVE_DB="${ETA_PURE_LIVE_DB-$ROOT/data/pure-live-fresh-$FRESH_ID.sqlite3}"
    export ETA_ENRICHMENT_DB_PATH="${ETA_ENRICHMENT_DB_PATH:-$ROOT/data/telemetry-enrichment-fresh-$FRESH_ID.sqlite3}"
    export ETA_CAPTURE_DB_PATH="${ETA_CAPTURE_DB_PATH:-$ROOT/data/captures-fresh-$FRESH_ID.sqlite3}"
    export ETA_LIVE_AFTER_UTC="${ETA_LIVE_AFTER_UTC:-$MAIN_SINCE}"
    export ETA_DEMO_NO_TRIAGE="${ETA_DEMO_NO_TRIAGE:-1}"
    # This profile is for live metadata, not the offline simulated capture fixture.
    export HACKATHON_DEMO_MODE=false
fi
export ETA_DB_PATH="${ETA_DB_PATH:-$ROOT/data/eta.sqlite3}"
export ETA_PURE_LIVE_DB="${ETA_PURE_LIVE_DB-$ROOT/data/pure-live.sqlite3}"
export ETA_LIVE_SESSION_DB="${ETA_LIVE_SESSION_DB:-$ROOT/data/live-sessions.sqlite3}"
cd "$ROOT"
command -v curl >/dev/null 2>&1 || die "curl is required."
command -v ps >/dev/null 2>&1 || die "ps is required."
umask 077
if [[ "$ACTION" != status ]]; then
    mkdir -p "$STATE"
    mkdir "$STATE/lock" 2>/dev/null || die "Controller lock exists: $STATE/lock. Verify no controller is running before removing it."
    trap 'rmdir "$STATE/lock"' EXIT
fi

expected() {
    case "$1" in
        api) printf '%s' "$PYTHON -m uvicorn main:app --host 127.0.0.1 --port $PORT" ;;
        processor) printf '%s' "$PYTHON -u amx_processor.py " ;;
        generator) printf '%s' "bash $SCRIPT __worker" ;;
    esac
}

# Return 1 for absent/dead state; return 2 for an unverifiable live PID.
managed_pid() {
    local name="$1" file="$STATE/$1.pid" pid saved actual command state verification
    [[ -f "$file" ]] || return 1
    pid="$(sed -n '1p' "$file")"
    saved="$(sed -n '2p' "$file")"
    [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 && -n "$saved" ]] || {
        echo "Invalid state file: $file" >&2; return 2;
    }
    if [[ "$ACTION" == status ]]; then
        if ! state="$(ps -p "$pid" -o stat=)"; then
            echo "Cannot verify ownership of $name PID $pid: process status unavailable." >&2
            return 2
        fi
        case "$state" in
            *Z*) echo "Cannot verify ownership of $name PID $pid: process is a zombie." >&2; return 2 ;;
        esac
    else
        if ! kill -0 "$pid" 2>/dev/null; then
            rm -f "$file"
            return 1
        fi
        state="$(ps -p "$pid" -o stat=)" || return 2
        case "$state" in *Z*) rm -f "$file"; return 1 ;; esac
    fi
    actual="$(ps -p "$pid" -o lstart=)" || {
        echo "Cannot verify ownership of $name PID $pid: start time unavailable." >&2; return 2;
    }
    command="$(ps -ww -p "$pid" -o command=)" || {
        echo "Cannot verify ownership of $name PID $pid: command unavailable." >&2; return 2;
    }
    if [[ "$name" == api || "$name" == processor ]]; then
        if ! verification="$(printf '%s' "$command" | "$PYTHON" "$ROOT/scripts/verify_demo_process.py" "$name" "$PYTHON" "$PORT" "$pid" "$saved" "$actual")"; then
            echo "Cannot verify ownership of $name PID $pid: ${verification:-verification unavailable}; refusing to signal it." >&2
            return 2
        fi
    elif [[ "$actual" != "$saved" || "$command" != "$(expected "$name")" ]]; then
        echo "Cannot verify ownership of $name PID $pid; refusing to signal it." >&2
        return 2
    fi
    printf '%s\n' "$pid"
}

start_process() {
    local name="$1" pid actual i
    cd "$ROOT"
    if [[ "$name" == api ]]; then
        nohup "$PYTHON" -m uvicorn main:app --host 127.0.0.1 --port "$PORT" >>"$STATE/api.log" 2>&1 </dev/null &
    else
        nohup bash "$ROOT/deploy/run_local_demo.sh" processor >>"$STATE/processor.log" 2>&1 </dev/null &
    fi
    pid=$!
    for i in 1 2 3 4 5; do
        actual="$(ps -p "$pid" -o lstart= 2>/dev/null || true)"
        [[ -n "$actual" ]] && break
        sleep 1
    done
    [[ -n "$actual" ]] || { echo "$name failed to start; inspect $STATE/$name.log." >&2; return 1; }
    printf '%s\n%s\n' "$pid" "$actual" > "$STATE/$name.pid.tmp.$$"
    mv "$STATE/$name.pid.tmp.$$" "$STATE/$name.pid"
    for i in 1 2 3 4 5; do
        if managed_pid "$name" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    echo "Cannot verify started $name; inspect $STATE/$name.log and $STATE/$name.pid." >&2
    return 1
}

stop_process() {
    local name="$1" pid rc i
    if pid="$(managed_pid "$name")"; then :; else
        rc=$?
        [[ "$rc" == 1 ]] && { echo "$name is stopped."; return 0; }
        return "$rc"
    fi
    kill -TERM "$pid"
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if managed_pid "$name" >/dev/null; then sleep 1; else
            rc=$?
            [[ "$rc" == 1 ]] && { echo "Stopped $name."; return 0; }
            return "$rc"
        fi
    done
    [[ "$(managed_pid "$name")" == "$pid" ]] || return 1
    kill -KILL "$pid"
    for i in 1 2 3 4 5; do
        if managed_pid "$name" >/dev/null; then sleep 1; else
            rc=$?
            [[ "$rc" == 1 ]] && { echo "Stopped $name after KILL."; return 0; }
            return "$rc"
        fi
    done
    echo "Could not stop $name PID $pid." >&2
    return 1
}

show_status() {
    local name pid rc
    echo "Dashboard: $URL/"
    [[ -z "${FRESH_SINCE:-}" ]] || echo "Main-store data since: $ETA_LIVE_AFTER_UTC (UTC); database: $ETA_DB_PATH"
    for name in api processor; do
        if [[ "$name" == processor && "${ETA_REMOTE_SYNC_MODE:-0}" == 1 ]]; then
            echo "processor: remote (not verified locally)"
            continue
        fi
        if pid="$(managed_pid "$name")"; then
            echo "$name: running (PID $pid; ownership verified)"
        else
            rc=$?
            if [[ "$rc" != 1 ]]; then
                echo "$name: PID-file ownership unverified; no process signaled."
                continue
            fi
            if [[ "$name" == processor ]]; then
                if external_processor_running; then
                    echo "processor: external worker or held ownership lock; see verified instances below."
                else
                    rc=$?
                    [[ "$rc" == 1 ]] || return "$rc"
                    echo "processor: stopped"
                fi
            else
                echo "$name: stopped"
            fi
        fi
    done
    if curl --noproxy '*' -fsS --max-time 2 "$URL/health" >/dev/null 2>&1; then
        echo "API readiness: responding (collector connectivity is separate)."
    else
        echo "API readiness: unavailable."
    fi
    if [[ "${ETA_REMOTE_SYNC_MODE:-0}" != 1 ]]; then
        "$PYTHON" "$ROOT/eta_processor_runtime.py" status || return "$?"
    fi
    show_live_health
    echo "Logs: $STATE/api.log and $STATE/processor.log"
    echo "UI: open $URL/; stored live metadata loads automatically without a token."
}

external_processor_running() {
    "$PYTHON" "$ROOT/eta_processor_runtime.py" check
}

show_live_health() {
    ETA_DB_PATH="${ETA_DB_PATH:-$ROOT/data/eta.sqlite3}" "$PYTHON" - <<'PY'
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

path = Path(os.environ["ETA_DB_PATH"]).expanduser().resolve()
try:
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        recent = db.execute(
            "SELECT MAX(received_at) FROM metadata WHERE source_kind='live'"
        ).fetchone()[0]
        health = db.execute(
            "SELECT checked_at, last_success_at, successful, interval_seconds FROM processor_health WHERE id=1"
        ).fetchone()
        owner = None
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='processor_owner_health'").fetchone():
            owner = db.execute("SELECT instance_id, pid, checked_at, failure_code FROM processor_owner_health WHERE id=1").fetchone()
except sqlite3.Error as exc:
    print(f"Live database status unavailable: {exc}")
else:
    print(f"Latest live record received: {recent or 'none'}")
    if health is None:
        print("Collector poll health: unavailable")
    else:
        try:
            checked = datetime.fromisoformat(health[0])
            if checked.utcoffset() is None:
                raise ValueError("poll time has no timezone")
            age = (datetime.now(timezone.utc) - checked).total_seconds()
            freshness_limit = 120 if os.environ.get("ETA_REMOTE_SYNC_MODE") == "1" else 60
            status = "stale" if age < 0 or age > max(health[3] * 2, freshness_limit) else "succeeded" if health[2] else "FAILED"
        except (TypeError, ValueError) as exc:
            status = f"invalid health timestamp or interval: {exc}"
        print(f"Collector poll: {status}; checked {health[0]}; last success {health[1] or 'never'}")
        if owner and owner[2] == health[0]:
            scope = "Remote health writer (not locally verified)" if os.environ.get("ETA_REMOTE_SYNC_MODE") == "1" else "Health writer"
            print(f"{scope}: instance {owner[0]}; PID {owner[1]}; updated {owner[2]}")
            if owner[3] == "CONNECTIVITY_FAILED":
                print("Collector: CONNECTIVITY_FAILED; lab VPN/routing requires network administrator remediation.")
PY
}

start_all() {
    local rc i started_api=0
    stop_process generator || return 1
    if managed_pid api >/dev/null; then
        :
    else
        rc=$?
        [[ "$rc" == 1 ]] || return "$rc"
        if [[ -z "${ETA_API_TOKEN:-}" ]]; then
            local token_file="${ETA_API_TOKEN_FILE:-$HOME/.eta-hunter-token.RVuU4v}"
            if [[ -r "$token_file" && -s "$token_file" ]]; then
                ETA_API_TOKEN="$(< "$token_file")"
                export ETA_API_TOKEN
            fi
        fi
        [[ -n "${ETA_API_TOKEN:-}" ]] || echo "No API token configured; protected API actions remain unavailable." >&2
        if ! "$PYTHON" -c 'import socket,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",int(sys.argv[1]))); s.close()' "$PORT" 2>/dev/null; then
            echo "Port $PORT is occupied; refusing to stop its listener." >&2
            return 1
        fi
        start_process api || return 1
        started_api=1
    fi
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if curl --noproxy '*' -fsS --max-time 2 "$URL/health" >/dev/null 2>&1; then break; fi
        sleep 1
    done
    if ! curl --noproxy '*' -fsS --max-time 2 "$URL/health" >/dev/null 2>&1; then
        echo "API readiness failed; inspect $STATE/api.log." >&2
        [[ "$started_api" == 0 ]] || stop_process api
        return 1
    fi
    if [[ "${ETA_REMOTE_SYNC_MODE:-0}" == 1 ]]; then
        echo "Remote sync mode: laptop processor will not be started."
        show_status
        return
    fi
    if managed_pid processor >/dev/null; then show_status; return; else
        rc=$?
        if [[ "$rc" != 1 ]]; then
            [[ "$started_api" == 0 ]] || stop_process api
            return "$rc"
        fi
    fi
    if external_processor_running; then
        show_status
        return
    else
        rc=$?
        if [[ "$rc" != 1 ]]; then
            [[ "$started_api" == 0 ]] || stop_process api
            return "$rc"
        fi
    fi
    if ! start_process processor; then
        echo "Processor start failed; inspect $STATE/processor.log." >&2
        tail -n 15 "$STATE/processor.log" >&2 || true
        [[ "$started_api" == 0 ]] || stop_process api
        return 1
    fi
    show_status
}

case "$1" in
    start) start_all ;;
    stop) stop_process generator && stop_process processor && stop_process api ;;
    restart) stop_process generator && stop_process processor && stop_process api && start_all ;;
    status) show_status ;;
    logs)
        for name in api processor; do
            echo "== $STATE/$name.log =="
            if [[ -f "$STATE/$name.log" ]]; then tail -n 50 "$STATE/$name.log"; else echo "No log yet."; fi
        done
        ;;
esac

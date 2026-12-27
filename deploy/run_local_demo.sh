#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export ETA_PURE_LIVE_DB="${ETA_PURE_LIVE_DB-$root/data/pure-live.sqlite3}"
export ETA_LIVE_SESSION_DB="${ETA_LIVE_SESSION_DB:-$root/data/live-sessions.sqlite3}"

case "${1:-}" in
    api)
        token_file="${ETA_API_TOKEN_FILE:-$HOME/.eta-hunter-token.RVuU4v}"
        if [[ -z "${ETA_API_TOKEN:-}" && -r "$token_file" && -s "$token_file" ]]; then
            ETA_API_TOKEN="$(< "$token_file")"
            export ETA_API_TOKEN
        fi
        [[ -n "${ETA_API_TOKEN:-}" ]] || echo "No API token configured; protected API actions remain unavailable." >&2
        exec "$root/.venv/bin/python" -u main.py
        ;;
    processor)
        if [[ "${ETA_REMOTE_SYNC_MODE:-0}" == 1 ]]; then
            echo "Remote sync mode forbids a laptop processor." >&2
            exit 1
        fi
        collector="${ETA_COLLECTOR_SSH_HOST:-ubuntu@192.168.89.148}"
        jump="${ETA_COLLECTOR_SSH_JUMP:-ubuntu@10.115.202.208}"
        key="${ETA_COLLECTOR_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
        known_hosts="${ETA_COLLECTOR_SSH_KNOWN_HOSTS:-$root/deploy/collector-known-hosts}"
        extra=()
        case "${ETA_DEMO_NO_TRIAGE:-0}" in
            1) extra+=(--no-triage) ;;
            0) ;;
            *) echo "ETA_DEMO_NO_TRIAGE must be 0 or 1." >&2; exit 1 ;;
        esac
        exec "$root/.venv/bin/python" -u amx_processor.py \
            --ssh-host "$collector" --ssh-jump "$jump" \
            --ssh-key "$key" --ssh-known-hosts "$known_hosts" ${extra[@]+"${extra[@]}"}
        ;;
    *)
        echo "Usage: $0 {api|processor}" >&2
        exit 2
        ;;
esac

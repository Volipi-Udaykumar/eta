#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known="${ETA_DEMO_KNOWN_HOSTS:-$root/deploy/docker-demo-current-known-hosts}"
[[ $# == 1 && "$1" == --apply ]] || {
    echo "Usage: bash $0 --apply (restarts both UCT-V agents)" >&2
    exit 2
}
[[ -r "$key" && -r "$known" ]] || {
    echo "ERROR: SSH key or verified workload host keys are unavailable." >&2
    exit 1
}

printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" 'ubuntu@10.115.202.208'
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
         -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known"
         -o GlobalKnownHostsFile=/dev/null -o "ProxyCommand=$proxy")

run_on_vm() {
    local host="$1" mode="$2"
    ssh "${options[@]}" "ubuntu@$host" sudo -A bash -s -- "$mode" <<'REMOTE'
set -euo pipefail
set +x
mode="$1"
unit=uctv.service
directory=/etc/systemd/system/uctv.service.d
override="$directory/override.conf"
[[ "$mode" == preflight || "$mode" == apply ]]
[[ "$(systemctl show "$unit" -p LoadState --value)" == loaded ]] || {
    echo "ERROR: UCT-V service is not loaded." >&2; exit 1;
}
[[ ! -L "$directory" && ! -L "$override" ]] || {
    echo "ERROR: Refusing to replace a symlinked drop-in." >&2; exit 1;
}
[[ ! -e "$directory" || -d "$directory" ]] &&
[[ ! -e "$override" || -f "$override" ]] || {
    echo "ERROR: Unexpected drop-in path type." >&2; exit 1;
}
[[ "$mode" == apply ]] || { echo "Preflight passed."; exit 0; }

mkdir -p "$directory"
temporary="$(mktemp "$directory/.override.conf.XXXXXXXX")"
trap 'rm -f -- "$temporary"' EXIT
source=/dev/null
if [[ -f "$override" ]]; then
    source="$override"
    chmod --reference="$override" "$temporary"
    chown --reference="$override" "$temporary"
else
    chmod 644 "$temporary"
fi

# Preserve other settings and replace only the open-file directives.
awk '
    /^[[:space:]]*\[Service\][[:space:]]*$/ {
        print
        if (!written) {
            print "LimitNOFILE=524288:524288"
            written = 1
        }
        next
    }
    /^[[:space:]]*LimitNOFILE(Soft)?[[:space:]]*=/ { next }
    { print }
    END {
        if (!written) {
            if (NR) print ""
            print "[Service]"
            print "LimitNOFILE=524288:524288"
        }
    }
' "$source" > "$temporary"

if [[ -f "$override" ]] && cmp -s "$temporary" "$override"; then
    echo "Drop-in already has the requested limits."
else
    if [[ -f "$override" ]]; then
        backup="$(mktemp "$directory/override.conf.eta-fd-backup.XXXXXXXX")"
        cp -p -- "$override" "$backup"
        echo "Previous drop-in saved: $backup"
    fi
    mv -f -- "$temporary" "$override"
fi
systemctl daemon-reload
for property in LimitNOFILE LimitNOFILESoft; do
    value="$(systemctl show "$unit" -p "$property" --value)"
    [[ "$value" == 524288 ]] || {
        echo "ERROR: Effective $property=$value; inspect other drop-ins. Not restarting." >&2
        exit 1
    }
done

systemctl restart "$unit"
pid=""
for ((attempt = 0; attempt < 30; attempt++)); do
    pid="$(systemctl show "$unit" -p MainPID --value)"
    if [[ "$pid" =~ ^[1-9][0-9]*$ && -r "/proc/$pid/limits" ]] &&
       systemctl is-active --quiet "$unit"; then
        break
    fi
    sleep 2
done
[[ "$pid" =~ ^[1-9][0-9]*$ && -r "/proc/$pid/limits" ]] &&
systemctl is-active --quiet "$unit" || {
    echo "ERROR: UCT-V did not reach a running state." >&2; exit 1;
}
awk '
    $1 == "Max" && $2 == "open" && $3 == "files" {
        print
        found = ($4 == "524288" && $5 == "524288")
    }
    END { exit !found }
' "/proc/$pid/limits" || {
    echo "ERROR: Running process does not have soft/hard limits 524288/524288." >&2
    exit 1
}
[[ "$(systemctl show "$unit" -p MainPID --value)" == "$pid" ]] &&
systemctl is-active --quiet "$unit" || {
    echo "ERROR: Agent restarted or stopped during verification." >&2; exit 1;
}
echo "Verified UCT-V PID $pid: soft/hard open-file limits 524288/524288."
REMOTE
}

for host in 10.0.1.87 10.0.1.254; do
    echo "Preflight: $host"
    run_on_vm "$host" preflight
done
for host in 10.0.1.87 10.0.1.254; do
    echo "Applying and restarting: $host"
    if ! run_on_vm "$host" apply; then
        echo "ERROR: Failed on $host; no further agent changes will be made." >&2
        exit 1
    fi
done
echo "FD limits verified on both agents. Precryption stability is not certified."

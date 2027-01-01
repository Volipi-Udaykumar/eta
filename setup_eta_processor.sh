#!/usr/bin/env bash
# Run on the processor VM: bash setup_eta_processor.sh
set -euo pipefail
APP=/opt/eta-processor
ETC=/etc/eta-processor
DATA=/var/lib/eta-processor
LOGS=/var/log/eta-processor
UNIT=/etc/systemd/system/eta-vm-processor.service
HOST=ubuntu@192.168.89.148
CODE=$HOME/eta-code.tar.gz
RUN="sudo -u eta-processor"
step() { printf '\n== %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; exit 1; }
trap 'printf "\nFAILED at line %s\n" "$LINENO" >&2' ERR

step "1/6 Checks"
LC_ALL=C grep -q $'\033' "$0" && fail "Hidden characters in this file"
[ -f "$CODE" ] || fail "Missing $CODE. Copy it from the Mac first"
[ -x "$APP/.venv/bin/python" ] || fail "Python is not installed"
if systemctl is-active --quiet eta-vm-processor; then
    fail "Already running. Stop it first"
fi
echo OK

step "2/6 Swap"
if [ -z "$(swapon --show --noheadings)" ]; then
    sudo fallocate -l 2G /swapfile
    sudo chmod 600 /swapfile
    sudo mkswap /swapfile >/dev/null
    sudo swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || \
        echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi
swapon --show

step "3/6 Folders and code"
for dir in "$ETC" "$DATA" "$LOGS"; do
    sudo install -d -m 700 -o eta-processor -g eta-processor "$dir"
done
sudo tar -xzf "$CODE" -C "$APP"
sudo chown -R eta-processor:eta-processor "$APP"
cd "$APP"
$RUN "$APP/.venv/bin/python" -W ignore -c "import amx_processor"
echo "Code loads OK"

step "4/6 Find the restricted collector key"
KNOWN=$ETC/collector-known-hosts
sudo install -m 600 -o eta-processor -g eta-processor \
    "$APP/deploy/collector-known-hosts" "$KNOWN"
KEY=
while read -r file; do
    [ -n "$file" ] || continue
    # The restricted key ignores our command and returns a snapshot.
    reply=$(echo '{"operation":"snapshot"}' | sudo timeout 40 \
        ssh -F /dev/null -i "$file" -o BatchMode=yes \
        -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o StrictHostKeyChecking=yes -o ConnectTimeout=10 \
        -o UserKnownHostsFile="$KNOWN" "$HOST" \
        'echo NOT_RESTRICTED' 2>/dev/null || true)
    case "$reply" in *'"records"'*) KEY=$file; break ;; esac
done < <(sudo grep -rlsE -- '-----BEGIN .*PRIVATE KEY-----' \
    "$HOME" "$ETC" /root/.ssh 2>/dev/null || true)
[ -n "$KEY" ] || fail "No restricted key works. Ask Copilot where it saved the key"
echo "Using $KEY"
if [ "$KEY" != "$ETC/collector_key" ]; then
    sudo install -m 600 -o eta-processor -g eta-processor \
        "$KEY" "$ETC/collector_key"
fi
printf '%s\n' "ETA_COLLECTOR_SSH_HOST=$HOST" \
    "ETA_COLLECTOR_SSH_KEY=$ETC/collector_key" \
    "ETA_COLLECTOR_SSH_KNOWN_HOSTS=$KNOWN" | \
    sudo tee "$ETC/processor.env" >/dev/null
sudo chown eta-processor:eta-processor "$ETC/processor.env"
sudo chmod 600 "$ETC/processor.env"

step "5/6 Start the service"
grep -v -E '^(State|Logs)Directory' deploy/eta-vm-processor.service | \
    sed '/^\[Service\]/a StateDirectory=eta-processor\
StateDirectoryMode=0700\
LogsDirectory=eta-processor\
LogsDirectoryMode=0700' | sudo tee "$UNIT" >/dev/null
sudo systemctl daemon-reload
sudo systemd-analyze verify "$UNIT" || echo "Check the warning above"
sudo systemctl enable --now eta-vm-processor
echo "Waiting 60 seconds..."
sleep 60

step "6/6 Result"
LOG=$LOGS/processor.log
POLLS=$(sudo grep -c 'Active-window poll run_id' "$LOG" || true)
ERRORS=$(sudo grep -c ' ERROR:' "$LOG" || true)
RESTARTS=$(systemctl show -p NRestarts --value eta-vm-processor)
echo "Polls: $POLLS  Errors: $ERRORS  Restarts: $RESTARTS"
if ! systemctl is-active --quiet eta-vm-processor || [ "$POLLS" -lt 2 ] \
    || [ "$ERRORS" -gt 0 ] || [ "$RESTARTS" -gt 0 ]; then
    sudo tail -20 "$LOG"
    fail "The processor is not healthy"
fi
sudo test -f "$DATA/eta.sqlite3" || fail "No database file"
free -m
printf '\nDONE. Check SSH login from a second terminal.\n'

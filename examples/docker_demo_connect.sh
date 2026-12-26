#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
    victim) host="10.0.1.254" ;;
    docker) host="10.0.1.87" ;;
    *) echo "Usage: $0 victim|docker" >&2; exit 2 ;;
esac
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 victim|docker" >&2
    exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
key="/Users/uvolipi/Documents/keys/openstack-230.pem"
printf -v quoted_key '%q' "$key"
proxy="ssh -i $quoted_key -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -W %h:%p ubuntu@10.115.202.208"
exec ssh -tt -i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
    -o UserKnownHostsFile=/dev/null \
    -o "ProxyCommand=$proxy" "ubuntu@$host"

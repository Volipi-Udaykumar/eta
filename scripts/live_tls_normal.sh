#!/bin/sh
# Low-rate benign HTTPS GET baseline against an owner-approved TLS endpoint.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
	echo "Usage: $0 HOSTNAME PORT SERVER_IPV4 TRUSTED_CA_FILE [PATH]" >&2
	exit 2
fi
host=$1 port=$2 server=$3 ca=$4 path=${5:-/}
exec sh "$SCRIPT_DIR/live_tls_probe_lib.sh" "$host" "$port" "$server" "$ca" 5 30 "$path"

#!/bin/sh
# Harmless anomalous cadence test only: repeated verified HTTPS GETs to the
# owner's sink. No exploit, payload upload, command-and-control, or exfiltration.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
	echo "Usage: $0 HOSTNAME PORT SERVER_IPV4 TRUSTED_CA_FILE [PATH]" >&2
	exit 2
fi
host=$1 port=$2 server=$3 ca=$4 path=${5:-/}
exec sh "$SCRIPT_DIR/live_tls_probe_lib.sh" "$host" "$port" "$server" "$ca" 21 3 "$path"

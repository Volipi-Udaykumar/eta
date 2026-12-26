#!/usr/bin/env python3
"""Create a short-lived private CA and TLS server identity for an approved lab IP."""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


HOSTNAME = "eta-sink.test"


def run(*command: str) -> None:
    subprocess.run(command, check=True, timeout=60, stdout=subprocess.DEVNULL)


def create_pki(output: Path, server_ip: str, hostname: str = HOSTNAME) -> None:
    address = ipaddress.ip_address(server_ip)
    if (len(hostname) > 253 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", hostname)
            or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                   for label in hostname.split("."))):
        raise ValueError("hostname must be a valid DNS name using letters, digits, dots, or hyphens")
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing output directory: {output}")
    output.mkdir(parents=True, mode=0o700)
    os.chmod(output, 0o700)
    ca_key = output / "lab-ca.key"
    ca_cert = output / "lab-ca.crt"
    server_key = output / "server.key"
    server_csr = output / "server.csr"
    server_cert = output / "server.crt"
    ca_config = """[req]
prompt = no
distinguished_name = dn
x509_extensions = v3_ca
[dn]
CN = ETA isolated lab CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
"""
    leaf_config = f"""[req]
prompt = no
distinguished_name = dn
req_extensions = v3_server
[dn]
CN = {hostname}
[v3_server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = {hostname}
IP.1 = {address.compressed}
"""
    with tempfile.TemporaryDirectory(prefix="eta-tls-pki-") as temp:
        ca_conf = Path(temp) / "ca.cnf"
        leaf_conf = Path(temp) / "server.cnf"
        ca_conf.write_text(ca_config, encoding="ascii")
        leaf_conf.write_text(leaf_config, encoding="ascii")
        run("openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "30",
            "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert), "-config", str(ca_conf))
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-keyout", str(server_key), "-out", str(server_csr), "-config", str(leaf_conf))
        run("openssl", "x509", "-req", "-in", str(server_csr), "-CA", str(ca_cert),
            "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(server_cert),
            "-days", "30", "-sha256", "-extfile", str(leaf_conf), "-extensions", "v3_server")
        run("openssl", "verify", "-CAfile", str(ca_cert), str(server_cert))
        run("openssl", "verify", "-CAfile", str(ca_cert), "-verify_hostname", hostname, str(server_cert))
        run("openssl", "verify", "-CAfile", str(ca_cert), "-verify_ip", address.compressed, str(server_cert))
    server_csr.unlink(missing_ok=True)
    (output / "lab-ca.srl").unlink(missing_ok=True)
    os.chmod(ca_key, 0o600)
    os.chmod(server_key, 0o600)
    os.chmod(ca_cert, 0o644)
    os.chmod(server_cert, 0o644)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-ip", required=True, help="approved TLS sink IPv4 address")
    parser.add_argument("--output", required=True, type=Path, help="new private output directory")
    parser.add_argument("--hostname", default=HOSTNAME, help=f"DNS name pinned by clients (default: {HOSTNAME})")
    args = parser.parse_args()
    try:
        if not isinstance(ipaddress.ip_address(args.server_ip), ipaddress.IPv4Address):
            parser.error("--server-ip must be IPv4")
        if shutil.which("openssl") is None:
            parser.error("OpenSSL is required")
        create_pki(args.output.expanduser().resolve(), args.server_ip, args.hostname)
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"TLS PKI creation failed: {exc}\n")
    print(f"Created lab-only CA and server identity under {args.output.expanduser().resolve()}")
    print("Keep lab-ca.key private and offline; distribute only lab-ca.crt to clients.")
    print("Install server.crt and server.key only on the approved TLS sink host.")
    print(f"Client SNI/hostname: {args.hostname}; certificate SAN also includes IP {args.server_ip}.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Read-only check of the proposed FM session schema; does not enable or deploy JA3."""

import os
import sys
from urllib.parse import urlsplit
from uuid import UUID

import requests


class FMError(Exception):
    pass


def configuration():
    host = os.environ.get("FM_IP", "")
    username = os.environ.get("FM_USER", "")
    password = os.environ.get("FM_PASS", "")
    session_id = os.environ.get("SESSION_ID", "")
    if not host or not username or not password or not session_id:
        raise FMError("Set FM_IP, FM_USER, FM_PASS and SESSION_ID.")
    try:
        parsed = urlsplit("https://" + host)
        if (not parsed.hostname or parsed.username or parsed.password or parsed.path
                or parsed.query or parsed.fragment or parsed.netloc != host):
            raise FMError("FM_IP must be a hostname or IP with an optional port, not a URL.")
        parsed.port
        session_id = str(UUID(session_id))
    except ValueError as exc:
        raise FMError("Invalid FM port or SESSION_ID.") from exc
    return "https://" + host, username, password, session_id


def request_json(session, method, url, *, verify, headers=None, body=None):
    try:
        response = session.request(
            method, url, headers=headers, json=body, verify=verify,
            timeout=(5, 15), allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise FMError("FM request failed; check connectivity and the trusted CA.") from exc
    if not 200 <= response.status_code < 300:
        raise FMError(f"FM {method} request returned HTTP {response.status_code}.")
    try:
        return response.json()
    except ValueError as exc:
        raise FMError("FM returned invalid JSON.") from exc


def inspect_session(data):
    if not isinstance(data, dict) or not isinstance(data.get("monitoringSession"), dict):
        raise FMError("Session response does not match the proposed schema.")
    apps = data["monitoringSession"].get("applications")
    if not isinstance(apps, list) or not all(isinstance(app, dict) for app in apps):
        raise FMError("Session applications do not match the proposed schema.")
    ami = [app for app in apps if app.get("type") == "ApplicationMetadataIntelligence"]
    if len(ami) != 1:
        raise FMError("Expected exactly one AMI application; refusing to guess.")
    params = ami[0].get("amiParams")
    if not isinstance(params, dict) or not isinstance(params.get("attributes"), list):
        raise FMError("AMI attributes do not match the proposed schema.")
    attributes = params["attributes"]
    if not all(isinstance(attribute, str) for attribute in attributes):
        raise FMError("AMI attributes are not strings; refusing to guess.")
    return {field: field in attributes for field in ("ssl_fingerprint_ja3", "ssl_fingerprint_ja3s")}


def main():
    try:
        origin, username, password, session_id = configuration()
        verify = os.environ.get("FM_CA_FILE") or True
        with requests.Session() as session:
            session.trust_env = False
            auth = request_json(
                session, "POST", origin + "/api/v1.3/auth/token", verify=verify,
                body={"username": username, "password": password},
            )
            token = auth.get("token") if isinstance(auth, dict) else None
            if (not isinstance(token, str) or not token
                    or any(ord(char) < 33 or ord(char) == 127 for char in token)):
                raise FMError("FM authentication did not return a valid token.")
            data = request_json(
                session, "GET", origin + "/api/v1.3/vfm/monitoringSessions/" + session_id,
                verify=verify, headers={"Authorization": "Bearer " + token},
            )
        status = inspect_session(data)
        for field, present in status.items():
            print(f"{field}: {'present' if present else 'not present in proposed attributes array'}")
        print("Read-only audit only; no profile was changed or deployed.")
        return 0
    except FMError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

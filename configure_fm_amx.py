#!/usr/bin/env python3
"""Create a Gigavue-FM 6.15 AMI tool template; does not attach or deploy a session."""

import argparse
import base64
import copy
import json
import os
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


API = "/api/v1.3"
ATTRIBUTES = {
    "ssl": (
        "fingerprint-ja3", "fingerprint-ja3s", "server-name",
        "cipher-suite-list", "cipher-suite-id", "protocol-version",
        "certificate-dn-subject", "certificate-dn-issuer",
        "validity-not-before", "validity-not-after",
    ),
    "http": ("uri", "user-agent", "code", "host"),
    "dns": ("query", "reply-code", "ttl"),
    "dhcp": ("host-name",),
    "tcp": ("rtt",),
}


class FMError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise FMError("FM returned a redirect; refusing to forward credentials.")


class FMClient:
    def __init__(self, base_url, username, password, ca_file=None):
        parsed = urlsplit(base_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise FMError("FM_URL must be an HTTPS origin without a path or credentials.")
        if not username or not password:
            raise FMError("Set FM_USERNAME and FM_PASSWORD (or use an FM API token as the password).")
        self.base_url = base_url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self.opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)),
                                   NoRedirect())

    def request(self, method, path, body=None, allow_missing=False):
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=30) as response:
                data = response.read()
        except HTTPError as exc:
            if allow_missing and exc.code == 404:
                return None
            raise FMError(f"FM {method} {path.split('?')[0]} returned HTTP {exc.code}.") from exc
        except (URLError, OSError) as exc:
            raise FMError(f"FM {method} request failed: {exc.reason if isinstance(exc, URLError) else exc}") from exc
        if not data:
            return {}
        try:
            return json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FMError(f"FM returned invalid JSON for {path.split('?')[0]}.") from exc


def catalog(client):
    result = {}
    page = 1
    expected = None
    seen = 0
    while True:
        query = urlencode({"latest": "true", "page": f"({page}:500)"})
        data = client.request("GET", f"{API}/apps/metadata/templates/applications?{query}")
        if not isinstance(data, dict) or not isinstance(data.get("metadataApplicationTemplates"), list):
            raise FMError("Unexpected AMI catalog response.")
        context = data.get("context")
        items = data["metadataApplicationTemplates"]
        if not isinstance(context, dict) or not isinstance(context.get("totalItems"), int):
            raise FMError("AMI catalog does not report its total item count.")
        if expected is None:
            expected = context["totalItems"]
        if context["totalItems"] != expected or not items and seen < expected:
            raise FMError("AMI catalog changed or pagination ended early; retry.")
        for item in items:
            if isinstance(item, dict) and item.get("name") in ATTRIBUTES:
                name = item["name"]
                if name in result:
                    raise FMError(f"Duplicate AMI catalog entry for {name}.")
                result[name] = {a["name"] for a in item.get("attributes", [])
                                if isinstance(a, dict) and isinstance(a.get("name"), str)}
        seen += len(items)
        if seen >= expected:
            if seen != expected:
                raise FMError("AMI catalog pagination returned too many entries.")
            break
        page += 1
    missing = [f"{app}.{attr}" for app, attrs in ATTRIBUTES.items()
               for attr in attrs if attr not in result.get(app, set())]
    if missing:
        raise FMError("Requested attributes absent from FM catalog: " + ", ".join(missing))


def template(client, name):
    response = client.request("GET", f"{API}/fm/templates/{quote(name, safe='')}", allow_missing=True)
    if response is None:
        return None
    if not isinstance(response, dict) or not isinstance(response.get("fmTemplateHierarchicalConfig"), dict):
        raise FMError(f"Unexpected template response for {name}.")
    return response["fmTemplateHierarchicalConfig"]


def payload(name, existing, base):
    if existing:
        if existing.get("configType") != "METADATA_TEMPLATE" or existing.get("modifiable") is not True:
            raise FMError("Existing template is not a modifiable AMI metadata template.")
        if existing.get("refCount") != 0:
            raise FMError("Existing template is referenced or its reference count is unknown; refusing update.")
        config = copy.deepcopy(existing["config"])
    else:
        config = copy.deepcopy(base["config"])
    profile = config["exportMetaAppProfile"]
    if not existing:
        profile["applications"] = []
    apps = profile.setdefault("applications", [])
    for app, names in ATTRIBUTES.items():
        matches = [item for item in apps if item.get("name") == app]
        if len(matches) > 1:
            raise FMError(f"Template has duplicate {app} entries.")
        if matches:
            item = matches[0]
        else:
            item = {"name": app, "attributes": []}
            apps.append(item)
        for attr in names:
            found = [entry for entry in item["attributes"] if entry.get("name") == attr]
            if len(found) > 1:
                raise FMError(f"Template has duplicate {app}.{attr} entries.")
            if found:
                found[0]["value"] = "true"
            else:
                item["attributes"].append({"name": attr, "value": "true"})
    profile["applicationId"] = True
    profile.setdefault("counter", {}).update({"bytes": True, "bytesLong": True})
    profile.setdefault("transport", {}).setdefault("tcp", {})["flags"] = True
    profile.setdefault("timestamp", {}).update({"flowStartMsec": True, "flowEndMsec": True})
    if not existing:
        config["sourceSignature"] = "virtual"
        config.pop("compatibleSignature", None)
        config["metdataExporter"]["type"] = "cef"
        config["metdataExporter"]["cef"]["recordType"] = "unified"
    return {"templateName": name, "configLevel": "METADATA_SOLUTION",
            "configType": "METADATA_TEMPLATE", "config": config}


def verify(saved):
    try:
        profile = saved["config"]["exportMetaAppProfile"]
        apps = {app["name"]: {a["name"]: a["value"] for a in app["attributes"]}
                for app in profile["applications"]}
        missing = [f"{app}.{attr}" for app, attrs in ATTRIBUTES.items() for attr in attrs
                   if apps.get(app, {}).get(attr) != "true"]
        if (profile["applicationId"] is not True or profile["counter"]["bytesLong"] is not True
                or profile["transport"]["tcp"]["flags"] is not True
                or profile["timestamp"]["flowStartMsec"] is not True
                or profile["timestamp"]["flowEndMsec"] is not True):
            missing.append("application ID, long bytes, TCP flags, or timestamps")
    except (KeyError, TypeError) as exc:
        raise FMError("Read-back template has an unexpected schema.") from exc
    if missing:
        raise FMError("Template read-back did not confirm: " + ", ".join(missing))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="ETA-Hunter-Metadata")
    parser.add_argument("--apply", action="store_true", help="create or update the FM template")
    args = parser.parse_args()
    try:
        client = FMClient(os.environ.get("FM_URL", ""), os.environ.get("FM_USERNAME", ""),
                          os.environ.get("FM_PASSWORD", ""), os.environ.get("FM_CA_FILE"))
        catalog(client)
        current = template(client, args.name)
        base = template(client, "AnomalousTrafficTemplate") if current is None else None
        if current is None and base is None:
            raise FMError("FM's AnomalousTrafficTemplate was not found.")
        body = payload(args.name, current, base)
        verify(body)
        if not args.apply:
            print(f"Dry run: {'update' if current else 'create'} {args.name}; no FM changes made.")
            return 0
        path = f"{API}/fm/templates"
        method = "PATCH" if current else "POST"
        if current:
            path += "/" + quote(args.name, safe="")
        client.request(method, path, body)
        saved = template(client, args.name)
        if saved is None:
            raise FMError("FM accepted the write but the template was not found on read-back.")
        verify(saved)
        print(f"Template {args.name} saved and read back. It is not attached or deployed.")
        print("GeoIP and ASN are not configured in FM. Live export and V Series support remain unverified.")
        return 0
    except (FMError, KeyError, TypeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

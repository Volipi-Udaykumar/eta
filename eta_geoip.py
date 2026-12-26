"""Local DB-IP Lite lookups. No network requests are made."""

from __future__ import annotations

import ipaddress
import logging
import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Literal

import maxminddb

log = logging.getLogger("eta-hunter.geoip")
DATA_DIR = Path(__file__).resolve().parent / "data" / "geoip"
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))
MAX_DATABASE_AGE = timedelta(days=45)
GeoStatus = Literal[
    "available", "not_found", "database_unavailable", "private", "non_public", "invalid", "missing",
]
Freshness = Literal["fresh", "stale", "unavailable"]


def _normalized_address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(ip)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def address_scope(ip: str) -> str:
    address = _normalized_address(ip)
    if any(address.version == network.version and address in network for network in PRIVATE_NETWORKS):
        return "private"
    if (address.is_global and not address.is_multicast and not address.is_reserved
            and not address.is_loopback and not address.is_link_local and not address.is_unspecified):
        return "public"
    return "non_public"


@lru_cache(maxsize=2)
def _reader(path: str) -> maxminddb.Reader | None:
    try:
        return maxminddb.open_database(path)
    except (OSError, maxminddb.InvalidDatabaseError) as exc:
        log.warning("Offline GeoIP database unavailable (%s): %s", path, exc)
        return None


def _text_field(data: object, *keys: str) -> str | None:
    value = data
    for key in keys:
        if value is None:
            return None
        if not isinstance(value, dict):
            log.error("Invalid structure in offline GeoIP database")
            raise ValueError("Invalid structure in offline GeoIP database")
        value = value.get(key)
    if value is None:
        return None
    if (not isinstance(value, str) or not value.strip() or len(value) > 160
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        log.error("Invalid text value in offline GeoIP database")
        raise ValueError("Invalid text value in offline GeoIP database")
    return value


def _database_paths() -> tuple[str, str]:
    return (
        os.environ.get("ETA_GEOIP_COUNTRY_DB", str(DATA_DIR / "dbip-country-lite.mmdb")),
        os.environ.get("ETA_GEOIP_ASN_DB", str(DATA_DIR / "dbip-asn-lite.mmdb")),
    )


@lru_cache(maxsize=2)
def _database_info(path: str) -> tuple[maxminddb.Reader | None, datetime | None, Freshness]:
    reader = _reader(path)
    if reader is None:
        return None, None, "unavailable"
    try:
        epoch = reader.metadata().build_epoch
        if type(epoch) is not int or epoch <= 0:
            raise ValueError("Invalid GeoIP database build epoch")
        built_at = datetime.fromtimestamp(epoch, timezone.utc)
    except (AttributeError, OSError, OverflowError, ValueError, maxminddb.InvalidDatabaseError):
        log.exception("Offline GeoIP database metadata is unavailable")
        return None, None, "unavailable"
    age = datetime.now(timezone.utc) - built_at
    freshness: Freshness = "fresh" if timedelta(0) <= age <= MAX_DATABASE_AGE else "stale"
    return reader, built_at, freshness


def endpoint_status(ip: str | None) -> dict:
    """Classify an endpoint without opening or querying a GeoIP database."""
    result = {
        "scope": "missing" if ip is None else "invalid",
        "country": None, "asn": None, "asn_name": None,
        "country_status": "missing" if ip is None else "invalid",
        "asn_status": "missing" if ip is None else "invalid",
        "provider": None, "lookup_at": None,
        "country_database_build_date": None, "asn_database_build_date": None,
        "country_database_freshness": "unavailable",
        "asn_database_freshness": "unavailable",
    }
    if ip is None:
        return result
    try:
        normalized = str(_normalized_address(ip))
        scope = address_scope(normalized)
    except (TypeError, ValueError):
        return result
    result["scope"] = scope
    if scope != "public":
        result["country_status"] = scope
        result["asn_status"] = scope
    return result


def lookup_endpoint(ip: str | None) -> dict:
    """Return offline endpoint enrichment and explicit lookup/database status."""
    result = endpoint_status(ip)
    if ip is None or result["scope"] != "public":
        return result

    country_path, asn_path = _database_paths()
    normalized = str(_normalized_address(ip))
    result.update(_lookup_public_endpoint(normalized, country_path, asn_path))
    result["lookup_at"] = datetime.now(timezone.utc)
    return result


@lru_cache(maxsize=8192)
def _lookup_public_endpoint(ip: str, country_path: str, asn_path: str) -> dict:
    country_reader, country_built_at, country_freshness = _database_info(country_path)
    asn_reader, asn_built_at, asn_freshness = _database_info(asn_path)
    result = {
        "provider": "DB-IP Lite (offline)",
        "country_database_build_date": country_built_at,
        "asn_database_build_date": asn_built_at,
        "country_database_freshness": country_freshness,
        "asn_database_freshness": asn_freshness,
    }
    if country_reader is None:
        result["country_status"] = "database_unavailable"
    else:
        try:
            data = country_reader.get(ip)
            country = _text_field(data, "country", "names", "en")
            result["country"] = country
            result["country_status"] = "available" if country else "not_found"
        except (OSError, ValueError, maxminddb.InvalidDatabaseError):
            log.exception("Offline country lookup failed")
            result["country_status"] = "database_unavailable"
            result["country_database_freshness"] = "unavailable"
    if asn_reader is None:
        result["asn_status"] = "database_unavailable"
    else:
        try:
            data = asn_reader.get(ip)
            number = data.get("autonomous_system_number") if isinstance(data, dict) else None
            if number is not None and (type(number) is not int or not 0 <= number <= 4294967295):
                raise ValueError("Invalid ASN number in offline GeoIP database")
            result["asn"] = number
            result["asn_name"] = _text_field(data, "autonomous_system_organization")
            result["asn_status"] = "available" if number is not None or result["asn_name"] else "not_found"
        except (OSError, ValueError, maxminddb.InvalidDatabaseError):
            log.exception("Offline ASN lookup failed")
            result["asn_status"] = "database_unavailable"
            result["asn_database_freshness"] = "unavailable"
    return result


@lru_cache(maxsize=8192)
def _lookup(ip: str, country_path: str, asn_path: str) -> tuple[str | None, str | None, int | None]:
    country_reader = _reader(country_path)
    asn_reader = _reader(asn_path)
    try:
        country_data = country_reader.get(ip) if country_reader else None
        asn_data = asn_reader.get(ip) if asn_reader else None
    except (OSError, ValueError, maxminddb.InvalidDatabaseError):
        log.exception("Offline GeoIP lookup failed")
        raise
    number = asn_data.get("autonomous_system_number") if isinstance(asn_data, dict) else None
    if number is not None and (type(number) is not int or not 0 <= number <= 4294967295):
        raise ValueError("Invalid ASN number in offline GeoIP database")
    return (_text_field(country_data, "country", "names", "en"),
            _text_field(asn_data, "autonomous_system_organization"), number)


def _lookup_destination(ip: str) -> tuple[str | None, str | None, int | None]:
    address = ipaddress.ip_address(ip)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address_scope(str(address)) != "public":
        return None, None, None
    country_path = os.environ.get("ETA_GEOIP_COUNTRY_DB", str(DATA_DIR / "dbip-country-lite.mmdb"))
    asn_path = os.environ.get("ETA_GEOIP_ASN_DB", str(DATA_DIR / "dbip-asn-lite.mmdb"))
    return _lookup(str(address), country_path, asn_path)


def lookup_destination(ip: str) -> tuple[str | None, str | None]:
    country, organization, _ = _lookup_destination(ip)
    return country, organization


def lookup_asn_number(ip: str) -> int | None:
    return _lookup_destination(ip)[2]

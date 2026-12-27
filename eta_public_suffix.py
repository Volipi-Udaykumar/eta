"""Offline Public Suffix List lookups. Nothing here touches the network.

The bundled list is an unmodified copy from https://github.com/publicsuffix/list
(Mozilla Public License 2.0). ETA_HUNT_PSL_PATH selects a different local copy.
"""
from __future__ import annotations

import hashlib
import os
import unicodedata
from functools import lru_cache
from pathlib import Path


BUNDLED = Path(__file__).with_name("public_suffix_list.dat")
MAX_LIST_BYTES = 4 * 1024 * 1024
# RFC 6761 reserves .test and the list omits it; synthetic fixtures depend on it.
RESERVED = {"test"}


class SuffixListError(ValueError):
    """The configured list is missing, oversized, truncated or malformed."""


def ascii_label(label: str) -> str:
    """Compare Unicode list rules and DNS wire names in one form."""
    label = unicodedata.normalize("NFC", label.casefold())
    return label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")


class SuffixList:
    def __init__(self, data: bytes) -> None:
        self.version = "sha256:" + hashlib.sha256(data).hexdigest()[:16]
        self.icann: set[str] = set(RESERVED)
        self.private: set[str] = set()
        section, closed = None, set()
        for line in data.decode("utf-8").splitlines():
            line = line.strip()
            if line.startswith("//"):
                for name in ("ICANN", "PRIVATE"):
                    if f"===BEGIN {name} DOMAINS===" in line:
                        section = name
                    elif f"===END {name} DOMAINS===" in line:
                        section = None
                        closed.add(name)
                continue
            if not line:
                continue
            if section is None:
                raise SuffixListError("Rule outside a list section")
            rule = line.split()[0]
            mark = "!" if rule.startswith("!") else ""
            rule = mark + ".".join(ascii_label(part) for part in rule[len(mark):].split("."))
            (self.icann if section == "ICANN" else self.private).add(rule)
        if closed != {"ICANN", "PRIVATE"} or "com" not in self.icann:
            raise SuffixListError("Truncated or unrecognized Public Suffix List")
        self.all = self.icann | self.private

    @staticmethod
    def _suffix_size(parts: list[str], rules: set[str]) -> int | None:
        size = None
        for count in range(1, len(parts) + 1):
            tail = parts[-count:]
            name = ".".join(tail)
            if "!" + name in rules:
                return count - 1
            if name in rules or (count > 1 and "*." + ".".join(tail[1:]) in rules):
                size = count
        return size

    def registrable_domain(self, name: str, *, private: bool = True) -> str | None:
        """Return the registrable domain, or None when no listed rule applies."""
        parts = [ascii_label(part) for part in name.removesuffix(".").split(".")]
        if any(not part or len(part) > 63 for part in parts):
            return None
        size = self._suffix_size(parts, self.all if private else self.icann)
        return ".".join(parts[-size - 1:]) if size is not None and len(parts) > size else None


@lru_cache(maxsize=4)
def _load(path: str, modified: int, size: int) -> SuffixList:
    return SuffixList(Path(path).read_bytes())


def load_suffix_list() -> SuffixList:
    path = Path(os.environ.get("ETA_HUNT_PSL_PATH", "").strip() or BUNDLED)
    try:
        info = path.stat()
        if info.st_size > MAX_LIST_BYTES:
            raise SuffixListError("Public Suffix List is too large")
        return _load(str(path), info.st_mtime_ns, info.st_size)
    except (OSError, UnicodeError) as exc:
        raise SuffixListError("Public Suffix List is unavailable") from exc

"""Parse 'show mdns-sd cache' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._mdns_sd import MacAddress, ServiceName, cache_rows
from muninn.parsers.iosxe._multicast import CELL, counter_pair, unset
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_cache import ShowMdnsSdCacheResultWithNulls


class CacheRecord(TypedDict):
    """Local resource record attributes."""

    type: str
    ttl: NotRequired[int]
    remaining: NotRequired[int]
    vlan_id: NotRequired[str]
    interface: NotRequired[str]
    record_data: NotRequired[str]


class ShowMdnsSdCacheResult(TypedDict):
    """Local records by name and MAC address. Record data can repeat across VLANs."""

    cache: dict[ServiceName, dict[MacAddress, list[CacheRecord]]]


_HEADER = (
    "[<NAME>] [<TYPE>] [<TTL>/Remaining] [Vlan-Id/If-name] "
    "[Mac Address] [<RR Record Data>]"
)
_ROW = re.compile(rf"(.+?)\s+(\S+)\s+({CELL})\s+({CELL})\s+({MAC_ADDRESS})(?:\s+(.+))?")


def _mark_blanks(line: str) -> str:
    # Tabs separate the fields, even when the TTL or port column is empty.
    cells = line.split("\t")
    if len(cells) in {5, 6}:
        for i in (2, 3):
            if not cells[i].strip():
                cells[i] = "-"
        return "\t".join(cells)
    return line


@register(OS.CISCO_IOSXE, "show mdns-sd cache")
class ShowMdnsSdCacheParser(
    BaseParser[ShowMdnsSdCacheResult, "ShowMdnsSdCacheResultWithNulls"]
):
    """Read the local mDNS service discovery cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdCacheResult:
        """Read each advertised record and its lifetime."""
        result = ShowMdnsSdCacheResult(cache={})
        seen = set()
        output = "\n".join(_mark_blanks(line) for line in output.splitlines())
        for line in cache_rows(output, _HEADER, title="mDNS CACHE"):
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid mDNS cache record: {line}")
            name, kind, lifetime, port, mac, data = row.groups("")
            entry = CacheRecord(type=kind)
            ttl, remaining = counter_pair(lifetime, line)
            if ttl is not None:
                entry["ttl"] = ttl
            if remaining is not None:
                entry["remaining"] = remaining
            if port.isdecimal():
                entry["vlan_id"] = port
            elif not unset(port):
                entry["interface"] = canonical_interface_name(port, os=OS.CISCO_IOSXE)
            if not unset(data):
                entry["record_data"] = data
            key = (name, mac, kind, port, entry.get("record_data"))
            if key in seen:
                raise ValueError(f"Duplicate mDNS record: {line}")
            seen.add(key)
            result["cache"].setdefault(name, {}).setdefault(mac, []).append(entry)
        return result

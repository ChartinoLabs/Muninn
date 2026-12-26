"""Parse 'show ip msdp sa-cache detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import COUNT, aligned
from muninn.parsers.nxos._routing import blocks, fields, insert, lines_of, present
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, SchemaDoc, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_msdp_sa_cache_detail import (
        ShowIpMsdpSaCacheDetailResultWithNulls,
    )


RpAddress = Annotated[str, SchemaDoc("Rendezvous point address.")]


class CacheEntry(TypedDict, total=False):
    """Lifetime and peer information for a source-active entry."""

    asn: str
    uptime: str
    peer: str
    expires: str


class Cache(TypedDict):
    """Source-active cache by group, source, and RP."""

    total_entries: NotRequired[int]
    entries: dict[GroupAddress, dict[SourceAddress, dict[RpAddress, CacheEntry]]]


class ShowIpMsdpSaCacheDetailResult(TypedDict):
    """MSDP caches by VRF."""

    vrfs: dict[VrfName, Cache]


_HEADER = re.compile(rf'MSDP SA Route Cache for VRF "([^"]+)" - ({COUNT}) entries')
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
    r"((?i:not set)|\S+)\s+((?i:not set)|\S+)"
)
_DETAILS = (r"Peer: (?P<peer>\S+), Expires: (?P<expires>\S+)",)


def _cache(rows: list[str], total: str) -> Cache:
    if not rows or " ".join(rows[0].split()) != "Source Group RP ASN Uptime":
        raise ValueError(f"Expected SA cache columns: {rows[:1]}")
    cache: Cache = {"entries": {}}
    if len(rows) == 1 and total == "0":
        return cache
    starts = tuple(m.start() for m in re.finditer(r"\S+", rows[0]))
    entries = [aligned(line, starts, r"(?i:not set)|\S+") for line in rows[1:]]
    for row, details in blocks(entries, _ROW):
        entry = cast(CacheEntry, fields(details, _DETAILS))
        if present(row[4]):
            entry["asn"] = row[4]
        if present(row[5]):
            entry["uptime"] = row[5]
        rps = cache["entries"].setdefault(row[2], {}).setdefault(row[1], {})
        insert(rps, row[3], entry, row[0])
    return cache


@register(
    OS.CISCO_NXOS,
    r"show ip msdp sa-cache detail vrf (?P<vrf>[^|\s]+)",
    doc_template="show ip msdp sa-cache detail vrf <vrf>",
)
class ShowIpMsdpSaCacheDetailParser(
    BaseParser[ShowIpMsdpSaCacheDetailResult, "ShowIpMsdpSaCacheDetailResultWithNulls"]
):
    """Parse 'show ip msdp sa-cache detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMsdpSaCacheDetailResult:
        """Parse 'show ip msdp sa-cache detail' output."""
        vrfs: dict[str, Cache] = {}
        for header, rows in blocks(lines_of(output), _HEADER):
            cache = _cache(rows, header[2])
            if present(header[2]):
                cache["total_entries"] = int(header[2])
            insert(vrfs, header[1], cache, header[0])
        return {"vrfs": vrfs}

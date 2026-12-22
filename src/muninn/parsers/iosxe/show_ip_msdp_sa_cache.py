"""Parse IOS-XE show ip msdp sa-cache."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_msdp_sa_cache import (
        ShowIpMsdpSaCacheResultWithNulls,
    )

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]
SourceIp = Annotated[str, SchemaDoc("Source IPv4 address.")]


class SourceActive(TypedDict):
    """Source-active advertisement and optional reception details."""

    rp: str
    as_number: NotRequired[str]
    protocol: NotRequired[str]
    uptime: NotRequired[str]
    expires: NotRequired[str]
    peer: str
    learned_from_peer: NotRequired[str]
    rpf_peer: NotRequired[str]
    sas_received: NotRequired[int]
    encapsulated_data_received: NotRequired[int]


class ShowIpMsdpSaCacheResult(TypedDict):
    """Cache by group and source."""

    entry_count: int
    groups: dict[GroupAddress, dict[SourceIp, SourceActive]]


def _entry(line: str) -> tuple[str, str, SourceActive]:
    match = re.fullmatch(
        rf"\(({IPV4_ADDRESS}), ({IPV4_ADDRESS})\), RP ({IPV4_ADDRESS}), "
        r"(?:([^/\s,]+)/)?AS ([^,\s]+),\s*([^/,\s]+)/([^/,\s]+), "
        rf"Peer ({IPV4_ADDRESS})",
        line,
    )
    if not match:
        raise ValueError(f"Invalid MSDP advertisement: {line}")
    source, group, rp, protocol, asn, uptime, expires, peer = match.groups()
    entry = SourceActive(rp=rp, peer=peer)
    if not missing(uptime):
        entry["uptime"] = uptime
    if not missing(expires):
        entry["expires"] = expires
    if protocol and not missing(protocol):
        entry["protocol"] = protocol
    if not missing(asn):
        if not re.fullmatch(r"\d+(?:\.\d+)?", asn):
            raise ValueError(f"Invalid AS number: {line}")
        entry["as_number"] = asn
    return group, source, entry


@register(OS.CISCO_IOSXE, "show ip msdp sa-cache")
@register(OS.CISCO_IOSXE, r"show ip msdp vrf (?P<vrf>\S+) sa-cache")
class ShowIpMsdpSaCacheParser(
    BaseParser[ShowIpMsdpSaCacheResult, "ShowIpMsdpSaCacheResultWithNulls"]
):
    """Parse show ip msdp sa-cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMsdpSaCacheResult:
        """Extract show ip msdp sa-cache data."""
        count = entry = None
        groups: dict[str, dict[str, SourceActive]] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.fullmatch(r"MSDP Source-Active Cache - (\d+) entries", line):
                count = int(match[1])
            elif re.match(r"\((?:\d+\.|[^)]*\), RP )", line):
                group, source, entry = _entry(line)
                groups.setdefault(group, {})[source] = entry
            elif line.startswith("Learned from peer"):
                match = re.fullmatch(
                    rf"Learned from peer ({IPV4_ADDRESS}), RPF peer ({IPV4_ADDRESS}),",
                    line,
                )
                if not match or entry is None:
                    raise ValueError(f"Invalid peer details: {line}")
                entry.update(learned_from_peer=match[1], rpf_peer=match[2])
            elif line.startswith("SAs received:"):
                match = re.fullmatch(
                    r"SAs received: (\d+), Encapsulated data received: (\d+)", line
                )
                if not match or entry is None:
                    raise ValueError(f"Invalid SA counters: {line}")
                entry.update(
                    sas_received=int(match[1]), encapsulated_data_received=int(match[2])
                )
        if count is None or not groups:
            raise ValueError("Missing MSDP cache data")
        return {"entry_count": count, "groups": groups}

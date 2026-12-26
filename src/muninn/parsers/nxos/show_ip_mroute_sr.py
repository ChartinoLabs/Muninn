"""Parse 'show ip mroute sr' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import (
    ROUTE,
    Route,
    Source,
    Translation,
    route,
    translation,
)
from muninn.parsers.nxos._multicast import COUNT, blocks, insert, present, vrf_blocks
from muninn.parsers.nxos._routing import fields
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, Prefix, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_sr import ShowIpMrouteSrResultWithNulls


class SrRoute(Route):
    """Forwarding state and translated source and group addresses."""

    nat_mode: NotRequired[str]
    nat_route_type: NotRequired[str]
    translation_count: NotRequired[int]
    translations: NotRequired[dict[GroupAddress, dict[SourceAddress, Translation]]]


class SrTable(TypedDict):
    """SR routes by original group and source."""

    routes: dict[Prefix, dict[Source, SrRoute]]


class ShowIpMrouteSrResult(TypedDict):
    """Multicast SR routes by VRF."""

    vrfs: dict[VrfName, SrTable]


_NAT = (r"NAT Mode: (?P<nat_mode>.+)", r"NAT Route Type: (?P<nat_route_type>.+)")
_LIST = re.compile(rf"Translation list: \(count: ({COUNT})\)")


def _sr(header: re.Match[str], rows: list[str]) -> SrRoute:
    start = 0
    while start < len(rows) and rows[start].startswith("NAT "):
        start += 1
    end = next((i for i, row in enumerate(rows) if _LIST.fullmatch(row)), len(rows))
    entry = cast(
        SrRoute, {**route(header, rows[start:end]), **fields(rows[:start], _NAT)}
    )
    if end < len(rows):
        match = _LIST.fullmatch(rows[end])
        if match and present(match[1]):
            entry["translation_count"] = int(match[1])
        entry["translations"] = {}
        for row in rows[end + 1 :]:
            source, group, ports = translation(row, IPV4_ADDRESS)
            insert(entry["translations"].setdefault(group, {}), source, ports, row)
    return entry


@register(
    OS.CISCO_NXOS,
    rf"show ip mroute sr (?P<group>{IPV4_ADDRESS})",
    doc_template="show ip mroute sr <group>",
)
class ShowIpMrouteSrParser(
    BaseParser[ShowIpMrouteSrResult, "ShowIpMrouteSrResultWithNulls"]
):
    """Parse 'show ip mroute sr' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteSrResult:
        """Parse 'show ip mroute sr' output."""
        vrfs: dict[str, SrTable] = {}
        for name, rows in vrf_blocks(output, "IP Multicast Routing Table"):
            table: SrTable = {"routes": {}}
            insert(vrfs, name, table, name)
            for header, body in blocks(rows, ROUTE):
                sources = table["routes"].setdefault(header["group"], {})
                insert(sources, header["source"], _sr(header, body), header[0])
        if not vrfs:
            raise ValueError("No SR routing tables")
        return {"vrfs": vrfs}

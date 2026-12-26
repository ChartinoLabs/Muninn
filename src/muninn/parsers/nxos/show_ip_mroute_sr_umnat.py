"""Parse 'show ip mroute sr umnat' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import (
    Outgoing,
    Source,
    Translation,
    outgoing,
    translation,
)
from muninn.parsers.nxos._multicast import blocks, insert, interface, vrf_blocks
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import GroupAddress, Prefix, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_sr_umnat import (
        ShowIpMrouteSrUmnatResultWithNulls,
    )


class UmnatRoute(Outgoing):
    """Translated prefixes, forwarding interfaces, and chained translations."""

    translations: dict[Prefix, dict[Source, Translation]]
    chained_translations: NotRequired[dict[GroupAddress, dict[SourceAddress, str]]]


class UmnatTable(TypedDict):
    """UMNAT routes by original group and source."""

    routes: dict[Prefix, dict[Source, UmnatRoute]]


class ShowIpMrouteSrUmnatResult(TypedDict):
    """UMNAT translations by VRF."""

    vrfs: dict[VrfName, UmnatTable]


_PAIR = re.compile(rf"\(({IPV4_PREFIX}),\s*({IPV4_PREFIX})\)")
_CHAIN = re.compile(
    rf"SR: \(({IPV4_ADDRESS}),\s*({IPV4_ADDRESS})\) OIF: ({INTERFACE_NAME})"
)


def _umnat(rows: list[str]) -> UmnatRoute:
    if not rows or rows[0] != "Translation:":
        raise ValueError(f"Expected translation section: {rows[:1]}")
    entry: UmnatRoute = {"translations": {}}
    index = 1
    while index < len(rows) and rows[index].startswith("SR:"):
        source, group, ports = translation(rows[index], IPV4_PREFIX)
        insert(entry["translations"].setdefault(group, {}), source, ports, rows[index])
        index += 1
    if not entry["translations"]:
        raise ValueError(f"Missing translation: {rows}")
    end = (
        rows.index("Chained translations:")
        if "Chained translations:" in rows
        else len(rows)
    )
    outgoing(entry, rows[index:end])
    if end < len(rows):
        entry["chained_translations"] = {}
        for line in rows[end + 1 :]:
            if not (match := _CHAIN.fullmatch(line)):
                raise ValueError(f"Invalid chained translation: {line}")
            sources = entry["chained_translations"].setdefault(match[2], {})
            insert(sources, match[1], interface(match[3]), line)
    return entry


@register(OS.CISCO_NXOS, "show ip mroute sr umnat")
class ShowIpMrouteSrUmnatParser(
    BaseParser[ShowIpMrouteSrUmnatResult, "ShowIpMrouteSrUmnatResultWithNulls"]
):
    """Parse 'show ip mroute sr umnat' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteSrUmnatResult:
        """Parse 'show ip mroute sr umnat' output."""
        vrfs: dict[str, UmnatTable] = {}
        for name, rows in vrf_blocks(output, "IP Multicast Routing Table"):
            table: UmnatTable = {"routes": {}}
            insert(vrfs, name, table, name)
            for header, body in blocks(rows, _PAIR):
                sources = table["routes"].setdefault(header[2], {})
                insert(sources, header[1], _umnat(body), header[0])
        if not vrfs:
            raise ValueError("No UMNAT routing tables")
        return {"vrfs": vrfs}

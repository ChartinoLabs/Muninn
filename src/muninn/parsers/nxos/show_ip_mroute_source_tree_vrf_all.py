"""Parse 'show ip mroute source-tree vrf all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import ROUTE, Route, Source, route
from muninn.parsers.nxos._multicast import COUNT, blocks, insert, present, vrf_blocks
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_source_tree_vrf_all import (
        ShowIpMrouteSourceTreeVrfAllResultWithNulls,
    )


class Receiver(TypedDict):
    """Outgoing interface count for an extranet receiver."""

    oif_count: NotRequired[int]


class Extranet(TypedDict):
    """Printed totals and OIF counts per receiver VRF, group, and source."""

    vrf_count: NotRequired[int]
    oif_count: NotRequired[int]
    receivers: dict[VrfName, dict[Prefix, dict[Source, Receiver]]]


class SourceTreeRoute(Route):
    """Source tree forwarding state and optional extranet receivers."""

    extranet: NotRequired[Extranet]


class SourceTree(TypedDict):
    """Source tree entries by group and source."""

    routes: dict[Prefix, dict[Source, SourceTreeRoute]]


class ShowIpMrouteSourceTreeVrfAllResult(TypedDict):
    """Multicast source trees by VRF."""

    vrfs: dict[VrfName, SourceTree]


_LIST = re.compile(
    rf"Extranet receiver list: \(vrf count: ({COUNT}), OIF count: ({COUNT})\)"
)
_VRF = re.compile(r"Extranet receiver in vrf (\S+):")
_PAIR = re.compile(rf"\(({IPV4_PREFIX}),\s*({IPV4_PREFIX})\) OIF count: ({COUNT})")


def _extranet(header: re.Match[str], rows: list[str]) -> Extranet:
    entry: Extranet = {"receivers": {}}
    if present(header[1]):
        entry["vrf_count"] = int(header[1])
    if present(header[2]):
        entry["oif_count"] = int(header[2])
    for vrf, pairs in blocks(rows, _VRF):
        groups: dict[str, dict[str, Receiver]] = {}
        insert(entry["receivers"], vrf[1], groups, vrf[0])
        for line in pairs:
            if not (match := _PAIR.fullmatch(line)):
                raise ValueError(f"Invalid extranet receiver: {line}")
            receiver: Receiver = {}
            if present(match[3]):
                receiver["oif_count"] = int(match[3])
            insert(groups.setdefault(match[2], {}), match[1], receiver, line)
    return entry


def _tree(header: re.Match[str], rows: list[str]) -> SourceTreeRoute:
    for index, line in enumerate(rows):
        if match := _LIST.fullmatch(line):
            return {
                **route(header, rows[:index]),
                "extranet": _extranet(match, rows[index + 1 :]),
            }
    return {**route(header, rows)}


@register(
    OS.CISCO_NXOS,
    rf"show ip mroute (?P<group>{IPV4_ADDRESS}) (?P<source>{IPV4_ADDRESS}) "
    r"source-tree vrf all",
    doc_template="show ip mroute <group> <source> source-tree vrf all",
)
class ShowIpMrouteSourceTreeVrfAllParser(
    BaseParser[
        ShowIpMrouteSourceTreeVrfAllResult,
        "ShowIpMrouteSourceTreeVrfAllResultWithNulls",
    ]
):
    """Parse 'show ip mroute source-tree vrf all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteSourceTreeVrfAllResult:
        """Parse 'show ip mroute source-tree vrf all' output."""
        vrfs: dict[str, SourceTree] = {}
        for name, rows in vrf_blocks(output, "IP Multicast Routing Table"):
            table: SourceTree = {"routes": {}}
            insert(vrfs, name, table, name)
            if rows == ["Group not found"]:
                continue
            for header, body in blocks(rows, ROUTE):
                sources = table["routes"].setdefault(header["group"], {})
                insert(sources, header["source"], _tree(header, body), header[0])
        if not vrfs:
            raise ValueError("No source trees")
        return {"vrfs": vrfs}

"""Parser for 'show ip ospf segment-routing global-block' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    RouterId,
    block_areas,
    check_key,
    processes,
    reported,
    table_values,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing_global_block import (
        ShowIpOspfSegmentRoutingGlobalBlockResultWithNulls,
    )


class RouterEntry(TypedDict):
    """Global block advertised by a router."""

    local: NotRequired[bool]
    sr_capable: NotRequired[str]
    sr_algorithm: NotRequired[list[str]]
    srgb_base: NotRequired[int]
    srgb_range: NotRequired[int]
    sid_label: NotRequired[str]


class AreaEntry(TypedDict):
    """Routers in an OSPF area."""

    routers: dict[RouterId, RouterEntry]


class ProcessEntry(TypedDict):
    """Global label blocks by OSPF area."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class ShowIpOspfSegmentRoutingGlobalBlockResult(TypedDict):
    """OSPF segment routing global blocks by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_COLUMNS = "Router ID: SR Capable: SR Algorithm: SRGB Base: SRGB Range: SID/Label:"
_ROW = re.compile(rf"(\*)?({IPV4_ADDRESS})\s+")


def _routers(header: str, lines: list[str]) -> dict[str, RouterEntry]:
    positions = [
        header.index(name)
        for name in [
            "SR Capable",
            "SR Algorithm",
            "SRGB Base",
            "SRGB Range",
            "SID/Label",
        ]
    ]
    routers: dict[str, RouterEntry] = {}
    for line in lines:
        if not (match := _ROW.match(line)):
            raise ValueError(f"Invalid global block: {line}")
        local, router = match.groups()
        capable, algorithms, base, size, sid_label = table_values(
            line, match.end(), positions
        )
        check_key(routers, router, line)
        entry: RouterEntry = {}
        if local:
            entry["local"] = True
        if reported(capable):
            entry["sr_capable"] = capable
        if reported(algorithms):
            entry["sr_algorithm"] = algorithms.split(",")
        if reported(sid_label):
            entry["sid_label"] = sid_label
        try:
            if reported(base):
                entry["srgb_base"] = int(base)
            if reported(size):
                entry["srgb_range"] = int(size)
        except ValueError as exc:
            raise ValueError(f"Invalid global block: {line}") from exc
        routers[router] = entry
    return routers


@register(
    OS.CISCO_IOSXE,
    r"show ip ospf (?P<process_id>\d+) segment-routing global-block",
    doc_template="show ip ospf <process-id> segment-routing global-block",
)
@register(OS.CISCO_IOSXE, "show ip ospf segment-routing global-block")
class ShowIpOspfSegmentRoutingGlobalBlockParser(
    BaseParser[
        ShowIpOspfSegmentRoutingGlobalBlockResult,
        "ShowIpOspfSegmentRoutingGlobalBlockResultWithNulls",
    ]
):
    """Parse 'show ip ospf segment-routing global-block' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingGlobalBlockResult:
        """Parse the OSPF segment-routing global-block output."""
        return {
            "processes": {
                pid: {
                    "router_id": router,
                    "areas": {
                        area: {"routers": _routers(header, rows)}
                        for area, header, rows in block_areas(lines, "Global", _COLUMNS)
                    },
                }
                for pid, router, lines in processes(output)
            }
        }

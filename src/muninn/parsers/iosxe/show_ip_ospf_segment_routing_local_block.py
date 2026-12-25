"""Parser for 'show ip ospf segment-routing local-block' on IOS-XE."""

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
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing_local_block import (
        ShowIpOspfSegmentRoutingLocalBlockResultWithNulls,
    )


class RouterEntry(TypedDict):
    """Local block advertised by a router."""

    local: NotRequired[bool]
    sr_capable: NotRequired[str]
    srlb_base: NotRequired[int]
    srlb_range: NotRequired[int]


class AreaEntry(TypedDict):
    """Routers in an OSPF area."""

    routers: dict[RouterId, RouterEntry]


class ProcessEntry(TypedDict):
    """Local label blocks by OSPF area."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class ShowIpOspfSegmentRoutingLocalBlockResult(TypedDict):
    """OSPF segment routing local blocks by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_COLUMNS = "Router ID SR Capable SRLB Base SRLB Range"
_ROW = re.compile(rf"(\*)?({IPV4_ADDRESS})\s+")


def _routers(header: str, lines: list[str]) -> dict[str, RouterEntry]:
    positions = [
        header.index(name) for name in ["SR Capable", "SRLB Base", "SRLB Range"]
    ]
    routers: dict[str, RouterEntry] = {}
    for line in lines:
        if not (match := _ROW.match(line)):
            raise ValueError(f"Invalid local block: {line}")
        local, router = match.groups()
        capable, base, size = table_values(line, match.end(), positions)
        check_key(routers, router, line)
        entry: RouterEntry = {}
        if local:
            entry["local"] = True
        if reported(capable):
            entry["sr_capable"] = capable

        try:
            if reported(base):
                entry["srlb_base"] = int(base)
            if reported(size):
                entry["srlb_range"] = int(size)
        except ValueError as exc:
            raise ValueError(f"Invalid local block: {line}") from exc
        routers[router] = entry
    return routers


@register(
    OS.CISCO_IOSXE,
    r"show ip ospf (?P<process_id>\d+) segment-routing local-block",
    doc_template="show ip ospf <process-id> segment-routing local-block",
)
@register(OS.CISCO_IOSXE, "show ip ospf segment-routing local-block")
class ShowIpOspfSegmentRoutingLocalBlockParser(
    BaseParser[
        ShowIpOspfSegmentRoutingLocalBlockResult,
        "ShowIpOspfSegmentRoutingLocalBlockResultWithNulls",
    ]
):
    """Parse 'show ip ospf segment-routing local-block' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingLocalBlockResult:
        """Parse the OSPF segment-routing local-block output."""
        return {
            "processes": {
                pid: {
                    "router_id": router,
                    "areas": {
                        area: {"routers": _routers(header, rows)}
                        for area, header, rows in block_areas(lines, "Local", _COLUMNS)
                    },
                }
                for pid, router, lines in processes(output)
            }
        }

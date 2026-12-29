"""Parse Fortinet FortiOS 'get router info ospf status' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    COUNTER,
    insert,
    lines,
    match_row,
    read_row,
)
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_router_info_ospf_status import (
        GetRouterInfoOspfStatusResultWithNulls,
    )


class Area(TypedDict, total=False):
    """Area attributes, SPF activity and LSA statistics."""

    type: str
    interfaces: int
    interfaces_parenthesized: int
    fully_adjacent_neighbors: int
    authentication: str
    last_spf_execution: str
    spf_executions: int
    lsas: int
    checksum: str


class Process(TypedDict, total=False):
    """OSPF state, timers and database statistics."""

    router_id: str
    state: str
    conforms_to: str
    rfc1583_compatibility: str
    tos_support: str
    opaque_lsa_support: bool
    restarting_support: bool
    spf_schedule_delay_seconds: int
    spf_hold_time_seconds: int
    refresh_timer_seconds: int
    incoming_dd_neighbors: int
    incoming_dd_limit: int
    outgoing_dd_neighbors: int
    outgoing_dd_limit: int
    external_lsas: int
    external_checksum: str
    opaque_as_lsas: int
    opaque_as_checksum: str
    non_default_external_lsas: int
    external_lsa_database: str
    lsas_originated: int
    lsas_received: int
    area_count: int
    areas: dict[AreaId, Area]


class GetRouterInfoOspfStatusResult(TypedDict):
    """OSPF processes and areas by VRF."""

    vrfs: dict[VrfName, dict[OspfProcessId, Process]]


_PROCESS = {
    r"Conforms to (\S+), and RFC1583Compatibility flag is (.+)": (
        "conforms_to",
        "rfc1583_compatibility",
    ),
    r"Supports (.+ routes)": ("tos_support",),
    r"SPF schedule delay (\S+) secs, Hold time between two SPFs (\S+) secs": (
        "spf_schedule_delay_seconds",
        "spf_hold_time_seconds",
    ),
    r"Refresh timer (\S+) secs": ("refresh_timer_seconds",),
    rf"Number of incomming current DD exchange neighbors ({COUNTER})/({COUNTER})": (
        "incoming_dd_neighbors",
        "incoming_dd_limit",
    ),
    rf"Number of outgoing current DD exchange neighbors ({COUNTER})/({COUNTER})": (
        "outgoing_dd_neighbors",
        "outgoing_dd_limit",
    ),
    r"Number of external LSA (\S+)\. Checksum (\S+)": (
        "external_lsas",
        "external_checksum",
    ),
    r"Number of opaque AS LSA (\S+)\. Checksum (\S+)": (
        "opaque_as_lsas",
        "opaque_as_checksum",
    ),
    r"Number of non-default external LSA (\S+)": ("non_default_external_lsas",),
    r"External LSA database is (.+)\.": ("external_lsa_database",),
    r"Number of LSA originated (\S+)": ("lsas_originated",),
    r"Number of LSA received (\S+)": ("lsas_received",),
    r"Number of areas attached to this router: (\S+)": ("area_count",),
}
_AREA = {
    r"Number of interfaces in this area is (\S+)\((\S+)\)": (
        "interfaces",
        "interfaces_parenthesized",
    ),
    r"Number of fully adjacent neighbors in this area is (\S+)": (
        "fully_adjacent_neighbors",
    ),
    r"Area has (.+ authentication)": ("authentication",),
    r"SPF algorithm last executed (.+)": ("last_spf_execution",),
    r"SPF algorithm executed (\S+) times": ("spf_executions",),
    r"Number of LSA (\S+)\. Checksum (\S+)": ("lsas", "checksum"),
}


def _details(process: Process, rows: list[str]) -> None:
    area = None
    for row in rows:
        if heading := re.fullmatch(r"Area (\S+)(?: \((.+)\))?", row):
            area = Area()
            if populated(heading[2]):
                area["type"] = heading[2]
            insert(process.setdefault("areas", {}), heading[1], area, row)
        elif area is not None:
            if not read_row(cast(dict, area), Area, _AREA, row):
                raise ValueError(f"Unknown OSPF area field: {row}")
        elif support := re.fullmatch(
            r"(Supports|Do not support) (opaque LSA|Restarting)", row
        ):
            field = (
                "opaque_lsa_support"
                if support[2] == "opaque LSA"
                else "restarting_support"
            )
            insert(cast(dict, process), field, support[1] == "Supports", row)
        elif not read_row(cast(dict, process), Process, _PROCESS, row):
            raise ValueError(f"Unknown OSPF process field: {row}")


@register(OS.FORTINET_FORTIOS, "get router info ospf status")
class GetRouterInfoOspfStatusParser(
    BaseParser[GetRouterInfoOspfStatusResult, "GetRouterInfoOspfStatusResultWithNulls"]
):
    """Parse 'get router info ospf status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> GetRouterInfoOspfStatusResult:
        """Read OSPF processes and their areas within each VRF."""
        result = GetRouterInfoOspfStatusResult(vrfs={})
        rows = lines(output)
        while rows:
            if len(rows) < 3:
                raise ValueError(f"Incomplete OSPF process: {rows}")
            pid, router = match_row(
                r'Routing Process "ospf (\S+)" with ID (\S+)', rows[0]
            ).groups()
            state = match_row(r"Process is (.+)", rows[1])[1]
            vrf = match_row(r"Process bound to VRF (\S+)", rows[2])[1]
            process = Process(router_id=router, state=state)
            insert(result["vrfs"].setdefault(vrf, {}), pid, process, rows[0])
            end = next(
                (
                    i
                    for i in range(3, len(rows))
                    if rows[i].startswith("Routing Process ")
                ),
                len(rows),
            )
            _details(process, rows[3:end])
            rows = rows[end:]
        if not result["vrfs"]:
            raise ValueError("No OSPF process")
        return result

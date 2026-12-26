"""Parse 'show ip ospf database summary detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
    SchemaDoc,
    VrfName,
)
from muninn.tags import ParserTag

from ._ospf_database import PROCESS, Lsa, lsas
from ._routing import MISSING, blocks, insert, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database_summary_detail import (
        ShowIpOspfDatabaseSummaryDetailResultWithNulls,
    )


Tos = Annotated[str, SchemaDoc("Type of service number.")]


class TosMetric(TypedDict):
    """Metric advertised for a type of service."""

    metric: NotRequired[int]


class SummaryLsa(Lsa):
    """Summary network mask and metrics by TOS."""

    network_mask: NotRequired[str]
    tos_metrics: NotRequired[dict[Tos, TosMetric]]


class AreaEntry(TypedDict):
    """Summary Network link states for one area."""

    summary: dict[LinkStateId, dict[AdvertisingRouter, SummaryLsa]]


class ProcessEntry(TypedDict):
    """Router ID and area databases."""

    router_id: str
    areas: NotRequired[dict[AreaId, AreaEntry]]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


class ShowIpOspfDatabaseSummaryDetailResult(TypedDict):
    """Summary Network LSAs by VRF and process."""

    vrfs: dict[VrfName, VrfEntry]


_AREA = re.compile(r"Summary Network Link States \(Area (\S+)\)")
_METRIC = re.compile(rf"TOS:\s+(\d+) Metric: (\d+|{MISSING})")


def _summary(entry: dict[str, object], rows: list[str]) -> SummaryLsa:
    lsa = cast(SummaryLsa, entry)
    for line in rows:
        if mask := re.fullmatch(rf"Network Mask: (/\d+|{MISSING})", line):
            if present(mask[1]):
                insert(entry, "network_mask", mask[1], line)
        elif metric := _METRIC.fullmatch(line):
            item: TosMetric = {}
            if present(metric[2]):
                item["metric"] = int(metric[2])
            insert(lsa.setdefault("tos_metrics", {}), metric[1], item, line)
        else:
            raise ValueError(f"Invalid summary LSA row: {line}")
    return lsa


@register(
    OS.CISCO_NXOS,
    r"show ip ospf database summary detail vrf (?P<vrf>[^|\s]+)",
    doc_template="show ip ospf database summary detail vrf <vrf>",
)
class ShowIpOspfDatabaseSummaryDetailParser(
    BaseParser[
        ShowIpOspfDatabaseSummaryDetailResult,
        "ShowIpOspfDatabaseSummaryDetailResultWithNulls",
    ]
):
    """Parse 'show ip ospf database summary detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseSummaryDetailResult:
        """Parse 'show ip ospf database summary detail' output."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), PROCESS):
            router, process, vrf = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            entry: ProcessEntry = {"router_id": router}
            insert(processes, process, entry, header[0])
            if not lines:
                continue
            for area, body in blocks(lines, _AREA):
                insert(
                    entry.setdefault("areas", {}),
                    area[1],
                    {"summary": lsas(body, _summary)},
                    area[0],
                )
        return {"vrfs": vrfs}

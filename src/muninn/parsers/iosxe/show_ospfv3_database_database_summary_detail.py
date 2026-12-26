"""Parse IOS-XE show ospfv3 database database-summary detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import table_values
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    VRF_FAMILY,
    blocks,
    insert,
    parse_processes,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    AdvertisingRouter,
    OspfProcessId,
    SchemaDoc,
    VrfName,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_database_database_summary_detail import (
        ShowOspfv3DatabaseDatabaseSummaryDetailResultWithNulls,
    )


LsaType = Annotated[str, SchemaDoc("LSA type from the summary table.")]


class LsaTypeSummary(TypedDict, total=False):
    """Counters for one LSA type or the printed total."""

    count: int
    delete: int
    maxage: int


class RouterSummary(TypedDict):
    """LSA summary for one advertising router."""

    lsa_types: dict[LsaType, LsaTypeSummary]
    total: NotRequired[LsaTypeSummary]


class FamilyEntry(TypedDict):
    """Router LSA summaries for one address family."""

    router_id: str
    routers: dict[AdvertisingRouter, RouterSummary]


class VrfEntry(TypedDict):
    """Address families in one named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3DatabaseDatabaseSummaryDetailResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_ROUTER = re.compile(rf"Router ({IPV4_ADDRESS}) LSA summary")
_ROW = re.compile(rf"(.+?)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})")


def _summary(lines: list[str]) -> RouterSummary:
    if not lines or " ".join(lines[0].split()) != "LSA Type Count Delete Maxage":
        raise ValueError(f"Invalid LSA summary heading: {lines[:1]}")
    result: dict = {"lsa_types": {}}
    positions = [lines[0].index(key) for key in ("Count", "Delete", "Maxage")]
    # Values are right aligned and LSA names can extend past the Count heading.
    for line in lines[1:]:
        match = _ROW.fullmatch(line)
        if not match and (first := re.search(rf"\s+({NUMBER})(?=\s|$)", line)):
            if first.start(1) < positions[0]:
                raise ValueError(f"Invalid LSA summary row: {line}")
            counts = table_values(line, first.start(1), [pos + 6 for pos in positions])
            aligned = " ".join([line[: first.start()], *(v or "-" for v in counts)])
            match = _ROW.fullmatch(aligned)
        if not match:
            raise ValueError(f"Invalid LSA summary row: {line}")
        entry = {
            k: int(v)
            for k, v in zip(
                ("count", "delete", "maxage"), match.groups()[1:], strict=True
            )
            if reported(v)
        }
        if match[1] == "Total":
            insert(result, "total", entry, line)
        else:
            insert(result["lsa_types"], match[1], entry, line)
    return cast(RouterSummary, result)


def _parse_family(lines: list[str]) -> dict[str, object]:
    routers: dict[str, RouterSummary] = {}
    for header, body in blocks(lines, _ROUTER):
        insert(routers, header[1], _summary(body), header[0])
    return {"routers": routers}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 vrf (?P<vrf>[^\s|]+) database database-summary detail",
    doc_template="show ospfv3 vrf <vrf> database database-summary detail",
)
@register(OS.CISCO_IOSXE, "show ospfv3 database database-summary detail")
class ShowOspfv3DatabaseDatabaseSummaryDetailParser(
    BaseParser[
        ShowOspfv3DatabaseDatabaseSummaryDetailResult,
        "ShowOspfv3DatabaseDatabaseSummaryDetailResultWithNulls",
    ]
):
    """Parse show ospfv3 database database-summary detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3DatabaseDatabaseSummaryDetailResult:
        """Read the reported ospfv3 database database-summary detail data."""
        return ShowOspfv3DatabaseDatabaseSummaryDetailResult(
            processes=parse_processes(output, _parse_family, VRF_FAMILY)
        )

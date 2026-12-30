"""Parse IOS-XE show ospfv3 database nssa-external output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import VRF_FAMILY, blocks, insert, parse_processes
from muninn.parsers.iosxe._ospfv3_external import LsaTable, parse_lsas
from muninn.registry import register
from muninn.schema import AddressFamily, AreaId, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_database_nssa_external import (
        ShowOspfv3DatabaseNssaExternalResultWithNulls,
    )


class AreaEntry(TypedDict):
    """NSSA external advertisements within one area."""

    lsa_type: int
    lsas: LsaTable


class FamilyEntry(TypedDict):
    """NSSA external advertisements by area."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class VrfEntry(TypedDict):
    """Address families in a named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3DatabaseNssaExternalResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = re.compile(r"Type-(7) AS External Link States \(Area (\S+)\)")


def _parse_family(lines: list[str]) -> dict[str, dict[str, AreaEntry]]:
    areas: dict[str, AreaEntry] = {}
    for heading, body in blocks(lines, _AREA):
        area = AreaEntry(lsa_type=int(heading[1]), lsas=parse_lsas(body))
        insert(areas, heading[2], area, heading[0])
    return {"areas": areas}


@register(OS.CISCO_IOSXE, "show ospfv3 database nssa-external")
class ShowOspfv3DatabaseNssaExternalParser(
    BaseParser[
        ShowOspfv3DatabaseNssaExternalResult,
        "ShowOspfv3DatabaseNssaExternalResultWithNulls",
    ]
):
    """Parse show ospfv3 database nssa-external."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3DatabaseNssaExternalResult:
        """Read the reported ospfv3 database nssa-external data."""
        return ShowOspfv3DatabaseNssaExternalResult(
            processes=parse_processes(output, _parse_family, VRF_FAMILY)
        )

"""Parse IOS-XE show ospfv3 database external output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import VRF_FAMILY, parse_processes
from muninn.parsers.iosxe._ospfv3_external import LsaTable, parse_lsas
from muninn.registry import register
from muninn.schema import AddressFamily, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_database_external import (
        ShowOspfv3DatabaseExternalResultWithNulls,
    )


class FamilyEntry(TypedDict):
    """AS external advertisements by link state ID and advertising router."""

    router_id: str
    lsa_type: int
    lsas: LsaTable


class VrfEntry(TypedDict):
    """Address families in a named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3DatabaseExternalResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_EXTERNAL = re.compile(r"Type-(5) AS External Link States")


def _parse_family(lines: list[str]) -> dict[str, object]:
    if not (heading := _EXTERNAL.fullmatch(lines[0])):
        raise ValueError(f"Invalid external LSA heading: {lines[0]}")
    return {"lsa_type": int(heading[1]), "lsas": parse_lsas(lines[1:])}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 vrf (?P<vrf>[^\s|]+) database external",
    doc_template="show ospfv3 vrf <vrf> database external",
)
@register(OS.CISCO_IOSXE, "show ospfv3 database external")
class ShowOspfv3DatabaseExternalParser(
    BaseParser[
        ShowOspfv3DatabaseExternalResult, "ShowOspfv3DatabaseExternalResultWithNulls"
    ]
):
    """Parse show ospfv3 database external."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3DatabaseExternalResult:
        """Read the reported ospfv3 database external data."""
        return ShowOspfv3DatabaseExternalResult(
            processes=parse_processes(output, _parse_family, VRF_FAMILY)
        )

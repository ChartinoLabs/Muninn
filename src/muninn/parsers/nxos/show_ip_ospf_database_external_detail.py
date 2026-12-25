"""Parser for 'show ip ospf database external detail' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AdvertisingRouter, LinkStateId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._ospf_database import PROCESS, Lsa, lsas
from ._routing import MISSING, blocks, fields, insert, lines_of

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database_external_detail import (
        ShowIpOspfDatabaseExternalDetailResultWithNulls,
    )


class ExternalLsa(Lsa, total=False):
    """AS-external network, metric, and forwarding attributes."""

    network_mask: str
    metric_type: str
    metric_type_description: str
    tos: int
    metric: int
    forward_address: str
    tag: int


class ProcessEntry(TypedDict):
    """AS-external link states for one OSPF process."""

    router_id: str
    external: dict[LinkStateId, dict[AdvertisingRouter, ExternalLsa]]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_FIELDS = (
    rf"Network Mask: (?P<network_mask>/\d+|{MISSING})",
    r"Metric Type: (?P<metric_type>\S+) \((?P<metric_type_description>.+)\)",
    r"TOS: (?P<tos>\S+)",
    r"Metric: (?P<metric>\S+)",
    rf"Forward Address: (?P<forward_address>{IPV4_ADDRESS}|{MISSING})",
    r"External Route Tag: (?P<tag>\S+)",
)


def _external(entry: dict[str, object], lines: list[str]) -> ExternalLsa:
    entry.update(fields(lines, _FIELDS, tos=int, metric=int, tag=int))
    return cast(ExternalLsa, entry)


class ShowIpOspfDatabaseExternalDetailResult(TypedDict):
    """Schema for 'show ip ospf database external detail' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf database external detail(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf database external detail [vrf <vrf>]",
)
class ShowIpOspfDatabaseExternalDetailParser(
    BaseParser[
        ShowIpOspfDatabaseExternalDetailResult,
        "ShowIpOspfDatabaseExternalDetailResultWithNulls",
    ]
):
    """Parse 'show ip ospf database external detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseExternalDetailResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), PROCESS):
            router, process, vrf = header.groups()
            if not lines or lines[0] != "Type-5 AS External Link States":
                raise ValueError(f"Expected external LSA section: {lines[:1]}")
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            entry: ProcessEntry = {
                "router_id": router,
                "external": lsas(lines[1:], _external),
            }
            insert(processes, process, entry, header[0])
        return {"vrfs": vrfs}

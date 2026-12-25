"""Parse named IPv6 EIGRP neighbor tables on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._eigrp import AsNumber, neighbor_lines, unwrap_neighbors
from ._fields import add, blocks, cli_lines
from ._mpls import NUMBER, has_value
from ._security import table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_eigrp_address_family_ipv6_vrf_neighbors import (
        ShowEigrpAddressFamilyIpv6VrfNeighborsResultWithNulls,
    )


InstanceName = Annotated[str, SchemaDoc("EIGRP virtual router name.")]


class Neighbor(TypedDict, total=False):
    """Counters and uptime for a link-local peer."""

    handle: int
    hold_time_seconds: int
    uptime: str
    srtt_ms: int
    rto: int
    queue_count: int
    sequence_number: int


class NeighborTable(TypedDict):
    """Neighbors scoped to one AS."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, Neighbor]]


class Vrf(TypedDict):
    """Autonomous systems in a named VRF."""

    autonomous_systems: dict[AsNumber, NeighborTable]


class Instance(TypedDict):
    """Tables with and without a printed VRF name."""

    vrfs: NotRequired[dict[VrfName, Vrf]]
    autonomous_systems: NotRequired[dict[AsNumber, NeighborTable]]


_ROW = re.compile(
    rf"(\d+)\s+([\da-fA-F:]+)\s+(\S+)\s+{NUMBER}\s+(\S+)"
    rf"\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}(?:\s+{NUMBER})?"
)


def _aligned_rows(body: list[str]) -> list[str]:
    """Identify blank counters before unwrapping changes the column positions."""
    columns = ""
    for index, row in enumerate(body):
        if row.split()[:3] == ["H", "Address", "Interface"] and "Seq" in row:
            columns = row
        elif (
            columns
            and "Link-local address:" in row
            and len(row) > columns.index("Seq")
            and len(row.split()) < 10
        ):
            fields = table_fields(
                row.replace("Link-local address:", "Link-local_address:"), columns
            )
            if all(fields[:3]):
                data = " ".join(value or "-" for value in fields[2:])
                body[index] = f"{fields[0]} Link-local address: {data}"
    return body


def _neighbors(output: str, instance: Instance) -> None:
    for table, line in neighbor_lines(unwrap_neighbors(output), cast(dict, instance)):
        row = _ROW.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid EIGRP neighbor row: {line}")
        name = canonical_interface_name(row[3], os=OS.CISCO_IOSXE)
        peer = Neighbor(handle=int(row[1]))
        if has_value(row[5]):
            peer["uptime"] = row[5]
        for index, key in (
            (4, "hold_time_seconds"),
            (6, "srtt_ms"),
            (7, "rto"),
            (8, "queue_count"),
            (9, "sequence_number"),
        ):
            if row[index]:
                cast(dict, peer)[key] = int(row[index])
        add(table["neighbors"].setdefault(name, {}), row[2], peer, line)


class ShowEigrpAddressFamilyIpv6VrfNeighborsResult(TypedDict):
    """IPv6 EIGRP neighbor tables by virtual router."""

    instances: dict[InstanceName, Instance]


@register(
    OS.CISCO_IOSXE,
    r"show eigrp address-family ipv6 vrf (?P<vrf>[^\s|]+) (?P<asn>\d+(?:\.\d+)?)"
    rf" neighbors (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show eigrp address-family ipv6 vrf <vrf> <asn> neighbors <interface>",
)
class ShowEigrpAddressFamilyIpv6VrfNeighborsParser(
    BaseParser[
        ShowEigrpAddressFamilyIpv6VrfNeighborsResult,
        "ShowEigrpAddressFamilyIpv6VrfNeighborsResultWithNulls",
    ]
):
    """Read IPv6 neighbors by named EIGRP instance."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.EIGRP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEigrpAddressFamilyIpv6VrfNeighborsResult:
        """Read IPv6 neighbors by named EIGRP instance."""
        instances: dict[str, Instance] = {}
        pattern = r"\s*EIGRP-IPv6 VR\(([^)]+)\) Address-Family Neighbors for .+"
        for header, body in blocks(cli_lines(output, aligned=True), pattern):
            _neighbors(
                "\n".join([header[0], *_aligned_rows(body)]),
                instances.setdefault(header[1], Instance()),
            )
        if not instances:
            raise ValueError("Missing EIGRP instance")
        return {"instances": instances}

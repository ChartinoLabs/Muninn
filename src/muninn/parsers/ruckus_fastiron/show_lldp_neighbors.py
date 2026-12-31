"""Parse Ruckus FastIron 'show lldp neighbors' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    columns,
    insert,
    lines,
    named_rows,
    number,
    port,
    take,
    take_total,
)
from muninn.registry import register
from muninn.schema import DeviceId, LocalInterface, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_lldp_neighbors import (
        ShowLldpNeighborsResultWithNulls,
    )


class Advertisement(TypedDict):
    """Neighbor advertisement on a pair of ports."""

    hold_time: NotRequired[int]
    capabilities: NotRequired[str]


class ShowLldpNeighborsResult(TypedDict):
    """Advertisements by local port, neighbor, and remote port ID."""

    neighbors: dict[LocalInterface, dict[DeviceId, dict[PortId, Advertisement]]]
    total_entries: NotRequired[int]


def _advertisement(row: str, heading: str) -> list[str]:
    # A long ID may move the rest of the row to the right. Otherwise
    # respect the blank capability column and multiword remote port IDs.
    values = row.split()
    capability = row[heading.index("Capability") : heading.index("Port ID")]
    if (
        len(values) == 5
        and not capability.isspace()
        and (values[2].isdecimal() or not populated(values[2]))
    ):
        return values
    labels = (
        heading.replace("Device ID", "Device_ID")
        .replace("Local Intf", "Local_Intf")
        .replace("Port ID", "Port_ID")
    )
    return columns(row, labels, text=(0, 3, 4))


@register(OS.RUCKUS_FASTIRON, "show lldp neighbors")
class ShowLldpNeighborsParser(
    BaseParser[ShowLldpNeighborsResult, "ShowLldpNeighborsResultWithNulls"]
):
    """Parse 'show lldp neighbors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsResult:
        """Parse the output of 'show lldp neighbors'."""
        rows = lines(output, cls.command, aligned=True)
        take(rows, "Capability codes:")
        while rows and rows[0].lstrip().startswith("("):
            take(rows, r"\s*\(\S+\) .+")
        heading = take(
            rows, r"Device ID\s+Local Intf\s+Hold-time\s+Capability\s+Port ID"
        )
        if not rows:
            raise ValueError("Missing LLDP table")
        total = take_total(rows, "Total entries displayed")
        neighbors: dict[str, dict[str, dict[str, Advertisement]]] = {}
        width = heading[0].index("Local")
        for row in named_rows(rows, width):
            device, local, hold, capability, remote = _advertisement(row, heading[0])
            if not populated(device) or not populated(remote):
                raise ValueError(f"Missing LLDP identifier: {row}")
            entry = Advertisement()
            if populated(hold):
                entry["hold_time"] = number(hold, row)
            if populated(capability):
                entry["capabilities"] = capability
            ports = neighbors.setdefault(port(local, row), {}).setdefault(device, {})
            insert(
                ports,
                canonical_interface_name(remote, os=OS.RUCKUS_FASTIRON),
                entry,
                row,
            )
        if not neighbors and total:
            raise ValueError("Missing LLDP neighbors")
        result = ShowLldpNeighborsResult(neighbors=neighbors)
        if total is not None:
            result["total_entries"] = total
        return result

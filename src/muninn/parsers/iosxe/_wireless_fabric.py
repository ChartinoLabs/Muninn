"""Fabric VNID table printed both on its own and in the fabric summary."""

from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import aligned_row, fields, heading, table
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

NetworkName = Annotated[str, SchemaDoc("Name in the fabric VNID mapping.")]


class VnidMapping(TypedDict, total=False):
    """Virtual network identifiers and addressing."""

    l2_vnid: int
    l3_vnid: int
    ip_address: str
    subnet: str
    control_plane_name: str


_ROW = (
    rf"(\S+)\s+(?P<l2_vnid>{NUMBER})\s+(?P<l3_vnid>{NUMBER})\s+"
    rf"(?:(?P<ip_address>{IPV4_ADDRESS}|{MISSING})\s+)?"
    rf"(?P<subnet>{IPV4_ADDRESS}|{MISSING})\s+(?P<control_plane_name>\S+)"
)


def mappings(lines: Lines) -> dict[NetworkName, VnidMapping]:
    """An empty IP address column still leaves the subnet in place."""
    lines.expect("Fabric VNID Mapping:")
    columns = lines.next_line
    header = heading(lines, "Name L2-VNID L3-VNID IP Address Subnet Control plane name")
    entries: dict[str, VnidMapping] = {}
    for line in table(lines, header):
        row = aligned_row(
            _ROW,
            line,
            columns,
            "L2-VNID",
            "L3-VNID",
            "IP Address",
            "Subnet",
            "Control plane",
        )
        entry = cast(VnidMapping, fields(row, "l2_vnid", "l3_vnid"))
        add(entries, row[1], entry, line)
    return entries

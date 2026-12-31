"""Parse Huawei SmartAX display location output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    MAC,
    Location,
    MacAddress,
    OntId,
    OntPortId,
    columns,
    insert,
    lines,
    match,
    port,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_location_ont import (
        DisplayLocationOntResultWithNulls,
    )


class LocationEntry(TypedDict, total=False):
    """MAC learning and VLAN information for an ONT port."""

    mac_type: str
    port_type: str
    vlan: int


class DisplayLocationOntResult(TypedDict):
    """MAC addresses by PON port, ONT and subscriber port."""

    ports: dict[Location, dict[OntId, dict[OntPortId, dict[MacAddress, LocationEntry]]]]


_ROW = rf"({MAC})\s+(\S+)\s+({FSP})\s+(\d+)\s+(\d+)\s+(\S+)(?:\s+(\S+))?"


def _rows(output: str) -> list[str]:
    rows = lines(output)
    if rows[0] == "{ <cr>||<K> }:":
        rows = table(rows, "{ <cr>||<K> }:", "Command:")
        match(rf"display location {MAC} ont", rows[0])
        rows = table(
            rows[1:],
            "It will take several minutes, please wait or press CTRL_C to break",
            "Are you sure to query MAC address location ? (y/n)[n]:y",
        )
    return table(rows, "MAC MAC TYPE F/S/P ONT ID Port ID Port Type VLAN")


@register(
    OS.HUAWEI_SMARTAX,
    r"display location (?P<mac>[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){2}) ont",
    doc_template="display location <mac> ont",
)
class DisplayLocationOntParser(
    BaseParser[DisplayLocationOntResult, "DisplayLocationOntResultWithNulls"]
):
    """Parse display location."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayLocationOntResult:
        """Read the reported location ont data."""
        result = DisplayLocationOntResult(ports={})
        for row in _rows(output):
            found = match(_ROW, row)
            data = columns(
                row,
                [found[2], found[6], found[7] or ""],
                ("mac_type", "port_type", "vlan"),
                vlan=int,
            )
            onts = result["ports"].setdefault(port(found[3]), {})
            addresses = onts.setdefault(found[4], {}).setdefault(found[5], {})
            insert(addresses, found[1], cast(LocationEntry, data), row)
        return result

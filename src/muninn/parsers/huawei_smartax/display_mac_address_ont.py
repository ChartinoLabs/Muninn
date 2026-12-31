"""Parse Huawei SmartAX display mac-address ont output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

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
    counts,
    insert,
    lines,
    match,
    port,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_mac_address_ont import (
        DisplayMacAddressOntResultWithNulls,
    )


class MacEntry(TypedDict):
    """Subscriber port type and optional VLAN."""

    port_type: NotRequired[str]
    vlan: NotRequired[int]


class DisplayMacAddressOntResult(TypedDict):
    """MAC addresses by PON port, ONT and subscriber port."""

    ports: dict[Location, dict[OntId, dict[OntPortId, dict[MacAddress, MacEntry]]]]
    total: NotRequired[int]


_ROW = rf"({FSP})\s+(\d+)\s+(\S+)\s+(\d+)\s+({MAC})(?:\s+(\S+))?"
_NOTE = (
    "Note: When the ONT port-type is WLAN, the ONT port-ID indicates WLAN SSID index"
)


@register(
    OS.HUAWEI_SMARTAX,
    r"display mac-address ont (?P<frame>\d+) (?P<slot>\d+) (?P<port>\d+) (?P<ont>\d+)",
    doc_template="display mac-address ont <frame> <slot> <port> <ont>",
)
class DisplayMacAddressOntParser(
    BaseParser[DisplayMacAddressOntResult, "DisplayMacAddressOntResultWithNulls"]
):
    """Parse display mac-address ont."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayMacAddressOntResult:
        """Read the reported mac address ont data."""
        rows = lines(output)
        if len(rows) > 1 and rows[-1] == _NOTE:
            rows.pop()
        total = match(r"Total:\s*(\S+)", rows.pop())
        result = cast(
            DisplayMacAddressOntResult,
            dict(ports={}, **counts(total[0], total=total[1])),
        )
        for row in table(
            rows, "F/S/P ONTID ONT ONT MAC-ADDRESS VLAN", "port-type port-ID"
        ):
            found = match(_ROW, row)
            data = columns(
                row, [found[3], found[6] or ""], ("port_type", "vlan"), vlan=int
            )
            onts = result["ports"].setdefault(port(found[1]), {})
            addresses = onts.setdefault(found[2], {}).setdefault(found[4], {})
            insert(addresses, found[5], cast(MacEntry, data), row)
        return result

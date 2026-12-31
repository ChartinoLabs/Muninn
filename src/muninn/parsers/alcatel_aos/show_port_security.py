"""Parse Alcatel-Lucent AOS 'show port-security' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    PORT,
    blocks,
    cells,
    columns,
    details,
    flag_meaning,
    insert,
    lines,
    mac_legend,
    port,
    table,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_port_security import (
        ShowPortSecurityResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address on the secured port.")]


class SecureMac(TypedDict, total=False):
    """MAC security type, operation, and any legend marker."""

    type: str
    operation: str
    flag: str


class PortSecurity(TypedDict, total=False):
    """Security settings and reported MAC addresses on one port."""

    admin_state: str
    operation_mode: str
    max_mac_bridged: int
    trap_threshold: int | str
    max_mac_filtered: int
    violation: str
    violating_mac: str
    pkt_relay: str
    mac_addresses: dict[MacAddress, dict[VlanId, SecureMac]]


class ShowPortSecurityResult(TypedDict):
    """Port security by physical port."""

    ports: dict[InterfaceName, PortSecurity]


_LEGEND = re.compile(r"Legend:\s+Mac Address:.+")
_PORT = re.compile(rf"Port:\s*({PORT})")
_FIELDS = {
    "Admin-State": "admin_state",
    "Operation Mode": "operation_mode",
    "Max MAC bridged": "max_mac_bridged",
    "Trap Threshold": "trap_threshold",
    "Max MAC filtered": "max_mac_filtered",
    "Violation": "violation",
    "Violating MAC": "violating_mac",
    "Pkt-Relay": "pkt_relay",
}
_SHORT = "MAC Address VLAN TYPE"
_LONG = "MAC VLAN MAC TYPE OPERATION"
_MAC = re.compile(rf"([*&#])?({MAC_ADDRESS_COLON})")


def _addresses(
    rows: list[str], flags: dict[str, str]
) -> dict[str, dict[str, SecureMac]]:
    heading, cuts, data = table(rows, _SHORT, _LONG, allow_empty=True)
    addresses: dict[str, dict[str, SecureMac]] = {}
    keys = ("type",) if heading == _SHORT else ("type", "operation")
    for row in data:
        address, vlan, *values = columns(re.sub(r"([*&#])(\s+)", r"\2\1", row), cuts)
        match = _MAC.fullmatch(address)
        if not match or not vlan.isdecimal():
            raise ValueError(f"Invalid secure MAC: {row}")
        marker, mac = match.groups()
        entry = cast(SecureMac, cells(row, keys, values))
        if marker:
            entry["flag"] = flag_meaning(flags, marker, row)
        insert(addresses.setdefault(mac, {}), vlan, entry, row)
    return addresses


def _security(rows: list[str], flags: dict[str, str]) -> PortSecurity:
    end = next(
        (i for i, row in enumerate(rows) if row.lstrip().startswith("MAC ")), len(rows)
    )
    fields = details(
        rows[:end], _FIELDS, numbers=("max_mac_bridged", "max_mac_filtered")
    )
    threshold = fields.get("trap_threshold")
    if isinstance(threshold, str) and threshold.isdecimal():
        fields["trap_threshold"] = int(threshold)
    entry = cast(PortSecurity, fields)
    if end < len(rows):
        entry["mac_addresses"] = _addresses(rows[end:], flags)
    if not entry:
        raise ValueError(f"Missing port security details: {rows}")
    return entry


@register(OS.ALCATEL_AOS, "show port-security")
class ShowPortSecurityParser(
    BaseParser[ShowPortSecurityResult, "ShowPortSecurityResultWithNulls"]
):
    """Parse 'show port-security'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityResult:
        """Parse the output of 'show port-security'."""
        result = ShowPortSecurityResult(ports={})
        for legend, section in blocks(
            lines(output, cls.command, aligned=True), _LEGEND
        ):
            flags, rows = mac_legend([legend[0], *section])
            for header, data in blocks(rows, _PORT):
                name = port(header[1], header[0])
                insert(result["ports"], name, _security(data, flags), header[0])
        return result

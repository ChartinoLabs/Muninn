"""Parse NX-OS 'show ip dhcp snooping binding' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS_COLON,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import table_cells
from ._tables import insert, number_or_word, present, raw_lines, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_dhcp_snooping_binding import (
        ShowIpDhcpSnoopingBindingResultWithNulls,
    )


BridgeDomain = Annotated[str, SchemaDoc("Bridge domain ID.")]
MacAddress = Annotated[str, SchemaDoc("Client MAC address.")]
IpAddress = Annotated[str, SchemaDoc("Bound IPv4 address.")]


class Binding(TypedDict, total=False):
    """DHCP snooping lease and attachment information."""

    lease_seconds: int | str
    type: str
    interface: str
    peer_id: str
    anchor: str
    freeze: str


class ShowIpDhcpSnoopingBindingResult(TypedDict):
    """Bindings by bridge domain, MAC address, and IP address."""

    bindings: dict[BridgeDomain, dict[MacAddress, dict[IpAddress, Binding]]]


_HEADER = "MacAddress IpAddress Lease(Sec) Type BD Interface"
_ROW = (
    rf"({MAC_ADDRESS_COLON}) ({IPV4_ADDRESS}) (\S+) (\S+) (\d+) "
    rf"({INTERFACE_NAME}|--?|(?i:N/A|unknown|none))(?:\(peer-id:(\S+)\))?"
)


def _binding_rows(rows: list[str], positions: tuple[int, ...]) -> Iterator[str]:
    # A peer ID belongs to the interface cell even though it contains a space.
    data = (row.strip() for row in rows if not re.fullmatch(r"[- ]+", row))
    pattern = rf"{MAC_ADDRESS_COLON}(?: +\S+){{{len(positions) - 1}}}"
    for row in wrapped(data, pattern):
        if not re.match(rf"{MAC_ADDRESS_COLON} ", row):
            raise ValueError(f"Invalid DHCP binding: {row}")
        cells = table_cells(row, positions)
        yield " ".join(cell or "-" for cell in cells)


def _binding(match: re.Match[str]) -> Binding:
    entry = Binding()
    if present(match[3]):
        entry["lease_seconds"] = number_or_word(match[3])
    if present(match[4]):
        entry["type"] = match[4]
    if present(match[6]):
        entry["interface"] = canonical_interface_name(match[6], os=OS.CISCO_NXOS)
    if present(match[7]):
        entry["peer_id"] = match[7]
    if present(match["anchor"]):
        entry["anchor"] = match["anchor"]
    if present(match["freeze"]):
        entry["freeze"] = match["freeze"]
    return entry


@register(
    OS.CISCO_NXOS,
    rf"show ip dhcp snooping binding(?: interface (?P<interface>{INTERFACE_ARGUMENT}))?"
    r"(?: vlan (?P<vlan>\d+))? (?P<binding_type>dynamic|static)(?: evpn)?",
    doc_template="show ip dhcp snooping binding [interface <interface>] [vlan <vlan>] "
    "<binding-type> [evpn]",
)
class ShowIpDhcpSnoopingBindingParser(
    BaseParser[
        ShowIpDhcpSnoopingBindingResult, "ShowIpDhcpSnoopingBindingResultWithNulls"
    ]
):
    """Parse show ip dhcp snooping binding on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SECURITY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingBindingResult:
        """Parse the CLI output."""
        rows = raw_lines(re.sub(r"\(peer-id:\s+", "(peer-id:", output))
        heading = rows.pop(0).strip() if rows else ""
        header = " ".join(heading.split())
        if header not in {_HEADER, _HEADER + " anchor Freeze"}:
            raise ValueError(f"Invalid DHCP binding heading: {header}")
        pattern = re.compile(_ROW + r"(?: (?P<anchor>\S+) (?P<freeze>\S+))?")
        result = ShowIpDhcpSnoopingBindingResult(bindings={})
        positions = tuple(m.start() for m in re.finditer(r"\S+", heading))
        for line in _binding_rows(rows, positions):
            match = pattern.fullmatch(line)
            if not match or bool(match["anchor"]) != header.endswith("Freeze"):
                raise ValueError(f"Invalid DHCP binding: {line}")
            clients = result["bindings"].setdefault(match[5], {})
            insert(clients.setdefault(match[1], {}), match[2], _binding(match))
        if not result["bindings"]:
            raise ValueError("No DHCP bindings")
        return result

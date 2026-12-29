"""Parse Fortinet FortiOS 'execute dhcp lease-list' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import insert, lines, match_row
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_dhcp_lease_list import (
        ExecuteDhcpLeaseListResultWithNulls,
    )

IpAddress = Annotated[str, SchemaDoc("Leased IP address.")]


class Lease(TypedDict):
    """DHCP client and lease details."""

    mac_address: str
    hostname: NotRequired[str]
    vci: NotRequired[str]
    ssid: NotRequired[str]
    ap: NotRequired[str]
    expiry: NotRequired[str]


class ExecuteDhcpLeaseListResult(TypedDict):
    """Leases by interface and IP address."""

    interfaces: dict[InterfaceName, dict[IpAddress, Lease]]


_HEADER = r"IP\s+MAC-Address\s+Hostname\s+VCI\s+(?:SSID\s+AP\s+)?Expiry"


def _lease(header: str, row: str) -> tuple[str, Lease]:
    columns = list(re.finditer(r"\S+", header))
    prefix = match_row(rf"({IPV4_ADDRESS})\s+({MAC_ADDRESS_COLON})(?:\s+.*)?", row)
    address, mac = prefix.groups()
    lease = Lease(mac_address=mac)
    start = prefix.start(2) + columns[2].start() - columns[1].start()
    expiry_start = start + columns[-1].start() - columns[2].start()
    if row[prefix.end(2) : start].strip():
        raise ValueError(f"Invalid DHCP columns: {row}")
    # If the expiry still lines up, adjacent full columns may have no gap.
    aligned = re.fullmatch(r"\S+\s+\S+\s+\d+\s+\d+:\d+:\d+\s+\d+", row[expiry_start:])
    for column, following in zip(columns[2:-1], columns[3:], strict=True):
        end = start + following.start() - column.start()
        # A long VCI pushes the wireless fields and expiry to the right.
        while (
            not aligned
            and end < len(row)
            and not row[end - 1].isspace()
            and not row[end].isspace()
        ):
            end += 1
        value = row[start:end].strip()
        if populated(value):
            cast(dict, lease)[column[0].lower()] = value
        start = end
    expiry = row[start:].strip()
    if populated(expiry):
        lease["expiry"] = expiry
    return address, lease


@register(OS.FORTINET_FORTIOS, "execute dhcp lease-list")
class ExecuteDhcpLeaseListParser(
    BaseParser[ExecuteDhcpLeaseListResult, "ExecuteDhcpLeaseListResultWithNulls"]
):
    """Parse 'execute dhcp lease-list'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ExecuteDhcpLeaseListResult:
        """Read leases under each interface heading."""
        rows = lines(output)
        interfaces: dict[str, dict[str, Lease]] = {}
        i = 0
        while i < len(rows):
            if (
                i + 1 >= len(rows)
                or not re.fullmatch(r"\S+", rows[i])
                or not re.fullmatch(_HEADER, rows[i + 1])
            ):
                raise ValueError(f"Invalid DHCP heading: {rows[i : i + 2]}")
            leases: dict[str, Lease] = {}
            insert(interfaces, rows[i], leases, rows[i])
            header = rows[i + 1]
            i += 2
            while i < len(rows) and re.match(rf"{IPV4_ADDRESS}\s", rows[i]):
                address, lease = _lease(header, rows[i])
                insert(leases, address, lease, rows[i])
                i += 1
            if not leases:
                raise ValueError(f"Missing leases after {header}: {rows[i : i + 1]}")
        if not interfaces:
            raise ValueError("Missing DHCP interfaces")
        return {"interfaces": interfaces}

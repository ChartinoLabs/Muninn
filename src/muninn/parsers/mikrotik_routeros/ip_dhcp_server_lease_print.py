"""Parse 'ip dhcp-server lease print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier
from ._print_table import address_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_dhcp_server_lease_print import (
        IpDhcpServerLeasePrintResultWithNulls,
    )


LeaseAddress = Annotated[str, SchemaDoc("Leased IPv4 address.")]
ClientMac = Annotated[
    str, SchemaDoc("MAC address of a client without a lease address.")
]


class Lease(TypedDict):
    """Lease configuration, client identity, and active binding."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    mac_address: NotRequired[str]
    client_id: NotRequired[str]
    host_name: NotRequired[str]
    server: NotRequired[str]
    rate_limit: NotRequired[str]
    address_lists: NotRequired[list[str]]
    dhcp_option: NotRequired[str]
    status: str
    expires_after: NotRequired[str]
    last_seen: NotRequired[str]
    age: NotRequired[str]
    active_address: NotRequired[str]
    active_mac_address: NotRequired[str]
    active_client_id: NotRequired[str]
    active_server: NotRequired[str]
    src_mac_address: NotRequired[str]
    class_id: NotRequired[str]


class IpDhcpServerLeasePrintResult(TypedDict):
    """DHCP leases keyed by address or by MAC for unassigned leases."""

    leases: NotRequired[dict[LeaseAddress, Lease]]
    unassigned: NotRequired[dict[ClientMac, Lease]]


@register(OS.MIKROTIK_ROUTEROS, "ip dhcp-server lease print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip dhcp-server lease print terse")
@register(OS.MIKROTIK_ROUTEROS, "ip dhcp-server lease print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip dhcp-server lease print")
class IpDhcpServerLeasePrintParser(
    BaseParser[IpDhcpServerLeasePrintResult, "IpDhcpServerLeasePrintResultWithNulls"]
):
    """Read DHCP leases keyed by address or by MAC for unassigned leases."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> IpDhcpServerLeasePrintResult:
        """Parse 'ip dhcp-server lease print' output."""
        result = IpDhcpServerLeasePrintResult()
        heading = "# ADDRESS MAC-ADDRESS HOST-NAME SERVER"
        rows = address_rows(
            output,
            heading + " RATE-LIMIT STATUS LAST-SEEN",
            heading + " STATUS LAST-SEEN",
        )
        for line, fields in rows:
            address = fields.pop("address", None)
            if populated(address):
                if not IPV4_ADDRESS_RE.fullmatch(address):
                    raise ValueError(f"Invalid lease address: {line}")
                key = address
                leases = result.setdefault("leases", {})
            else:
                key = identifier(fields, "mac-address", line)
                if not MAC_ADDRESS_COLON_RE.fullmatch(key):
                    raise ValueError(f"Invalid client MAC: {line}")
                leases = result.setdefault("unassigned", {})
            add(leases, key, entry(Lease, fields, line), line)
        if not result:
            raise ValueError("No leases found")
        return result

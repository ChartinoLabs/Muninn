"""Parse 'ip firewall address-list print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import entry, identifier, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_firewall_address_list_print_terse import (
        IpFirewallAddressListPrintTerseResultWithNulls,
    )


ListName = Annotated[str, SchemaDoc("Firewall address list name.")]
ListAddress = Annotated[str, SchemaDoc("Host address or prefix in the list.")]


class Membership(TypedDict):
    """One occurrence of a host or prefix in an address list."""

    flags: NotRequired[list[str]]
    creation_time: NotRequired[str]
    timeout: NotRequired[str]
    dynamic: NotRequired[bool]


class IpFirewallAddressListPrintTerseResult(TypedDict):
    """Firewall address lists grouped by list name and address."""

    address_lists: dict[ListName, dict[ListAddress, list[Membership]]]


@register(OS.MIKROTIK_ROUTEROS, "ip firewall address-list print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip firewall address-list print terse")
class IpFirewallAddressListPrintTerseParser(
    BaseParser[
        IpFirewallAddressListPrintTerseResult,
        "IpFirewallAddressListPrintTerseResultWithNulls",
    ]
):
    """Read firewall address lists grouped by list name and address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> IpFirewallAddressListPrintTerseResult:
        """Parse 'ip firewall address-list print terse' output."""
        lists: dict[str, dict[str, list[Membership]]] = {}
        for line, fields in print_rows(output):
            name = identifier(fields, "list", line)
            address = identifier(fields, "address", line)
            # A disabled entry and a dynamic entry can share both identifiers.
            members = lists.setdefault(name, {}).setdefault(address, [])
            member = entry(Membership, fields, line)
            if not fields or member in members:
                raise ValueError(
                    f"Missing or duplicate address list membership: {line}"
                )
            members.append(member)
        if not lists:
            raise ValueError("No address lists found")
        return {"address_lists": lists}

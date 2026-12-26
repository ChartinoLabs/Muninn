"""Parse IOS-XE show nat64 mappings static addresses output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._nat64 import IPV6_ADDRESS
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_mappings_static_addresses import (
        ShowNat64MappingsStaticAddressesResultWithNulls,
    )


MappingAddress = Annotated[str, SchemaDoc("Static NAT64 IPv4 or IPv6 address.")]
Direction = Annotated[str, SchemaDoc("NAT64 mapping direction.")]


class Mapping(TypedDict):
    """Reference count for a mapping direction."""

    ref_count: NotRequired[int]


class ShowNat64MappingsStaticAddressesResult(TypedDict):
    """Static mappings by address and direction."""

    addresses: dict[MappingAddress, dict[Direction, Mapping]]


@register(
    OS.CISCO_IOSXE,
    r"show nat64 mappings static addresses "
    rf"(?P<address>{IPV4_ADDRESS}|{IPV6_ADDRESS})",
    doc_template="show nat64 mappings static addresses <address>",
)
@register(OS.CISCO_IOSXE, "show nat64 mappings static addresses")
class ShowNat64MappingsStaticAddressesParser(
    BaseParser[
        ShowNat64MappingsStaticAddressesResult,
        "ShowNat64MappingsStaticAddressesResultWithNulls",
    ]
):
    """Read static NAT64 mappings and reference counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64MappingsStaticAddressesResult:
        """Parse show nat64 mappings static addresses output."""
        lines = Lines("\n".join(cli_lines(output)))
        lines.expect("Address")
        lines.expect(r"Direction\s+Ref-Count")
        result = ShowNat64MappingsStaticAddressesResult(addresses={})
        while lines.rows:
            address = lines.expect(r"\S+")[0]
            ip_address(address)
            row = lines.expect(rf"(\S+)\s+{NUMBER}")
            entry = Mapping()
            if row[2]:
                entry["ref_count"] = int(row[2])
            add(
                result["addresses"].setdefault(address, {}),
                row[1],
                entry,
                row[0],
            )
        if not result["addresses"]:
            raise ValueError("Missing static NAT64 mappings")
        return result

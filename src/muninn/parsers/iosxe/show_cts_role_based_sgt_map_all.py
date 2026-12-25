"""Parse IOS-XE show cts role-based sgt-map output for all bindings or one IP."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_role_based_sgt_map_all import (
        ShowCtsRoleBasedSgtMapAllResultWithNulls,
    )


BindingAddress = Annotated[
    str, SchemaDoc("IP address or prefix in the active binding table.")
]
BindingSource = Annotated[
    str, SchemaDoc("Binding source or 'active' for the family total.")
]


class Binding(TypedDict):
    """Active security group binding."""

    sgt: int
    source: str


class Family(TypedDict):
    """Active bindings and reported counts for one IP family."""

    bindings: dict[BindingAddress, Binding]
    summary: NotRequired[dict[BindingSource, int]]


class ShowCtsRoleBasedSgtMapAllResult(TypedDict):
    """Role-based SGT mappings by IP family."""

    families: dict[AddressFamily, Family]


def read_binding_summary(lines: Lines) -> dict[BindingSource, int]:
    """Read the per-family totals also printed in show cts."""
    lines.expect("=+")
    return lines.counts(r"Total number of (.+?)\s+bindings = ")


def _family(lines: Lines, version: str) -> Family:
    lines.expect(r"IP Address\s+SGT\s+Source")
    lines.expect("=+")
    family = Family(bindings={})
    address = IPV4_ADDRESS if version == "IPv4" else r"[\da-fA-F]*:[\da-fA-F:]+"
    while row := lines.take(rf"({address}(?:/\d+)?)\s+(\d+)\s+(.+)"):
        if row[1] in family["bindings"]:
            raise ValueError(f"Duplicate SGT binding: {row[0]}")
        family["bindings"][row[1]] = Binding(sgt=int(row[2]), source=row[3])
    if lines.take("IP-SGT Active Bindings Summary"):
        family["summary"] = read_binding_summary(lines)
    return family


@register(
    OS.CISCO_IOSXE,
    rf"show cts role-based sgt-map vrf (?P<vrf>[^\s|]+) (?P<ip>{IP_ADDRESS})",
    doc_template="show cts role-based sgt-map vrf <vrf> <ip>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show cts role-based sgt-map (?P<ip>{IP_ADDRESS})",
    doc_template="show cts role-based sgt-map <ip>",
)
@register(OS.CISCO_IOSXE, r"show cts role-based sgt-map vrf (?P<vrf>\S+) all")
@register(OS.CISCO_IOSXE, "show cts role-based sgt-map all")
class ShowCtsRoleBasedSgtMapAllParser(
    BaseParser[
        ShowCtsRoleBasedSgtMapAllResult, "ShowCtsRoleBasedSgtMapAllResultWithNulls"
    ]
):
    """Parse all bindings or a lookup by IP address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsRoleBasedSgtMapAllResult:
        """Read the CLI output."""
        lines = Lines.cts(
            output,
            rf"show cts role-based sgt-map(?: vrf [^\s|]+)? (?:all|{IP_ADDRESS})",
        )
        result = ShowCtsRoleBasedSgtMapAllResult(families={})
        while header := lines.take(r"Active (IPv[46])-SGT Bindings Information"):
            if header[1] in result["families"]:
                raise ValueError(f"Duplicate family: {header[0]}")
            result["families"][header[1]] = _family(lines, header[1])
        lines.finish()
        if not result["families"]:
            raise ValueError("Missing SGT binding tables")
        return result

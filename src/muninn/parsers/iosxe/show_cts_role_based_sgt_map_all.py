"""Parse IOS-XE show cts role-based sgt-map all output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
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
        lines.expect("=+")
        summary: dict[str, int] = {}
        while count := lines.take(r"Total number of (.+?)\s+bindings = (\d+)"):
            if count[1] in summary:
                raise ValueError(f"Duplicate binding total: {count[0]}")
            summary[count[1]] = int(count[2])
        family["summary"] = summary
    return family


@register(OS.CISCO_IOSXE, r"show cts role-based sgt-map vrf (?P<vrf>\S+) all")
@register(OS.CISCO_IOSXE, "show cts role-based sgt-map all")
class ShowCtsRoleBasedSgtMapAllParser(
    BaseParser[
        ShowCtsRoleBasedSgtMapAllResult, "ShowCtsRoleBasedSgtMapAllResultWithNulls"
    ]
):
    """Parse show cts role-based sgt-map all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsRoleBasedSgtMapAllResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.take("show cts role-based sgt-map all")
        result = ShowCtsRoleBasedSgtMapAllResult(families={})
        while header := lines.take(r"Active (IPv[46])-SGT Bindings Information"):
            if header[1] in result["families"]:
                raise ValueError(f"Duplicate family: {header[0]}")
            result["families"][header[1]] = _family(lines, header[1])
        lines.finish()
        if not result["families"]:
            raise ValueError("Missing SGT binding tables")
        return result

"""Parse IOS-XE FED NAT interfaces."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_access import fed_lines
from ._fed_route_nat import nat_rows, total
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_nat_interfaces import (
        ShowFedNatInterfacesResultWithNulls,
    )


class Interface(TypedDict):
    """NAT identifier and domain."""

    interface_id: NotRequired[str]
    domain: NotRequired[str]


class ShowFedNatInterfacesResult(TypedDict):
    """NAT assignments by interface name."""

    interfaces: dict[InterfaceName, Interface]
    number_of_interfaces: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat interfaces",
    doc_template="show platform software fed switch <switch> nat interfaces",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) nat interfaces",
    doc_template="show platform software fed <mode> nat interfaces",
)
class ShowFedNatInterfacesParser(
    BaseParser[ShowFedNatInterfacesResult, "ShowFedNatInterfacesResultWithNulls"]
):
    """Parse FED NAT interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNatInterfacesResult:
        """Read NAT interfaces."""
        lines = fed_lines(output)
        result = ShowFedNatInterfacesResult(interfaces={})
        for row in nat_rows(
            lines,
            "Interface Name | Interface ID | Domain |",
            "name interface_id domain",
        ):
            name = canonical_interface_name(row.key("name", r"\S+"), os=OS.CISCO_IOSXE)
            add(result["interfaces"], name, row.entry(Interface), row.line)
        count = total(lines, "Interfaces", populated=bool(result["interfaces"]))
        if count is not None:
            result["number_of_interfaces"] = count
        lines.finish()
        return result

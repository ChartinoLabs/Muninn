"""Parse IOS-XE FED interface manager tables."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, cli_lines, is_placeholder, sparse_row
from muninn.parsers.iosxe._lisp_reports import table_lines
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_interfaces import (
        ShowPlatformSoftwareFedIfmInterfacesResultWithNulls,
    )


class Interface(TypedDict):
    """IFM identifier and state."""

    if_id: NotRequired[str]
    state: NotRequired[str]


class ShowPlatformSoftwareFedIfmInterfacesResult(TypedDict):
    """FED interface manager entries by interface."""

    interfaces: dict[InterfaceName, Interface]


_ROW = re.compile(rf"(\S+)\s+(0x[\da-fA-F]+|{PLACEHOLDER})(?:\s+(.+))?")


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interfaces tunnel",
    doc_template="show platform software fed switch <switch> ifm interfaces tunnel",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interfaces tunnel",
    doc_template="show platform software fed <mode> ifm interfaces tunnel",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interfaces vlan",
    doc_template="show platform software fed switch <switch> ifm interfaces vlan",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interfaces vlan",
    doc_template="show platform software fed <mode> ifm interfaces vlan",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interfaces svi",
    doc_template="show platform software fed switch <switch> ifm interfaces svi",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interfaces svi",
    doc_template="show platform software fed <mode> ifm interfaces svi",
)
@register(
    OS.CISCO_IOSXE, "show platform software fed switch active ifm interfaces lisp"
)
@register(OS.CISCO_IOSXE, "show platform software fed active ifm interfaces lisp")
@register(
    OS.CISCO_IOSXE, "show platform software fed switch active ifm interfaces sw-subif"
)
@register(OS.CISCO_IOSXE, "show platform software fed active ifm interfaces sw-subif")
@register(
    OS.CISCO_IOSXE,
    "show platform software fed switch active ifm interfaces virtualportgroup",
)
@register(
    OS.CISCO_IOSXE, "show platform software fed active ifm interfaces virtualportgroup"
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<mode>[^\s|]+) ifm interfaces ethernet",
    doc_template="show platform software fed switch <mode> ifm interfaces ethernet",
)
@register(OS.CISCO_IOSXE, "show platform software fed active ifm interfaces ethernet")
class ShowPlatformSoftwareFedIfmInterfacesParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmInterfacesResult,
        "ShowPlatformSoftwareFedIfmInterfacesResultWithNulls",
    ]
):
    """Parse FED interface manager tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmInterfacesResult:
        """Read interface IDs in their printed hexadecimal representation."""
        rows = cli_lines(output)
        if (
            len(rows) < 3
            or rows[0].split() != ["Interface", "IF_ID", "State"]
            or not SEPARATOR_DASH_RE.fullmatch(rows[1])
        ):
            raise ValueError(f"Missing IFM interface table: {rows[:2]}")
        if len(rows) > 3 and SEPARATOR_DASH_RE.fullmatch(rows[-1]):
            rows.pop()
        interfaces: dict[str, Interface] = {}
        width = rows[0].index("IF_ID")
        gaps = (width - 1, rows[0].index("State") - 1)
        data = (re.sub(rf"^(\S{{{width}}})(?=0x)", r"\1 ", row) for row in rows[2:])
        for line in table_lines(data, width):
            match = _ROW.fullmatch(line) or _ROW.fullmatch(sparse_row(line, gaps))
            if not match:
                raise ValueError(f"Invalid IFM interface: {line}")
            entry = Interface()
            if not is_placeholder(match[2]):
                entry["if_id"] = match[2]
            if match[3] and not is_placeholder(match[3]):
                entry["state"] = match[3]
            add(
                interfaces,
                canonical_interface_name(match[1], os=OS.CISCO_IOSXE),
                entry,
                line,
            )
        return {"interfaces": interfaces}

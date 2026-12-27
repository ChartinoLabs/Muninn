"""Parse IOS-XE FED VLAN mappings."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, sparse_row
from ._security import PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_vmap_all import (
        ShowFedVmapAllResultWithNulls,
    )


class Mapping(TypedDict):
    """VLAN translation on one interface."""

    if_id: str
    type: NotRequired[str]
    cvlans: NotRequired[list[str]]


class ShowFedVmapAllResult(TypedDict):
    """VLAN mappings by interface and service VLAN."""

    interfaces: dict[InterfaceName, dict[VlanId, Mapping]]


def _mapping_row(lines: Lines, header: str) -> re.Match[str]:
    width = header.index("Type")
    line = lines.rows.popleft()
    start = rf"(\d+)\s+({INTERFACE_NAME})"
    if re.fullmatch(start, line) and lines.rows:
        line += " " + lines.rows.popleft()
    elif (
        len(line.split()) == 4
        and re.fullmatch(start, line[:width])
        and line[width : width + 1].strip()
    ):
        line = line[:width] + " " + line[width:]
    else:
        gaps = (width - 1, header.index("SVLAN") - 1, header.index("Translated") - 1)
        line = sparse_row(line, gaps)
    match = re.fullmatch(
        start + rf"\s+(\S+)\s+(\d+)(?:\s+(?:(\d+(?:\s+\d+)*)|{PLACEHOLDER}))?", line
    )
    if not match:
        raise ValueError(f"Invalid VLAN mapping: {line}")
    return match


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vmap all",
    doc_template="show platform software fed switch <switch> vmap all",
)
class ShowFedVmapAllParser(
    BaseParser[ShowFedVmapAllResult, "ShowFedVmapAllResultWithNulls"]
):
    """Parse FED VLAN mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedVmapAllResult:
        """Read FED VLAN mappings."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("-+")
        lines.expect("Displaying fed VLAN mapping port data")
        lines.expect("-+")
        header = lines.expect(
            r"If-id\s+Interface\s+Type\s+SVLAN\s+Translated VLANs \(CVLANs\)"
        )
        lines.expect(r"-+(?:\s+-+){4}")
        interfaces: dict[str, dict[str, Mapping]] = {}
        while lines.rows:
            row = _mapping_row(lines, header[0])
            name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            entry = Mapping(if_id=row[1])
            if has_value(row[3]):
                entry["type"] = row[3]
            if row[5]:
                entry["cvlans"] = row[5].split()
            add(interfaces.setdefault(name, {}), row[4], entry, row[0])
        if not interfaces:
            raise ValueError("Missing VLAN mapping rows")
        return {"interfaces": interfaces}

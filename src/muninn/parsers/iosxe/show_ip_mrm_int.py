"""Parse IOS-XE show ip mrm int."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._multicast import CELL, aligned_row, table_rows, unset
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mrm_int import ShowIpMrmIntResultWithNulls


class Interface(TypedDict, total=False):
    """MRM interface address, mode, and status."""

    address: str
    mode: str
    status: str


class ShowIpMrmIntResult(TypedDict):
    """MRM status by interface."""

    interfaces: dict[InterfaceName, Interface]


def _row(line: str, heading: str) -> tuple[str, str, str, str]:
    offsets = [0, *(heading.index(label) for label in ("Address", "Mode", "Status"))]
    name, *rest = re.findall(CELL, line)
    row = line
    if len(name) > offsets[1] and re.fullmatch(INTERFACE_NAME, name):
        # A wrapped or overlong name pushes the address past its normal offset.
        if len(rest) == 2:
            row += " -"
    elif (
        len(rest) < 3
        or line[offsets[1] : offsets[2]].isspace()
        or line[offsets[2] : offsets[3]].isspace()
    ):
        try:
            prefix = aligned_row(line[: offsets[3]], offsets[:3])
        except ValueError as exc:
            raise ValueError(f"Invalid MRM interface: {line}") from exc
        row = prefix + " " + (line[offsets[3] :].strip() or "-")
    match = re.fullmatch(rf"({INTERFACE_NAME})\s+({CELL})\s+({CELL})\s+(.+)", row)
    if not match:
        raise ValueError(f"Invalid MRM interface: {line}")
    return match[1], match[2], match[3], match[4]


@register(OS.CISCO_IOSXE, "show ip mrm int")
class ShowIpMrmIntParser(BaseParser[ShowIpMrmIntResult, "ShowIpMrmIntResultWithNulls"]):
    """Parse show ip mrm int."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMrmIntResult:
        """Read the MRM interface table."""
        interfaces: dict[str, Interface] = {}
        # Only a line containing the interface alone can introduce a continuation.
        output = re.sub(
            rf"(?m)^([ \t]*{INTERFACE_NAME})[ \t]*\r?\n[ \t]+", r"\1 ", output
        )
        lines = cli_lines(output)
        for line in table_rows(lines, "Interface Address Mode Status"):
            name, address, mode, status = _row(line, lines[0])
            entry = Interface()
            if not unset(address):
                entry["address"] = address
            if not unset(mode):
                entry["mode"] = mode
            if not unset(status):
                entry["status"] = status
            add(
                interfaces,
                canonical_interface_name(name, os=OS.CISCO_IOSXE),
                entry,
                line,
            )
        return {"interfaces": interfaces}

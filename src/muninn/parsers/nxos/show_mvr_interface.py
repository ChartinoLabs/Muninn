"""Parse 'show mvr interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos._fields import (
    add_field,
    interface_name,
    table_cells,
    table_lines,
)
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_mvr_interface import ShowMvrInterfaceResultWithNulls


class MvrInterface(TypedDict, total=False):
    """Port VLAN, role, status, and MVR VLAN ranges."""

    vlan: int
    type: str
    status: str
    mvr_vlan: str


class ShowMvrInterfaceResult(TypedDict):
    """MVR settings by interface."""

    interfaces: dict[InterfaceName, MvrInterface]


_LEGEND = {
    "Status INVALID indicates one of the following misconfiguration:",
    "a) Interface is not a switchport.",
    "b) MVR receiver is not in access mode.",
    "c) MVR source is in fex-fabric mode.",
}


def _split_port(line: str, end: int) -> str:
    # A full-width port may touch the numeric VLAN column.
    port, *rest = line.split()
    if (
        len(rest) < 4
        and port[end:].isdecimal()
        and INTERFACE_NAME_RE.fullmatch(port[:end])
        and rest
        and not rest[0].isdecimal()
    ):
        return line[:end] + " " + line[end:]
    return line


def _aligned_row(line: str, starts: tuple[int, ...]) -> tuple[str, MvrInterface]:
    line = _split_port(line, starts[1])
    # Split touching fields from right to left to retain heading offsets.
    if len(line.split()) < len(starts):
        for end, pattern in ((starts[4], r"\S\d"), (starts[3], r"\S\S")):
            if re.match(pattern, line[end - 1 :]):
                line = line[:end] + " " + line[end:]
    name, *values = table_cells(line, starts)
    entry: dict[str, object] = {}
    for key, value in zip(MvrInterface.__annotations__, values, strict=True):
        add_field(entry, MvrInterface, key, value, line)
    return interface_name(name, line), cast(MvrInterface, entry)


@register(OS.CISCO_NXOS, "show mvr interface")
class ShowMvrInterfaceParser(
    BaseParser[ShowMvrInterfaceResult, "ShowMvrInterfaceResultWithNulls"]
):
    """Parse 'show mvr interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.VLAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMvrInterfaceResult:
        """Parse 'show mvr interface' output."""
        rows = list(table_lines(output, "show mvr interface"))
        if not rows or " ".join(rows[0].split()) != "Port VLAN Type Status MVR-VLAN":
            raise ValueError(f"Expected MVR interface columns: {rows[:1]}")
        starts = tuple(m.start() for m in re.finditer(r"\S+", rows[0]))
        interfaces: dict[str, MvrInterface] = {}
        for line in rows[1:]:
            if line in _LEGEND or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            name, entry = _aligned_row(line, starts)
            insert(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("Missing MVR interfaces")
        return {"interfaces": interfaces}

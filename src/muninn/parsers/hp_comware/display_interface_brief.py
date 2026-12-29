"""Parse HP Comware 'display interface brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.hp_comware._comware_fields import (
    blocks,
    cells,
    columns,
    insert,
    lines,
    port,
)
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_interface_brief import (
        DisplayInterfaceBriefResultWithNulls,
    )


class InterfaceBrief(TypedDict):
    """Link and mode-specific columns from either table."""

    mode: str
    link: NotRequired[str]
    protocol: NotRequired[str]
    primary_ip: NotRequired[str]
    speed: NotRequired[str]
    duplex: NotRequired[str]
    link_type: NotRequired[str]
    pvid: NotRequired[int]
    description: NotRequired[str]


class DisplayInterfaceBriefResult(TypedDict):
    """Interface status by long interface name."""

    interfaces: dict[InterfaceName, InterfaceBrief]


_SECTION = re.compile(
    r"(?:The brief information of interface\(s\) under|"
    r"Brief information on interfaces in) (\S+) mode:"
)
_LEGEND = re.compile(r"(?:Link|Protocol|Speed or Duplex|Speed|Duplex|Type): .+")
_TABLES = {
    "Interface Link Protocol Main IP Description": ("link", "protocol", "primary_ip"),
    "Interface Link Protocol Primary IP Description": (
        "link",
        "protocol",
        "primary_ip",
    ),
    "Interface Link Speed Duplex Type PVID Description": (
        "link",
        "speed",
        "duplex",
        "link_type",
        "pvid",
    ),
}


def _columns(rows: list[str]) -> tuple[tuple[str, ...], list[int]]:
    while rows and _LEGEND.fullmatch(rows[0]):
        rows.pop(0)
    if len(rows) < 2:
        raise ValueError(f"Missing interface table: {rows}")
    header = rows.pop(0)
    keys = _TABLES.get(" ".join(header.split()))
    if not keys:
        raise ValueError(f"Invalid interface heading: {header}")
    starts = [m.start() for m in re.finditer(r"(?:Primary|Main) IP|\S+", header)]
    return keys, starts


def _values(row: str, starts: list[int]) -> list[str]:
    values = columns(row, starts)
    # Some releases put the description immediately after the IP address.
    # Long names and state words can also extend past their heading.
    name = row.split(maxsplit=1)[0]
    if any(" " in value for value in values[:-1]) or (
        name != values[0] and INTERFACE_NAME_RE.fullmatch(name)
    ):
        values = row.split(maxsplit=len(starts) - 1)
    if len(values) < len(starts) - 1 or not any(values[1:-1]):
        raise ValueError(f"Invalid interface: {row}")
    return values


@register(OS.HP_COMWARE, "display interface brief")
class DisplayInterfaceBriefParser(
    BaseParser[DisplayInterfaceBriefResult, "DisplayInterfaceBriefResultWithNulls"]
):
    """Parse 'display interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayInterfaceBriefResult:
        """Parse the output of 'display interface brief'."""
        interfaces: dict[str, InterfaceBrief] = {}
        for header, rows in blocks(lines(output, aligned=True), _SECTION):
            keys, starts = _columns(rows)
            for row in unwrap_names(rows):
                name, *values = _values(row, starts)
                entry = InterfaceBrief(mode=header[1])
                cast(dict, entry).update(
                    cells(row, keys, values[: len(keys)], numbers=("pvid",))
                )
                if len(values) > len(keys) and populated(values[-1]):
                    entry["description"] = values[-1]
                insert(interfaces, port(name, row), entry, row)
        return {"interfaces": interfaces}

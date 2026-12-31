"""Parse Ruckus FastIron 'show interfaces brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    columns,
    fields,
    flag,
    insert,
    lines,
    port,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_interfaces_brief import (
        ShowInterfacesBriefResultWithNulls,
    )


class InterfaceBrief(TypedDict, total=False):
    """Link attributes, MAC address, and optional port name."""

    mac: Required[str]
    link: str
    state: str
    duplex: str
    speed: str
    trunk: int
    tag: bool
    pvid: int
    priority: int
    name: str


class ShowInterfacesBriefResult(TypedDict):
    """Link state and settings by port."""

    interfaces: dict[InterfaceName, InterfaceBrief]


_HEADER = "Port Link State Dupl Speed Trunk Tag Pvid Pri MAC Name"
_ROW = r"(\S+)\s+" * 9 + rf"({MAC_ADDRESS})(?:\s+(.+))?"


@register(OS.RUCKUS_FASTIRON, "show interfaces brief")
class ShowInterfacesBriefParser(
    BaseParser[ShowInterfacesBriefResult, "ShowInterfacesBriefResultWithNulls"]
):
    """Parse 'show interfaces brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesBriefResult:
        """Parse the output of 'show interfaces brief'."""
        rows = lines(output, cls.command)
        if " ".join(rows[0].split()) != _HEADER:
            raise ValueError(f"Invalid interface heading: {rows[0]}")
        interfaces: dict[str, InterfaceBrief] = {}
        heading = rows[0]
        for row in rows[1:]:
            if " ".join(row.split()) == _HEADER:
                heading = row
                continue
            name, link, state, duplex, speed, trunk, tag, pvid, pri, mac, label = (
                match.groups()
                if (match := re.fullmatch(_ROW, row))
                else columns(row, heading, text=(10,))
            )
            if not re.fullmatch(MAC_ADDRESS, mac):
                raise ValueError(f"Invalid MAC address: {row}")
            entry = cast(
                InterfaceBrief,
                fields(
                    row,
                    "link state duplex speed trunk pvid priority name",
                    (link, state, duplex, speed, trunk, pvid, pri, label),
                    numbers=("trunk", "pvid", "priority"),
                ),
            )
            if populated(tag):
                entry["tag"] = flag(tag, row)
            entry["mac"] = mac
            insert(interfaces, port(name, row), entry, row)
        if not interfaces:
            raise ValueError("Missing interface rows")
        return {"interfaces": interfaces}

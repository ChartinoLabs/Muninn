"""Parse IOS-XR FIA L2 forwarding entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc, VlanId
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._fia_diagshell import nodes

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controller_fia_diagshell_l2_show_location import (  # noqa: E501
        ShowControllerFiaDiagshellL2ShowLocationResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("Layer 2 MAC address.")]


class L2Entry(TypedDict):
    """Forwarding destination and optional trunk and static flag."""

    gport: NotRequired[str]
    trunk: NotRequired[int]
    static: NotRequired[bool]
    encap_id: NotRequired[str]


ShowControllerFiaDiagshellL2ShowLocationResult = dict[
    NodeLocation, dict[VlanId, dict[MacAddress, L2Entry]]
]


def _entry(row: re.Match[str]) -> L2Entry:
    entry = L2Entry()
    for key, value in (("gport", row[3]), ("encap_id", row[6])):
        if not placeholder(value):
            if not re.fullmatch(r"0x[\da-fA-F]+", value):
                raise ValueError(row[0])
            if key == "gport":
                entry["gport"] = value
            else:
                entry["encap_id"] = value
    if row[4] and not placeholder(row[4]):
        if not row[4].isdecimal():
            raise ValueError(row[0])
        entry["trunk"] = int(row[4])
    if row[5]:
        entry["static"] = True
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show controller fia diagshell (?P<unit>[^\s|]+) 'l2 show'"
    r" location (?P<location>[^\s|]+)",
    doc_template="show controller fia diagshell <unit> 'l2 show' location <location>",
)
class ShowControllerFiaDiagshellL2ShowLocationParser(
    BaseParser[
        ShowControllerFiaDiagshellL2ShowLocationResult,
        "ShowControllerFiaDiagshellL2ShowLocationResultWithNulls",
    ]
):
    """Parse IOS-XR FIA L2 forwarding entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowControllerFiaDiagshellL2ShowLocationResult:
        """Read L2 forwarding entries by node."""
        lines = Lines(without_prompt(output))
        result: ShowControllerFiaDiagshellL2ShowLocationResult = {}
        for node in nodes(lines):
            vlans = result[node] = {}
            while lines.line and not lines.line.startswith("Node ID:"):
                row = lines.require(
                    rf"mac=({MAC_ADDRESS_COLON})\s+vlan=(\d+)\s+GPORT=(\S+)"
                    r"(?:\s+Trunk=(\S+))?(?:\s+(Static))?\s+encap_id=(\S+)"
                )
                macs = vlans.setdefault(row[2], {})
                check_new(macs, row[1], row[0])
                macs[row[1]] = _entry(row)
            if not vlans:
                raise ValueError(f"Missing L2 entries for {node}")
        return result

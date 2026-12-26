"""IOS-XR HSRP BFD sessions by interface, destination, and group."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, interface_cells, placeholder, wrapped_row
from ._igp_lines import NUMBER, Lines
from ._mpls import IP_ADDRESS
from .show_hsrp import GroupNumber

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_hsrp_bfd import ResultWithNulls


class Session(TypedDict, total=False):
    """BFD state and timer columns."""

    state: str
    interval: int
    multiplier: int


class Result(TypedDict):
    """BFD and HSRP interfaces can differ."""

    interfaces: dict[
        InterfaceName,
        dict[NeighborAddress, dict[InterfaceName, dict[GroupNumber, Session]]],
    ]


def _row(lines: Lines) -> re.Match[str]:
    row = wrapped_row(lines, INTERFACE_NAME, 17)
    pattern = rf"(\S+)\s+({IP_ADDRESS})\s+(\S+)\s+{NUMBER}\s+{NUMBER}\s+(\S+)\s+(\d+)"
    if m := re.fullmatch(pattern, row):
        return m
    for cells in interface_cells(row, 17, 33, 42, 47, 52, 69):
        for i in (2, 3, 4):
            cells[i] = cells[i] or "-"
        if m := re.fullmatch(pattern, " ".join(cells)):
            return m
    raise ValueError(row)


@register(OS.CISCO_IOSXR, "show hsrp bfd")
class ShowHsrpBfdParser(BaseParser[Result, "ResultWithNulls"]):
    """Read HSRP BFD sessions by interface, destination, and group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP, ParserTag.BFD})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        lines.require(
            r"BFD Interface\s+Destination IP\s+State\s+Intv Mult HSRP Interface\s+Grp"
        )
        lines.require(r"[- ]+")
        result = Result(interfaces={})
        while lines.line:
            m = _row(lines)
            bfd = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            hsrp = canonical_interface_name(m[6], os=OS.CISCO_IOSXR)
            groups = (
                result["interfaces"]
                .setdefault(bfd, {})
                .setdefault(m[2], {})
                .setdefault(hsrp, {})
            )
            check_new(groups, m[7], m[0])
            session: Session = {}
            if not placeholder(m[3]):
                session["state"] = m[3]
            if m[4].isdigit():
                session["interval"] = int(m[4])
            if m[5].isdigit():
                session["multiplier"] = int(m[5])
            groups[m[7]] = session
        if not result["interfaces"]:
            raise ValueError("Missing BFD sessions")
        return result

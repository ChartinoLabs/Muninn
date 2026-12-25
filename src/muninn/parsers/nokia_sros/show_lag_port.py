"""Parser for 'show lag port' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import (
    add_entry,
    reported,
    table_columns,
    table_lines,
)
from muninn.parsers.nokia_sros.show_lag import LagId
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_lag_port import ShowLagPortResultWithNulls


class LagPortEntry(TypedDict):
    """State and selection details for one LAG member."""

    admin_state: str
    act_stdby: str
    oper_state: str
    primary: NotRequired[str]
    sub_group: NotRequired[str]
    forced: NotRequired[str]
    priority: NotRequired[int]


class LagEntry(TypedDict):
    """LAG name, LACP status code, and member ports."""

    name: NotRequired[str]
    lacp_status: str
    ports: dict[InterfaceName, LagPortEntry]


ShowLagPortResult = dict[LagId, LagEntry]

_LAG = re.compile(r"(\d+)\((\S+)\)\s+")

# The Name header accompanies a wider Port-id column.
_BASIC = (7, 22, 28, 37, 43, 51, 66, 73)
_NAMED = (7, 23, 29, 38, 44, 52, 66, 73)


def _add_port(lag: LagEntry, line: str, named: bool, start: int = 0) -> None:
    port, admin, role, oper, primary, group, forced, priority = table_columns(
        line, _NAMED if named else _BASIC, start, gap=4
    )
    if "/" not in port or not all((admin, role, oper)):
        raise ValueError(f"Invalid LAG port row: {line}")
    entry = LagPortEntry(admin_state=admin, act_stdby=role, oper_state=oper)
    if reported(primary):
        entry["primary"] = primary
    if reported(group):
        entry["sub_group"] = group
    if reported(forced):
        entry["forced"] = forced
    if reported(priority):
        if not priority.isdecimal():
            raise ValueError(f"Invalid priority in LAG port row: {line}")
        entry["priority"] = int(priority)
    name = canonical_interface_name(port, os=OS.NOKIA_SROS)
    add_entry(lag["ports"], name, entry, line)


@register(OS.NOKIA_SROS, "show lag port")
class ShowLagPortParser(BaseParser[ShowLagPortResult, "ShowLagPortResultWithNulls"]):
    """Parse LACP status and member ports by LAG ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLagPortResult:
        """Parse 'show lag port' output."""
        lines = table_lines(
            output,
            "Lag Port States",
            "LACP Status: e - Enabled, d - Disabled",
            "Lag-id Port-id Adm Act/ Opr Primary Sub-group Forced Prio",
            "Id Port-id Adm Act/ Opr Primary Sub-group Forced Prio",
            "Stdby",
        )
        lags: ShowLagPortResult = {}
        lag = None
        named = False
        for line in lines:
            if line == "Name" and not named and not lags:
                named = True
                continue
            if line[0].isspace() and lag is not None:
                _add_port(lag, line, named)
                continue
            name = line if named else None
            if named:
                line = next(lines, "")
            match = _LAG.match(line)
            if not match:
                raise ValueError(f"Invalid LAG row for {name!r}: {line}")
            lag = LagEntry(lacp_status=match[2], ports={})
            if name and reported(name):
                lag["name"] = canonical_interface_name(name, os=OS.NOKIA_SROS)
            add_entry(lags, match[1], lag, line)
            _add_port(lag, line, named, match.end())
        if not lags:
            raise ValueError("No LAG ports found")
        return lags

"""Parse IOS-XR FIA egress calendars."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import Lines, without_prompt
from ._fia_diagshell import FiaPort, nodes, port_rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_fia_diagshell_diag_egr_calendars_location import (  # noqa: E501
        ShowControllersFiaDiagshellDiagEgrCalendarsLocationResultWithNulls,
    )


class PortCalendar(TypedDict, total=False):
    """High and low calendars, interfaces, and rates for one port."""

    priority: str
    high_calendar: int
    low_calendar: int
    egq_if: int
    e2e_if: int
    egq_port_rate: int
    egq_if_rate: int
    e2e_port_rate: int
    e2e_if_rate: int


ShowControllersFiaDiagshellDiagEgrCalendarsLocationResult = dict[
    NodeLocation, dict[FiaPort, PortCalendar]
]

_HEADER = (
    "Port|Priority|HighCalendar|LowCalendar|EGQIF|E2EIF|EGQPortRate|"
    "EGQIFRate|E2EPortRate|E2EIFRate"
)
_COLUMNS = (
    "priority",
    "high_calendar",
    "low_calendar",
    "egq_if",
    "e2e_if",
    "egq_port_rate",
    "egq_if_rate",
    "e2e_port_rate",
    "e2e_if_rate",
)


@register(
    OS.CISCO_IOSXR,
    r'show controllers fia diagshell (?P<unit>[^\s|]+) "diag egr_calendars"'
    r" location (?P<location>[^\s|]+)",
    doc_template='show controllers fia diagshell <unit> "diag egr_calendars" '
    "location <location>",
)
class ShowControllersFiaDiagshellDiagEgrCalendarsLocationParser(
    BaseParser[
        ShowControllersFiaDiagshellDiagEgrCalendarsLocationResult,
        "ShowControllersFiaDiagshellDiagEgrCalendarsLocationResultWithNulls",
    ]
):
    """Parse IOS-XR FIA egress calendars."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowControllersFiaDiagshellDiagEgrCalendarsLocationResult:
        """Read egress calendars by node."""
        lines = Lines(without_prompt(output))
        return {
            node: cast(dict[str, PortCalendar], port_rows(lines, _HEADER, _COLUMNS))
            for node in nodes(lines)
        }

"""Parse IOS-XE frame preemption status by interface."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fields import CELL, cli_lines, is_placeholder
from ._switching import interface_key
from ._switching_ports import port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_preemption_summary import (
        ShowPreemptionSummaryResultWithNulls,
    )


class Preemption(TypedDict):
    """Preemption capability, configuration, and operational state."""

    supported: NotRequired[bool | str]
    configured: NotRequired[bool | str]
    operational: NotRequired[bool | str]


class ShowPreemptionSummaryResult(TypedDict):
    """Preemption flags by interface."""

    interfaces: dict[InterfaceName, Preemption]


_HEADING = (
    "Interface",
    "Preemption Supported",
    "Premption Configured",
    "Preemption Operational",
)
_ROW = re.compile(rf"({INTERFACE_NAME})\s+({CELL})\s+({CELL})\s+({CELL})")


def _flags(row: re.Match[str]) -> Preemption:
    flags = {}
    for key, value in zip(
        ("supported", "configured", "operational"), row.groups()[1:], strict=True
    ):
        if not is_placeholder(value):
            flags[key] = {"yes": True, "no": False}.get(value.lower(), value)
    return cast(Preemption, flags)


@register(OS.CISCO_IOSXE, "show preemption summary")
class ShowPreemptionSummaryParser(
    BaseParser[ShowPreemptionSummaryResult, "ShowPreemptionSummaryResultWithNulls"]
):
    """Parse frame preemption status by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPreemptionSummaryResult:
        """Omit unreported flags on ports without preemption support."""
        interfaces: dict[str, Preemption] = {}
        lines = cli_lines(output, aligned=True)
        if lines and SEPARATOR_DASH_RE.fullmatch(lines[0].strip()):
            lines.pop(0)
        for row in port_rows(lines, _HEADING, _ROW):
            name = interface_key(row, interfaces)
            interfaces[name] = _flags(row)
        if not interfaces:
            raise ValueError("No preemption rows")
        return ShowPreemptionSummaryResult(interfaces=interfaces)

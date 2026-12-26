"""Parse IOS-XE show performance-measurement responder counters interface output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._performance_measurement_responder import Counters, counters
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_responder_counters import (
        ShowPerformanceMeasurementResponderCountersResultWithNulls,
    )


class ShowPerformanceMeasurementResponderCountersResult(TypedDict):
    """Responder packet counters per interface."""

    interfaces: dict[InterfaceName, Counters]


@register(
    OS.CISCO_IOSXE,
    r"show performance-measurement responder counters interfaces name "
    rf"(?P<name>{INTERFACE_ARGUMENT})",
    doc_template=(
        "show performance-measurement responder counters interfaces name <name>"
    ),
)
@register(OS.CISCO_IOSXE, "show performance-measurement responder counters interface")
class ShowPerformanceMeasurementResponderCountersParser(
    BaseParser[
        ShowPerformanceMeasurementResponderCountersResult,
        "ShowPerformanceMeasurementResponderCountersResultWithNulls",
    ]
):
    """Parse show performance-measurement responder counters interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementResponderCountersResult:
        """Read responder counters per interface."""
        interfaces: dict[str, Counters] = {}
        for header, body in blocks(cli_lines(output), r"Interface Name:\s*(\S+)"):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, cast(Counters, counters(body)), header[0])
        if not interfaces:
            raise ValueError("Missing interface counters")
        return ShowPerformanceMeasurementResponderCountersResult(interfaces=interfaces)

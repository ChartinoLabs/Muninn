"""Parse IOS-XE show performance-measurement responder interfaces output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_field, reported
from muninn.parsers.iosxe._performance_measurement_responder import rate
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_responder_interfaces import (
        ShowPerformanceMeasurementResponderInterfacesResultWithNulls,
    )


class ResponderInterface(TypedDict, total=False):
    """Local addresses, rates, and loss color timers."""

    interface_handle: str
    local_ipv4_address: str
    local_ipv6_address: str
    current_rate_pps: int
    rate_high_water_mark_pps: int
    cleanup_time_remaining_seconds: int | str
    loss_color_type: str
    loss_color_inact_remain_seconds: int | str


class ShowPerformanceMeasurementResponderInterfacesResult(TypedDict):
    """Responder status per interface."""

    interfaces: dict[InterfaceName, ResponderInterface]


_LABELS = {
    "Interface Handle": "interface_handle",
    "Local IPV4 Address": "local_ipv4_address",
    "Local IPV6 Address": "local_ipv6_address",
    "Loss color type": "loss_color_type",
    "Cleanup time remaining": "cleanup_time_remaining_seconds",
    "Loss color inact remain": "loss_color_inact_remain_seconds",
}


def _interface(lines: list[str]) -> ResponderInterface:
    entry: dict = {}
    for line in lines:
        if not rate(entry, line):
            labeled_field(entry, line, _LABELS, set())
    for key in ("cleanup_time_remaining_seconds", "loss_color_inact_remain_seconds"):
        if key in entry:
            value = entry.pop(key).removesuffix(" sec")
            if reported(value):
                entry[key] = int(value) if value.isdecimal() else value
    return cast(ResponderInterface, entry)


@register(
    OS.CISCO_IOSXE,
    r"show performance-measurement responder interfaces name "
    rf"(?P<name>{INTERFACE_ARGUMENT})",
    doc_template="show performance-measurement responder interfaces name <name>",
)
@register(OS.CISCO_IOSXE, "show performance-measurement responder interfaces")
class ShowPerformanceMeasurementResponderInterfacesParser(
    BaseParser[
        ShowPerformanceMeasurementResponderInterfacesResult,
        "ShowPerformanceMeasurementResponderInterfacesResultWithNulls",
    ]
):
    """Parse show performance-measurement responder interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementResponderInterfacesResult:
        """Read the reported performance-measurement responder interfaces data."""
        interfaces: dict[str, ResponderInterface] = {}
        for header, body in blocks(cli_lines(output), r"Interface Name:\s*(\S+)"):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, _interface(body), header[0])
        if not interfaces:
            raise ValueError("Missing responder interfaces")
        return ShowPerformanceMeasurementResponderInterfacesResult(
            interfaces=interfaces
        )

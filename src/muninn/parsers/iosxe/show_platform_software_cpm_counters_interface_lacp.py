"""Parse IOS-XE CPM LACP interface counters."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._platform_cpm import (
    InterfaceCounters,
    counter_lines,
    counters,
    interface,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_counters_interface_lacp import (
        ShowPlatformSoftwareCpmCountersInterfaceLacpResultWithNulls,
    )


class ShowPlatformSoftwareCpmCountersInterfaceLacpResult(TypedDict):
    """LACP packet counts by interface."""

    interfaces: dict[InterfaceName, InterfaceCounters]


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>active|standby|\d+) "
    r"bp active counters interface lacp",
    doc_template="show platform software cpm switch <switch> bp active "
    "counters interface lacp",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 counters interface lacp",
    doc_template="show platform software cpm switch <switch> b0 "
    "counters interface lacp",
)
class ShowPlatformSoftwareCpmCountersInterfaceLacpParser(
    BaseParser[
        ShowPlatformSoftwareCpmCountersInterfaceLacpResult,
        "ShowPlatformSoftwareCpmCountersInterfaceLacpResultWithNulls",
    ]
):
    """Read CPM LACP interface counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmCountersInterfaceLacpResult:
        """Parse CPM LACP interface counters."""
        lines = counter_lines(output, "lacp")
        interfaces: dict[str, InterfaceCounters] = {}
        while lines.rows:
            row = lines.expect(rf"({INTERFACE_NAME})")
            add(interfaces, interface(row), counters(lines), row[0])
        return ShowPlatformSoftwareCpmCountersInterfaceLacpResult(interfaces=interfaces)

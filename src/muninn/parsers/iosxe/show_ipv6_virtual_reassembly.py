"""Parse IOS-XE show ipv6 virtual-reassembly output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import MISSING, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_virtual_reassembly import (
        ShowIpv6VirtualReassemblyResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Reassembly direction.")]


class Reassembly(TypedDict):
    """Reassembly status, features, configuration, and counters."""

    status: str
    features: NotRequired[list[str]]
    max_reassemblies: NotRequired[int]
    max_fragments: NotRequired[int]
    timeout_seconds: NotRequired[int]
    drop_fragments: NotRequired[str]
    current_reassembly_count: NotRequired[int]
    current_fragment_count: NotRequired[int]
    total_reassembly_count: NotRequired[int]
    total_reassembly_timeout_count: NotRequired[int]


class ShowIpv6VirtualReassemblyResult(TypedDict):
    """IPv6 fragment reassembly by interface and direction."""

    interfaces: dict[InterfaceName, dict[Direction, Reassembly]]


_CONFIG = (
    (r"configured concurrent reassemblies \(max-reassemblies\)", "max_reassemblies"),
    (r"configured fragments per reassembly \(max-fragments\)", "max_fragments"),
    (r"configured reassembly timeout \(timeout\)", "timeout_seconds"),
)
_COUNTERS = (
    ("current reassembly count", "current_reassembly_count"),
    ("current fragment count", "current_fragment_count"),
    ("total reassembly count", "total_reassembly_count"),
    ("total reassembly timeout count", "total_reassembly_timeout_count"),
)


def _settings(lines: Lines, entry: Reassembly) -> None:
    for label, key in _CONFIG:
        unit = " seconds" if key == "timeout_seconds" else ""
        if row := lines.take(rf"IPv6 {label}:\s*(?:(\d+){unit}|{MISSING}(?:{unit})?)"):
            if row[1]:
                cast(dict[str, int], entry)[key] = int(row[1])
    if drop := lines.value(r"IPv6 configured drop fragments:\s*(.+)"):
        entry["drop_fragments"] = drop
    for label, key in _COUNTERS:
        if (count := lines.number(rf"IPv6 {label}:\s*(.+)")) is not None:
            cast(dict[str, int], entry)[key] = count


@register(OS.CISCO_IOSXE, "show ipv6 virtual-reassembly features")
@register(OS.CISCO_IOSXE, "show ipv6 virtual-reassembly")
class ShowIpv6VirtualReassemblyParser(
    BaseParser[
        ShowIpv6VirtualReassemblyResult, "ShowIpv6VirtualReassemblyResultWithNulls"
    ]
):
    """Parse show ipv6 virtual-reassembly."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6VirtualReassemblyResult:
        """Read the CLI output."""
        lines = report_lines(output, r"show ipv6 virtual-reassembly(?: features)?")
        lines.take(r"All enabled IPv6 interfaces\.\.\.")
        result = ShowIpv6VirtualReassemblyResult(interfaces={})
        while lines.next_line:
            name = lines.expect(rf"({INTERFACE_NAME}):")[1]
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            row = lines.expect(
                r"(?i)IPv6 Virtual Fragment Reassembly \(IPV6 ?VFR\) "
                r"(?:Current Status )?is (\S+) \[(\S+)\]"
            )
            entry = Reassembly(status=row[1])
            add(result["interfaces"].setdefault(interface, {}), row[2], entry, row[0])
            if feature := lines.value(
                r"Features to use if IPV6 VFR is Enabled:\s*(.*)"
            ):
                entry["features"] = [feature]
            _settings(lines, entry)
        if not result["interfaces"]:
            raise ValueError("Missing reassembly status")
        return result

"""Parse IOS-XR show vlan interface."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_vlan_interface import ResultWithNulls


class Interface(TypedDict):
    """Tagging and line protocol of a VLAN interface."""

    encapsulation: NotRequired[str]
    outer_vlan: NotRequired[int]
    second_vlan: NotRequired[int]
    service: NotRequired[str]
    mtu: NotRequired[int]
    line_protocol_state: NotRequired[str]


class Result(TypedDict):
    """VLAN configuration keyed by interface."""

    interfaces: dict[InterfaceName, Interface]


def _row(lines: Lines, header: str) -> tuple[str, Interface]:
    row = lines.require(rf"({INTERFACE_NAME})(?:\s+(.+))?")
    start = header.index("Encapsulation")
    if row[2]:
        data = (
            row[0][start:]
            if row.start(2) >= header.index("Outer") and len(row[1]) < start
            else row[2]
        )
    else:
        data = lines.require(r".+")[0]
    # Measure from Encapsulation because the interface may fill or wrap its column.
    outer_start, second_start, service_start, mtu_start, state_start = (
        header.index(name) - start
        for name in ("Outer", "2nd", "Service", "MTU", "LineP")
    )
    encap = data[:outer_start].strip()
    outer = data[outer_start:second_start].strip()
    second = data[second_start:service_start].strip()
    service = data[service_start:mtu_start].strip()
    # A short placeholder may bring the state to the left of its heading.
    tail = data[mtu_start:]
    if tail[: state_start - mtu_start].strip():
        mtu, _, state = tail.strip().partition(" ")
        state = state.strip()
    else:
        mtu, state = "", tail.strip()
    if not any((outer, second, service, mtu, state)):
        raise ValueError(row[0])
    entry = Interface()
    for key, value in (
        ("encapsulation", encap),
        ("service", service),
        ("line_protocol_state", state),
    ):
        if value and not placeholder(value):
            entry[key] = value
    for key, token in (("outer_vlan", outer), ("second_vlan", second), ("mtu", mtu)):
        if token and not placeholder(token):
            if not token.isdigit():
                raise ValueError(row[0])
            entry[key] = int(token)
    return canonical_interface_name(row[1], os=OS.CISCO_IOSXR), entry


@register(OS.CISCO_IOSXR, "show vlan interface")
class ShowVlanInterfaceParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show vlan interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read single and double tag rows."""
        lines = l2_lines(output)
        header = lines.require(
            r"Interface\s+Encapsulation\s+Outer 2nd\s+Service\s+MTU\s+LineP"
        )
        lines.require(r"VLAN\s+VLAN\s+State")
        result = Result(interfaces={})
        while lines.line:
            line = lines.line
            name, entry = _row(lines, header[0])
            check_new(result["interfaces"], name, line)
            result["interfaces"][name] = entry
        if not result["interfaces"]:
            raise ValueError("Missing VLAN interface rows")
        return result

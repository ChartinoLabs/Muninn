"""Parse IOS-XE 'show interfaces mtu' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import interface_key, reported, table_rows
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_mtu import ShowInterfacesMtuResultWithNulls


_ROW = re.compile(rf"({INTERFACE_NAME})(?:\s+(.+))?")


def _values(match: re.Match[str]) -> tuple[str, str]:
    # Name starts at column 13, MTU at 32. Even a numeric name stays
    # in its own column when the MTU is blank.
    if not match[2]:
        return "", ""
    if match.start(2) == 13:
        if match.end(2) <= 32:
            return match[2], ""
        if not match[0][31].isspace() and match[0][32:].isdecimal():
            return match[0][13:32], match[0][32:]
    *prefix, mtu = match[2].rsplit(None, 1)
    return prefix[0] if prefix else "", mtu


class InterfaceMtu(TypedDict):
    """Port name and MTU."""

    name: NotRequired[str]
    mtu: NotRequired[int]


class ShowInterfacesMtuResult(TypedDict):
    """Parsed 'show interfaces mtu' output."""

    interfaces: dict[InterfaceName, InterfaceMtu]


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) mtu",
    doc_template="show interfaces <interface> mtu",
)
@register(OS.CISCO_IOSXE, "show interfaces mtu")
class ShowInterfacesMtuParser(
    BaseParser[ShowInterfacesMtuResult, "ShowInterfacesMtuResultWithNulls"]
):
    """Parse 'show interfaces mtu' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesMtuResult:
        """Read the final column independently of spaces in the port name."""
        interfaces: dict[str, InterfaceMtu] = {}
        for match in table_rows(output, ("Port Name MTU",), _ROW):
            name = interface_key(match, interfaces)
            entry = InterfaceMtu()
            label, mtu = _values(match)
            if reported(label):
                entry["name"] = label
            if reported(mtu):
                if not mtu.isdecimal():
                    raise ValueError(f"Invalid MTU: {match[0]}")
                entry["mtu"] = int(mtu)
            interfaces[name] = entry
        if not interfaces:
            raise ValueError("No interface MTUs found")
        return {"interfaces": interfaces}

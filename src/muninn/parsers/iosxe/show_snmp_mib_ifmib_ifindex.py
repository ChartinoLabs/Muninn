"""Parse IOS-XE IF-MIB interface indexes."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_mib_ifmib_ifindex import (
        ShowSnmpMibIfmibIfindexResultWithNulls,
    )


class InterfaceEntry(TypedDict):
    """IF-MIB index for an interface or unrouted VLAN."""

    ifindex: NotRequired[int]


class ShowSnmpMibIfmibIfindexResult(TypedDict):
    """Interface indexes keyed by the IF-MIB interface label."""

    interfaces: dict[InterfaceName, InterfaceEntry]


@register(OS.CISCO_IOSXE, "show snmp mib ifmib ifindex")
class ShowSnmpMibIfmibIfindexParser(
    BaseParser[ShowSnmpMibIfmibIfindexResult, "ShowSnmpMibIfmibIfindexResultWithNulls"]
):
    """Parse 'show snmp mib ifmib ifindex'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SNMP, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSnmpMibIfmibIfindexResult:
        """Preserve multiword labels such as 'unrouted VLAN 1003'."""
        interfaces: dict[str, InterfaceEntry] = {}
        for line in cli_lines(output):
            match = re.fullmatch(r"(.+?):\s+Ifindex\s*=\s*(.*)", line)
            if not match:
                raise ValueError(f"Invalid IF-MIB index: {line}")
            name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            entry: InterfaceEntry = {}
            if (index := counter_value(match[2], line)) is not None:
                entry["ifindex"] = index
            add(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("Missing IF-MIB indexes")
        return {"interfaces": interfaces}

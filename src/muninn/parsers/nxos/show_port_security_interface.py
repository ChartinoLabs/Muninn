"""Parse NX-OS 'show port-security interface' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_port_security_interface import (
        ShowPortSecurityInterfaceResultWithNulls,
    )


class ShowPortSecurityInterfaceResult(TypedDict, total=False):
    """Port security settings and address counts on the requested interface."""

    configured_port_security: str
    operational_port_security: str
    port_status: str
    violation_mode: str
    aging_time_minutes: int
    aging_type: str
    maximum_mac_addresses: int
    total_mac_addresses: int
    configured_mac_addresses: int
    sticky_mac_addresses: int
    security_violation_count: int


_FIELDS = {
    "Configured Port Security": "configured_port_security",
    "Opertional Port Security": "operational_port_security",
    "Port Status": "port_status",
    "Violation Mode": "violation_mode",
    "Aging Type": "aging_type",
}
_COUNTS = {
    "Maximum MAC Addresses": "maximum_mac_addresses",
    "Total MAC Addresses": "total_mac_addresses",
    "Configured MAC Addresses": "configured_mac_addresses",
    "Sticky MAC Addresses": "sticky_mac_addresses",
    "Security violation count": "security_violation_count",
}


@register(
    OS.CISCO_NXOS,
    rf"show port-security interface (?P<interface>(?!.*[|]){INTERFACE_ARGUMENT})",
    doc_template="show port-security interface <interface>",
)
class ShowPortSecurityInterfaceParser(
    BaseParser[
        ShowPortSecurityInterfaceResult, "ShowPortSecurityInterfaceResultWithNulls"
    ]
):
    """Parse 'show port-security interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityInterfaceResult:
        """Read the CLI output."""
        data: dict[str, str | int] = {}
        for line in lines(
            output, rf"show port-security interface {INTERFACE_ARGUMENT}"
        ):
            label, separator, value = line.partition(":")
            label, value = label.strip(), value.strip()
            if not separator:
                raise ValueError(f"Unexpected port security detail: {line}")
            if label == "Aging Time" and placeholder(value.removesuffix(" mins")):
                continue
            if (label in _FIELDS or label in _COUNTS) and placeholder(value):
                continue
            if label == "Aging Time":
                match = re.fullmatch(r"(\d+) mins", value)
                if not match:
                    raise ValueError(f"Invalid aging time: {line}")
                insert(data, "aging_time_minutes", int(match[1]), line)
            elif label in _COUNTS and value.isdecimal():
                insert(data, _COUNTS[label], int(value), line)
            elif label in _FIELDS and value:
                insert(data, _FIELDS[label], value, line)
            else:
                raise ValueError(f"Unexpected port security detail: {line}")
        if not data:
            raise ValueError("No port security details")
        return cast(ShowPortSecurityInterfaceResult, data)

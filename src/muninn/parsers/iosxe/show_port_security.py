"""Parse IOS-XE show port-security output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, system_totals
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_port_security import ShowPortSecurityResultWithNulls


class SecurePort(TypedDict):
    """Counts and violation action on a secure port."""

    maximum_mac_addresses: int
    current_addresses: int
    security_violation_count: int
    security_action: str


class ShowPortSecurityResult(TypedDict):
    """System address counts exclude one MAC per port."""

    interfaces: dict[InterfaceName, SecurePort]
    total_addresses_in_system: int
    max_addresses_limit_in_system: int


@register(OS.CISCO_IOSXE, "show port-security")
class ShowPortSecurityParser(
    BaseParser[ShowPortSecurityResult, "ShowPortSecurityResultWithNulls"]
):
    """Parse show port-security."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.expect(
            r"Secure Port\s+MaxSecureAddr\s+CurrentAddr\s+"
            r"SecurityViolation\s+Security Action"
        )
        lines.expect(r"\(Count\)\s+\(Count\)\s+\(Count\)")
        lines.expect(SEPARATOR_DASH)
        ports: dict[str, SecurePort] = {}
        while not lines.take(SEPARATOR_DASH):
            row = lines.expect(rf"({INTERFACE_NAME})\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            if name in ports:
                raise ValueError(f"Duplicate secure port: {row[0]}")
            ports[name] = SecurePort(
                maximum_mac_addresses=int(row[2]),
                current_addresses=int(row[3]),
                security_violation_count=int(row[4]),
                security_action=row[5],
            )
        total, limit = system_totals(lines)
        return ShowPortSecurityResult(
            interfaces=ports,
            total_addresses_in_system=total,
            max_addresses_limit_in_system=limit,
        )

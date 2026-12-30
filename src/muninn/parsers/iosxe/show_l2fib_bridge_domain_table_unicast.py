"""Parse IOS-XE 'show l2fib bridge-domain table unicast' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._l2fib import Adjacency, add_unicast
from muninn.parsers.iosxe._l2route import MacAddress, table
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_bridge_domain_table_unicast import (
        ShowL2fibBridgeDomainTableUnicastResultWithNulls,
    )


class ShowL2fibBridgeDomainTableUnicastResult(TypedDict):
    """Unicast forwarding adjacencies by MAC address."""

    mac_addresses: dict[MacAddress, Adjacency]


@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) table unicast",
    doc_template="show l2fib bridge-domain <bridge-domain> table unicast",
)
class ShowL2fibBridgeDomainTableUnicastParser(
    BaseParser[
        ShowL2fibBridgeDomainTableUnicastResult,
        "ShowL2fibBridgeDomainTableUnicastResultWithNulls",
    ]
):
    """Parse the unicast address table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2fibBridgeDomainTableUnicastResult:
        """Read the unicast address table."""
        result = ShowL2fibBridgeDomainTableUnicastResult(mac_addresses={})
        output = command_body(
            output, r"sh(?:ow)? l2fib bridge-domain \d+ table unicast"
        )
        for row, _ in table(output, "MAC Address Adjacency", cls.command):
            add_unicast(result["mac_addresses"], row.strip())
        return result

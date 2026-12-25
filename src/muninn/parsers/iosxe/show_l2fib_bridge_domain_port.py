"""Parse IOS-XE 'show l2fib bridge-domain port' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._l2fib import Ports, add_port, fib_lines
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_bridge_domain_port import (
        ShowL2fibBridgeDomainPortResultWithNulls,
    )


class ShowL2fibBridgeDomainPortResult(TypedDict):
    """Bridge domain port list."""

    ports: Ports


@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) port",
    doc_template="show l2fib bridge-domain <bridge-domain> port",
)
class ShowL2fibBridgeDomainPortParser(
    BaseParser[
        ShowL2fibBridgeDomainPortResult, "ShowL2fibBridgeDomainPortResultWithNulls"
    ]
):
    """Parse local and remote bridge domain ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2fibBridgeDomainPortResult:
        """Read local and remote bridge domain ports."""
        rows = fib_lines(output)
        if (
            len(rows) < 3
            or rows[0] != "Bridge Domain Port List"
            or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[1])
        ):
            raise ValueError(f"Invalid bridge domain port list: {rows}")
        ports = Ports()
        for row in rows[2:]:
            add_port(ports, row)
        return ShowL2fibBridgeDomainPortResult(ports=ports)

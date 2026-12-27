"""Parse 'ip firewall connection print terse' on MikroTik RouterOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import entry, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_firewall_connection_print_terse import (
        IpFirewallConnectionPrintTerseResultWithNulls,
    )


class Connection(TypedDict):
    """Original and reply endpoints, protocol state, and traffic counters."""

    flags: NotRequired[list[str]]
    protocol: str
    src_address: str
    src_port: NotRequired[int]
    dst_address: str
    dst_port: NotRequired[int]
    reply_src_address: NotRequired[str]
    reply_src_port: NotRequired[int]
    reply_dst_address: NotRequired[str]
    reply_dst_port: NotRequired[int]
    tcp_state: NotRequired[str]
    icmp_type: NotRequired[int]
    icmp_code: NotRequired[int]
    icmp_id: NotRequired[int]
    timeout: NotRequired[str]
    orig_packets: NotRequired[int]
    orig_bytes: NotRequired[int]
    orig_fasttrack_packets: NotRequired[int]
    orig_fasttrack_bytes: NotRequired[int]
    repl_packets: NotRequired[int]
    repl_bytes: NotRequired[int]
    repl_fasttrack_packets: NotRequired[int]
    repl_fasttrack_bytes: NotRequired[int]
    orig_rate: NotRequired[str]
    repl_rate: NotRequired[str]


class IpFirewallConnectionPrintTerseResult(TypedDict):
    """Tracked connections in printed order."""

    connections: list[Connection]


@register(OS.MIKROTIK_ROUTEROS, "ip firewall connection print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip firewall connection print terse")
class IpFirewallConnectionPrintTerseParser(
    BaseParser[
        IpFirewallConnectionPrintTerseResult,
        "IpFirewallConnectionPrintTerseResultWithNulls",
    ]
):
    """Read tracked connections in printed order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> IpFirewallConnectionPrintTerseResult:
        """Parse 'ip firewall connection print terse' output."""
        connections = []
        for line, fields in print_rows(output):
            for label, value in fields.items():
                if label.endswith(("-packets", "-bytes")) and re.fullmatch(
                    r"\d{1,3}(?: \d{3})+", value
                ):
                    fields[label] = value.replace(" ", "")
            connections.append(entry(Connection, fields, line))
        if not connections:
            raise ValueError("No connections found")
        return {"connections": connections}

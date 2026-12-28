"""Parse IOS-XE show ip nhrp traffic output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nhrp_traffic import ShowIpNhrpTrafficResultWithNulls


MessageType = Annotated[str, SchemaDoc("NHRP message type or suppression counter.")]


class Counters(TypedDict):
    """Total and individual message counters."""

    total: NotRequired[int]
    messages: dict[MessageType, int]


class Traffic(TypedDict):
    """Traffic by direction."""

    sent: NotRequired[Counters]
    received: NotRequired[Counters]
    forwarded: NotRequired[Counters]


class GlobalStatistics(Traffic):
    """Global traffic and the queue size with its bracketed annotations."""

    packet_queue_size: NotRequired[str]


class InterfaceTraffic(Traffic, total=False):
    """Traffic and send limits on a tunnel."""

    max_send_packets: int
    interval_seconds: int
    usage_percent: int


class ShowIpNhrpTrafficResult(TypedDict):
    """Interface traffic with optional global statistics."""

    global_statistics: NotRequired[GlobalStatistics]
    interfaces: dict[InterfaceName, InterfaceTraffic]


_HEADER = (
    rf"Global statistics:|({INTERFACE_NAME}): "
    rf"Max-send limit:{NUMBER}Pkts/{NUMBER}Sec, Usage:{NUMBER}%"
)
_DIRECTION = rf"(Sent|Rcvd|Fwd): Total {NUMBER}"


def _counters(total: str | None, rows: list[str]) -> Counters:
    counters = Counters(messages={})
    if total:
        counters["total"] = int(total)
    seen: set[str] = set()
    for line in rows:
        for item in re.split(r"\s{2,}", line):
            match = re.fullmatch(rf"{NUMBER} (\S+ \S+)", item)
            if not match or match[2] in seen:
                raise ValueError(f"Invalid NHRP traffic counter: {line}")
            seen.add(match[2])
            if match[1]:
                counters["messages"][match[2]] = int(match[1])
    if not rows:
        raise ValueError(f"Missing NHRP counters for total {total}")
    return counters


def _traffic(rows: list[str]) -> Traffic:
    traffic: dict[str, Counters] = {}
    labels = {"Sent": "sent", "Rcvd": "received", "Fwd": "forwarded"}
    for header, body in blocks(rows, _DIRECTION):
        add(traffic, labels[header[1]], _counters(header[2], body), header[0])
    if not traffic:
        raise ValueError("Missing NHRP traffic")
    return cast(Traffic, traffic)


def _interface(header: re.Match[str], rows: list[str]) -> InterfaceTraffic:
    entry = InterfaceTraffic(**_traffic(rows))
    if header[2]:
        entry["max_send_packets"] = int(header[2])
    if header[3]:
        entry["interval_seconds"] = int(header[3])
    if header[4]:
        entry["usage_percent"] = int(header[4])
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 nhrp traffic interface (?!.*\|)(?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show ipv6 nhrp traffic interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip nhrp traffic interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT})(?: detail)?",
    doc_template="show ip nhrp traffic interface <interface> [detail]",
)
@register(OS.CISCO_IOSXE, "show ip nhrp traffic detail")
@register(OS.CISCO_IOSXE, "show ip nhrp traffic")
class ShowIpNhrpTrafficParser(
    BaseParser[ShowIpNhrpTrafficResult, "ShowIpNhrpTrafficResultWithNulls"]
):
    """Parse NHRP traffic with or without global and forwarding counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpNhrpTrafficResult:
        """Parse show ip nhrp traffic output."""
        result = ShowIpNhrpTrafficResult(interfaces={})
        for header, rows in blocks(cli_lines(output), _HEADER):
            if header[1]:
                name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
                entry = _interface(header, rows)
                add(result["interfaces"], name, entry, header[0])
            else:
                lines = Lines("\n".join(rows))
                queue = lines.value(
                    rf"Packet Queue size: (\d+\[\d+\]\(\d+\)|{PLACEHOLDER})"
                )
                if "global_statistics" in result:
                    raise ValueError(f"Duplicate section: {header[0]}")
                stats = GlobalStatistics(**_traffic(list(lines.rows)))
                if queue:
                    stats["packet_queue_size"] = queue
                result["global_statistics"] = stats
        if not result["interfaces"]:
            raise ValueError("Missing NHRP traffic interfaces")
        return result

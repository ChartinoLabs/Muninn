"""Parse IOS-XE show mdns-sd service-peer statistics output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._mdns_sd import keyed_counts
from muninn.parsers.iosxe._multicast import counter
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_service_peer_statistics import (
        ShowMdnsSdServicePeerStatisticsResultWithNulls,
    )


class MessageCounts(TypedDict, total=False):
    """Message count and any address family breakdown."""

    total: int
    address_families: dict[AddressFamily, int]


class PacketCounts(TypedDict, total=False):
    """Packet totals and message counts in one direction."""

    total: int
    queries: MessageCounts
    advertisements: MessageCounts


class ShowMdnsSdServicePeerStatisticsResult(TypedDict, total=False):
    """Service peer traffic to and from clients and the SDG."""

    packets_received_from_client: PacketCounts
    packets_sent_to_client: PacketCounts
    packets_sent_to_sdg: PacketCounts
    packets_received_from_sdg: PacketCounts


_DIRECTION = (
    r"Packets (received from client|sent to client|sent to SDG|received from SDG)"
    r"\s*:\s*(.+)"
)
_MESSAGE = r"(Queries|Advertisements)\s*:\s*(.+)"


def _message(header: re.Match[str], lines: list[str]) -> MessageCounts:
    message = MessageCounts()
    if (total := counter(header[2], header[0])) is not None:
        message["total"] = total
    families = keyed_counts(lines, r"IPv\d+")
    if families:
        message["address_families"] = families
    return message


def _packets(header: re.Match[str], lines: list[str]) -> PacketCounts:
    fields: dict[str, object] = {}
    if (total := counter(header[2], header[0])) is not None:
        fields["total"] = total
    for message, body in blocks(lines, _MESSAGE):
        add(fields, message[1].lower(), _message(message, body), message[0])
    return cast(PacketCounts, fields)


@register(OS.CISCO_IOSXE, "show mdns-sd service-peer statistics")
class ShowMdnsSdServicePeerStatisticsParser(
    BaseParser[
        ShowMdnsSdServicePeerStatisticsResult,
        "ShowMdnsSdServicePeerStatisticsResultWithNulls",
    ]
):
    """Parse show mdns-sd service-peer statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdServicePeerStatisticsResult:
        """Group the repeated query and advertisement counters by direction."""
        lines = cli_lines(output)
        if not lines or lines[0] != "mDNS Packet statistics:":
            raise ValueError(f"Missing packet statistics heading: {lines[:1]}")
        result: dict[str, PacketCounts] = {}
        for header, body in blocks(lines[1:], _DIRECTION):
            key = "packets_" + header[1].lower().replace(" ", "_")
            add(result, key, _packets(header, body), header[0])
        if not result:
            raise ValueError("Missing packet counts")
        return cast(ShowMdnsSdServicePeerStatisticsResult, result)

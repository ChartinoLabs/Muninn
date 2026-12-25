"""Parse IOS-XE show ip wccp web-cache detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, counter_fields
from muninn.parsers.iosxe._multicast import counter, table_rows, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_wccp_web_cache_detail import (
        ShowIpWccpWebCacheDetailResultWithNulls,
    )

ClientId = Annotated[str, SchemaDoc("WCCP client ID.")]


class PacketCounts(TypedDict, total=False):
    """Packet counters by switching method."""

    process: int
    cef: int


class HashAllotment(TypedDict, total=False):
    """Assigned hash buckets and share of all buckets."""

    assigned: int
    total: int
    percent: float


class Client(TypedDict, total=False):
    """Web cache client state, packet counters, and hash assignments."""

    protocol_version: str
    state: str
    redirection: str
    packet_return: str
    assignment: str
    connect_time: str
    redirected_packets: PacketCounts
    gre_bypassed_packets: PacketCounts
    hash_allotment: HashAllotment
    initial_hash_info: str
    assigned_hash_info: str


class ShowIpWccpWebCacheDetailResult(TypedDict):
    """Detailed web cache state by WCCP client ID."""

    clients: dict[ClientId, Client]


_LABELS = {
    "Protocol Version": "protocol_version",
    "State": "state",
    "Redirection": "redirection",
    "Packet Return": "packet_return",
    "Assignment": "assignment",
    "Connect Time": "connect_time",
    "Redirected Packets": "redirected_packets",
    "GRE Bypassed Packets": "gre_bypassed_packets",
    "Hash Allotment": "hash_allotment",
    "Initial Hash Info": "initial_hash_info",
    "Assigned Hash Info": "assigned_hash_info",
}


def _allotment(value: str, line: str) -> HashAllotment:
    match = re.fullmatch(r"(.+) of (.+) \((.+)%\)", value)
    if not match:
        raise ValueError(f"Invalid WCCP hash allotment: {line}")
    result = HashAllotment()
    if (assigned := counter(match[1], line)) is not None:
        result["assigned"] = assigned
    if (total := counter(match[2], line)) is not None:
        result["total"] = total
    if not unset(match[3]):
        if not re.fullmatch(r"\d+(?:\.\d+)?", match[3]):
            raise ValueError(f"Invalid WCCP hash percentage: {line}")
        result["percent"] = float(match[3])
    return result


_PACKETS = {"redirected_packets", "gre_bypassed_packets"}
_HASHES = {"initial_hash_info", "assigned_hash_info"}


def _field(key: str, header: re.Match[str], rows: list[str]) -> object:
    value = header[2].strip()
    if key in _PACKETS and not value:
        return counter_fields(rows, {"Process": "process", "CEF": "cef"})
    if key in _HASHES and not unset(value):
        for part in (value, *rows):
            if not re.fullmatch(r"[\da-fA-F]+", part):
                raise ValueError(f"Invalid WCCP hash: {part}")
        bitmap = value + "".join(rows)
        if len(bitmap) != 64:
            raise ValueError(f"Invalid WCCP hash length: {header[0]} {rows}")
        return bitmap
    if rows:
        raise ValueError(f"Unexpected WCCP row: {rows[0]}")
    if unset(value):
        return None
    if key == "hash_allotment":
        return _allotment(value, header[0])
    if key in _PACKETS:
        raise ValueError(f"Invalid WCCP packet heading: {header[0]}")
    return value


def _client(rows: list[str]) -> Client:
    fields: dict[str, object] = {}
    seen: set[str] = set()
    # Process and CEF rows belong to the preceding packet heading.
    for header, body in blocks(rows, r"((?!Process:|CEF:)[^:]+):(.*)"):
        key = _LABELS.get(header[1])
        if not key or key in seen:
            raise ValueError(f"Invalid or duplicate WCCP field: {header[0]}")
        seen.add(key)
        if (value := _field(key, header, body)) is not None:
            fields[key] = value
    return cast(Client, fields)


@register(OS.CISCO_IOSXE, "show ip wccp web-cache detail")
class ShowIpWccpWebCacheDetailParser(
    BaseParser[
        ShowIpWccpWebCacheDetailResult, "ShowIpWccpWebCacheDetailResultWithNulls"
    ]
):
    """Parse show ip wccp web-cache detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpWccpWebCacheDetailResult:
        """Read the client sections and join wrapped hash bitmaps."""
        clients: dict[str, Client] = {}
        lines = table_rows(cli_lines(output), "WCCP Client information:")
        for header, rows in blocks(lines, rf"WCCP Client ID:\s*({IPV4_ADDRESS})"):
            add(clients, header[1], _client(rows), header[0])
        return {"clients": clients}

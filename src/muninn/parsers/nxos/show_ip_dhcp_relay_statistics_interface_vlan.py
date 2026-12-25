"""Parse NX-OS 'show ip dhcp relay statistics interface vlan' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli import aligned_cells, counts
from ._fields import add_field, counter_cells, field_value, interface_name
from ._tables import NUMBER, blocks, check_new, insert, present, raw_lines, wrapped
from .show_ip_dhcp_snooping_statistics import MessageCounts, MessageType, PacketCounts

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_dhcp_relay_statistics_interface_vlan import (
        ShowIpDhcpRelayStatisticsInterfaceVlanResultWithNulls,
    )


ServerAddress = Annotated[str, SchemaDoc("Server or relay address.")]
DropReason = Annotated[
    str, SchemaDoc("Drop reason as printed in the relay statistics.")
]


class ServerCounts(TypedDict, total=False):
    """Server request and response counts."""

    destination_interface: str
    request: int
    response: int


class ServerStats(TypedDict):
    """Server statistics within a VRF."""

    servers: dict[ServerAddress, ServerCounts]


class ShowIpDhcpRelayStatisticsInterfaceVlanResult(TypedDict):
    """DHCP relay counters for a VLAN interface."""

    message_types: dict[MessageType, MessageCounts]
    total: NotRequired[MessageCounts]
    servers: NotRequired[dict[ServerAddress, ServerCounts]]
    vrfs: NotRequired[dict[VrfName, ServerStats]]
    dhcp_l3_fwd: NotRequired[PacketCounts]
    non_dhcp: NotRequired[PacketCounts]
    drop: NotRequired[dict[DropReason, int]]


_MESSAGES = "Message Type Rx Tx Drops"
_SECTIONS = (
    r"Message +Type +Rx +Tx +Drops|DHCP server stats:|DHCPv6 Server stats:|"
    r"DHCP L3 FWD:|Non DHCP:|DROPS?:"
)
_COUNTS = rf" (?P<request>{NUMBER}) (?P<response>{NUMBER})"
_V4 = rf"(?P<address>{IPV4_ADDRESS}) (?P<vrf>\S+)" + _COUNTS
_V6 = (
    r"(?P<address>[\da-fA-F]*:[\da-fA-F:]+) (?P<vrf>\S+) "
    rf"(?P<port>{INTERFACE_NAME}|---|--?|N/A)" + _COUNTS
)
_FOOTNOTE = [
    "* - These counters will show correct value when switch",
    "receives DHCP request packet with destination ip as broadcast",
    "address. If request is unicast it will be HW switched",
]


def _messages(
    header: str, rows: list[str]
) -> ShowIpDhcpRelayStatisticsInterfaceVlanResult:
    result = ShowIpDhcpRelayStatisticsInterfaceVlanResult(message_types={})
    positions = tuple(header.index(word) + len(word) for word in ("Rx", "Tx", "Drops"))
    for row in rows:
        name = row.split()[0]
        cells = counter_cells(row, positions, len(name))
        entry = cast(MessageCounts, counts(("rx", "tx", "drops"), cells, row))
        if name == "Total":
            check_new(result, "total", row)
            result["total"] = entry
        else:
            insert(result["message_types"], name, entry)
    if not result["message_types"]:
        raise ValueError("Missing DHCP messages")
    return result


def _server_rows(
    rows: list[str], pattern: str, positions: tuple[int, ...]
) -> Iterator[tuple[re.Match[str], str]]:
    full_row = pattern.replace(" ", " +")
    if pattern == _V4:
        full_row = rf"{IPV4_ADDRESS} +(?:\S+ +)?{NUMBER} +{NUMBER}"
    for row in wrapped(rows, full_row):
        if pattern == _V4 and len(row.split()) == 3 and len(row) < positions[2]:
            address, request, response = row.split()
            cells = [address, "-", request, response]
        else:
            cells = aligned_cells(row, positions)
        match = re.fullmatch(pattern, " ".join(cell or "-" for cell in cells))
        if not match:
            raise ValueError(f"Invalid DHCP server: {row}")
        yield match, row


def _servers(
    result: ShowIpDhcpRelayStatisticsInterfaceVlanResult, rows: list[str]
) -> None:
    headers = {
        "Server Vrf Request Response": _V4,
        "Relay Address VRF name Dest. Interface Request Response": _V6,
    }
    heading = rows[0] if rows else ""
    pattern = headers.get(" ".join(heading.split()))
    if not pattern:
        raise ValueError(f"Missing DHCP server columns: {rows[:1]}")
    columns = ("Server", "Vrf") if pattern == _V4 else ("Relay", "VRF", "Dest.")
    positions = tuple(heading.index(key) for key in (*columns, "Request", "Response"))
    for match, row in _server_rows(rows[1:], pattern, positions):
        vrf = match["vrf"]
        port = match.groupdict().get("port", "")
        entry = cast(
            ServerCounts,
            counts(("request", "response"), [match["request"], match["response"]], row),
        )
        if port != "---" and present(port):
            entry["destination_interface"] = interface_name(port, row)
        if vrf != "---" and present(vrf):
            servers = result.setdefault("vrfs", {}).setdefault(vrf, {"servers": {}})[
                "servers"
            ]
        else:
            servers = result.setdefault("servers", {})
        insert(servers, match["address"], entry)


def _remove_footnote(rows: list[str]) -> None:
    for i, row in enumerate(rows):
        if (
            row.startswith("*")
            and [" ".join(r.split()) for r in rows[i : i + 3]] == _FOOTNOTE
        ):
            del rows[i : i + 3]
            return


def _drops(rows: list[str]) -> dict[str, int]:
    drops: dict[str, int] = {}
    for row in rows:
        reason, value = field_value(row)
        if present(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid drop count: {row}")
            insert(drops, reason, int(value))
    return drops


def _packets(rows: list[str]) -> PacketCounts:
    data: dict[str, object] = {}
    for row in rows:
        label, value = field_value(row)
        add_field(data, PacketCounts, label.lower().replace(" ", "_"), value, row)
    return cast(PacketCounts, data)


@register(
    OS.CISCO_NXOS,
    r"show ip dhcp relay statistics interface vlan (?P<vlan>\d+)",
    doc_template="show ip dhcp relay statistics interface vlan <vlan>",
)
@register(
    OS.CISCO_NXOS,
    r"show ipv6 dhcp relay statistics interface vlan (?P<vlan>\d+)",
    doc_template="show ipv6 dhcp relay statistics interface vlan <vlan>",
)
class ShowIpDhcpRelayStatisticsInterfaceVlanParser(
    BaseParser[
        ShowIpDhcpRelayStatisticsInterfaceVlanResult,
        "ShowIpDhcpRelayStatisticsInterfaceVlanResultWithNulls",
    ]
):
    """Parse show ip dhcp relay statistics interface vlan on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpRelayStatisticsInterfaceVlanResult:
        """Parse the CLI output."""
        data = [
            row.strip()
            for row in raw_lines(output)
            if not re.fullmatch(r"-+", row.strip())
        ]
        _remove_footnote(data)
        sections = blocks(data, _SECTIONS)
        heading, rows = next(sections)
        if " ".join(heading[0].split()) != _MESSAGES:
            raise ValueError(f"Missing relay message heading before {heading[0]}")
        result = _messages(heading[0], rows)
        seen = {_MESSAGES}
        for heading, rows in sections:
            name = " ".join(heading[0].split())
            if name in seen:
                raise ValueError(f"Duplicate section: {name}")
            seen.add(name)
            if name == "DHCP L3 FWD:":
                result["dhcp_l3_fwd"] = _packets(rows)
            elif name == "Non DHCP:":
                result["non_dhcp"] = _packets(rows)
            elif name.startswith("DROP"):
                check_new(result, "drop", name)
                result["drop"] = _drops(rows)
            else:
                _servers(result, rows)
        return result

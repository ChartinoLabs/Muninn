"""Parse IOS-XE show dhcp-server-tracking database output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, present, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dhcp_server_tracking_database import (
        ShowDhcpServerTrackingDatabaseResultWithNulls,
    )

ServerMac = Annotated[str, SchemaDoc("DHCP server MAC address.")]


class Server(TypedDict):
    """One server observation, with optional reply and lease details."""

    address: str
    duid_length: NotRequired[int]
    duid: NotRequired[str]
    interface: NotRequired[str]
    last_packet_received: NotRequired[str]
    replies: NotRequired[int]
    last_reply: NotRequired[str]
    last_address_assigned: NotRequired[str]
    last_address_preferred_lifetime_seconds: NotRequired[int]
    valid_lifetime_seconds: NotRequired[int]


class ShowDhcpServerTrackingDatabaseResult(TypedDict):
    """Reported size and server observations by VLAN and MAC."""

    entries: NotRequired[int]
    vlans: dict[VlanId, dict[ServerMac, list[Server]]]


def _lease(lines: Lines, entry: Server) -> None:
    if row := lines.take(rf"Received ({NUMBER}) replies, last reply: (.+)"):
        if row[1].isdecimal():
            entry["replies"] = int(row[1])
        if present(row[2]):
            entry["last_reply"] = row[2]
    if address := lines.value(r"Last address assigned: (.+)"):
        entry["last_address_assigned"] = address
    if row := lines.take(
        rf"Last address preferred lifetime: (?:(\d+)s|{MISSING}s?), "
        rf"valid lifetime: (?:(\d+)s|{MISSING}s?)"
    ):
        if row[1]:
            entry["last_address_preferred_lifetime_seconds"] = int(row[1])
        if row[2]:
            entry["valid_lifetime_seconds"] = int(row[2])


def _details(lines: Lines) -> Server:
    entry = Server(address=lines.expect(rf"Address: ({IPV6})")[1])
    if (length := lines.number(r"DUID length: (.+)")) is not None:
        entry["duid_length"] = length
    if duid := lines.value(r"DUID: (.+)"):
        entry["duid"] = duid
    if port := lines.value(rf"Interface: ({INTERFACE_NAME}|{MISSING})"):
        entry["interface"] = canonical_interface_name(port, os=OS.CISCO_IOSXE)
    if age := lines.value(r"Last packet received: (.+)"):
        entry["last_packet_received"] = age
    _lease(lines, entry)
    return entry


@register(OS.CISCO_IOSXE, "show dhcp-server-tracking database detail")
@register(OS.CISCO_IOSXE, "show dhcp-server-tracking database")
class ShowDhcpServerTrackingDatabaseParser(
    BaseParser[
        ShowDhcpServerTrackingDatabaseResult,
        "ShowDhcpServerTrackingDatabaseResultWithNulls",
    ]
):
    """Parse show dhcp-server-tracking database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDhcpServerTrackingDatabaseResult:
        """Read the CLI output."""
        lines = report_lines(output, r"show dhcp-server-tracking database(?: detail)?")
        # Some captures include leading file comments.
        while lines.take(r"#(?: .*)?"):
            pass
        total = lines.expect(
            rf"DHCP Server Tracking Database contains ({NUMBER}) entries"
        )
        result = ShowDhcpServerTrackingDatabaseResult(vlans={})
        if total[1].isdecimal():
            result["entries"] = int(total[1])
        table = lines.take(r"MAC Address\s+VLAN\s+IP Address")
        while lines.next_line:
            if table:
                row = lines.expect(rf"({MAC_ADDRESS})\s+(\d+)\s+({IPV6})")
                entry = Server(address=row[3])
            else:
                row = lines.expect(rf"DHCP Server MAC: ({MAC_ADDRESS}), VLAN (\d+)")
                entry = _details(lines)
            observations = result["vlans"].setdefault(row[2], {}).setdefault(row[1], [])
            if entry in observations:
                raise ValueError(f"Duplicate DHCP server: {row[0]}")
            observations.append(entry)
        if result.get("entries") != 0 and not result["vlans"]:
            raise ValueError(f"Missing DHCP servers: {total[0]}")
        return result

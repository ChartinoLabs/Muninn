"""Parse IOS-XE platform PM EtherChannel group masks."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_pm_etherchannel_group_mask import (
        ShowPlatformPmEtherchannelGroupMaskResultWithNulls,
    )


class Member(TypedDict):
    """Interface ID and EtherChannel index of a member."""

    if_id: NotRequired[str]
    ec_index: NotRequired[int]


class ShowPlatformPmEtherchannelGroupMaskResult(TypedDict):
    """EtherChannel group and active member table."""

    port_channel: int
    ec_channel_group: int
    ec_channel_group_mac: str
    active_ports: NotRequired[int]
    interfaces: dict[InterfaceName, Member]


@register(
    OS.CISCO_IOSXE,
    r"show platform pm etherchannel (?P<group>\d+) group-mask",
    doc_template="show platform pm etherchannel <group> group-mask",
)
class ShowPlatformPmEtherchannelGroupMaskParser(
    BaseParser[
        ShowPlatformPmEtherchannelGroupMaskResult,
        "ShowPlatformPmEtherchannelGroupMaskResultWithNulls",
    ]
):
    """Parse platform PM EtherChannel group masks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformPmEtherchannelGroupMaskResult:
        """Read PM EtherChannel group masks from the CLI output."""
        lines = Lines(output, r"show platform pm etherchannel \d+ group-mask")
        channel = lines.expect(r"Group Mask Table for port-channel:\s*(\d+)")
        lines.expect("-+")
        result = ShowPlatformPmEtherchannelGroupMaskResult(
            port_channel=int(channel[1]),
            ec_channel_group=int(lines.expect(r"EC Channel-Group\s*:\s*(\d+)")[1]),
            ec_channel_group_mac=lines.expect(
                rf"EC Channel-Group Mac\s*:\s*({MAC_ADDRESS})"
            )[1],
            interfaces={},
        )
        if (count := lines.number(r"# Of Active Ports\s*:\s*(.+)")) is not None:
            result["active_ports"] = count
        lines.expect(r"If Name\s+If Id\s+EC Index")
        lines.expect(r"\+-+\+-+\+-+\+")
        while lines.rows:
            row = lines.client(
                rf"({INTERFACE_NAME})(?:\s+(0x[\da-fA-F]+|{MISSING}))?\s+({NUMBER})"
            )
            if not row:
                row = lines.client(rf"({INTERFACE_NAME})\s+(0x[\da-fA-F]+)")
            if not row:
                raise ValueError(f"Invalid EtherChannel member: {lines.next_line}")
            entry = Member()
            if row[2] and not is_unset(row[2]):
                entry["if_id"] = row[2]
            if row.lastindex == 3 and not is_unset(row[3]):
                entry["ec_index"] = int(row[3])
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(
                result["interfaces"],
                name,
                entry,
                row[0],
            )
        if result.get("active_ports") and not result["interfaces"]:
            raise ValueError("Missing EtherChannel members")
        return result

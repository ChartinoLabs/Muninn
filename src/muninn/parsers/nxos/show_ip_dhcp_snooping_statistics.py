"""Parse NX-OS 'show ip dhcp snooping statistics' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.parsers.nxos._fields import add_field, counter_cells, field_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_dhcp_snooping_statistics import (
        ShowIpDhcpSnoopingStatisticsResultWithNulls,
    )


MessageType = Annotated[str, SchemaDoc("DHCP message type.")]


class MessageCounts(TypedDict, total=False):
    """Packet counts for one message type or the total row."""

    rx: int
    tx: int
    drops: int


class PacketCounts(TypedDict, total=False):
    """Packet totals for one forwarding section."""

    total_packets_received: int
    total_packets_forwarded: int
    total_packets_dropped: int


class DropCounts(TypedDict, total=False):
    """Packets dropped by reason."""

    received_on_untrusted_port: int
    unknown_failure: int
    source_mac_validation_failed: int
    binding_entry_validation_failed: int
    invalid_dhcp_message_type: int
    interface_error: int
    tx_over_trusted_port_failed: int
    trust_port_not_configured: int
    vlan_validation_failure: int
    insertion_of_option_82_failed: int
    packet_malformed: int


class ShowIpDhcpSnoopingStatisticsResult(TypedDict):
    """Snooping counters and forwarding statistics."""

    message_types: dict[MessageType, MessageCounts]
    total: NotRequired[MessageCounts]
    dhcp_l2_forwarding: NotRequired[PacketCounts]
    non_dhcp: NotRequired[PacketCounts]
    drop: NotRequired[DropCounts]


_SECTIONS = {
    "DHCP L2 Forwarding:": "dhcp_l2_forwarding",
    "Non DHCP:": "non_dhcp",
    "DROP:": "drop",
}


@register(
    OS.CISCO_NXOS,
    r"show ip dhcp snooping statistics vlan (?P<vlan>\d+)",
    doc_template="show ip dhcp snooping statistics vlan <vlan>",
)
@register(OS.CISCO_NXOS, "show ip dhcp snooping statistics")
class ShowIpDhcpSnoopingStatisticsParser(
    BaseParser[
        ShowIpDhcpSnoopingStatisticsResult,
        "ShowIpDhcpSnoopingStatisticsResultWithNulls",
    ]
):
    """Parse 'show ip dhcp snooping statistics'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SWITCHING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingStatisticsResult:
        """Read the CLI output."""
        messages: dict[str, MessageCounts] = {}
        data: dict[str, object] = {"message_types": messages}
        positions: tuple[int, ...] = ()
        section = ""
        fields: dict[str, object] = {}
        for line in lines(output, r"show ip dhcp snooping statistics(?: vlan \d+)?"):
            if " ".join(line.split()) == "Message Type Rx Tx Drops":
                positions = tuple(
                    line.index(word) + len(word) for word in ("Rx", "Tx", "Drops")
                )
                continue
            if line in _SECTIONS:
                section = _SECTIONS[line]
                fields = {}
                insert(data, section, fields, line)
            elif section:
                label, value = field_value(line)
                schema = DropCounts if section == "drop" else PacketCounts
                add_field(fields, schema, "_".join(label.lower().split()), value, line)
            else:
                name = line.split()[0]
                if not positions or name == line:
                    raise ValueError(f"Invalid DHCP message row: {line}")
                row = cast(
                    MessageCounts,
                    counts(
                        ("rx", "tx", "drops"),
                        counter_cells(line, positions, len(name)),
                        line,
                    ),
                )
                if name == "Total":
                    insert(data, "total", row, line)
                else:
                    insert(messages, name, row, line)
        if not messages:
            raise ValueError("Missing DHCP messages")
        return cast(ShowIpDhcpSnoopingStatisticsResult, data)

"""Parse show ip device tracking all on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, number_fields
from muninn.parsers.iosxe._security import NUMBER, ClientMac, Lines, is_reported
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_device_tracking_all import (
        ShowIpDeviceTrackingAllResultWithNulls,
    )

ClientIp = Annotated[str, SchemaDoc("Tracked client IP address.")]


class Binding(TypedDict):
    """One tracked client binding."""

    interface: str
    probe_timeout: NotRequired[int]
    state: NotRequired[str]
    source: NotRequired[str]


class ShowIpDeviceTrackingAllResult(TypedDict):
    """IP device tracking settings and clients by VLAN, IP, and MAC."""

    clients_state: str
    probe_count: NotRequired[int]
    probe_interval: NotRequired[int]
    probe_delay_interval: NotRequired[int]
    clients: dict[VlanId, dict[ClientIp, dict[ClientMac, Binding]]]
    total_interfaces_enabled: NotRequired[int]
    enabled_interfaces: NotRequired[list[str]]


def _bindings(lines: Lines) -> dict[str, dict[str, dict[str, Binding]]]:
    clients: dict[str, dict[str, dict[str, Binding]]] = {}
    lines.expect("-+")
    header = lines.expect(
        r"IP Address\s+MAC Address\s+Vlan\s+Interface\s+Probe-Timeout\s+State\s+Source"
    )
    lines.expect("-+")
    source_column = header[0].index("Source")
    prefix = rf"({IPV4_ADDRESS})\s+({MAC_ADDRESS})\s+(\d+)\s+({INTERFACE_NAME})"
    while lines.rows:
        if len(lines.rows) > 1 and re.fullmatch(prefix, lines.next_line):
            first = lines.rows.popleft()
            lines.rows[0] = first + " " + lines.next_line
        # A blank Probe-Timeout leaves a gap wider than the column label.
        row = lines.take(prefix + rf"(?:\s+{NUMBER}|\s{{12,}})\s+(\S+)(?:\s+(\S+))?")
        if not row:
            break
        binding = Binding(interface=canonical_interface_name(row[4], os=OS.CISCO_IOSXE))
        state, source = row[6], row[7]
        if not source and row.start(6) >= source_column:
            state, source = "", state
        if is_reported(state):
            binding["state"] = state
        if source and is_reported(source):
            binding["source"] = source
        if row[5]:
            binding["probe_timeout"] = int(row[5])
        add(
            clients.setdefault(row[3], {}).setdefault(row[1], {}),
            row[2],
            binding,
            row[0],
        )
    return clients


@register(OS.CISCO_IOS, "show ip device tracking all")
@register(OS.CISCO_IOSXE, "show ip device tracking all")
class ShowIpDeviceTrackingAllParser(
    BaseParser[ShowIpDeviceTrackingAllResult, "ShowIpDeviceTrackingAllResultWithNulls"]
):
    """Parse show ip device tracking all on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.TRACKING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDeviceTrackingAllResult:
        """Read global probe settings, client bindings, and enabled interfaces."""
        lines = Lines(output, cls.command)
        prefix = "Global IP Device Tracking "
        result = ShowIpDeviceTrackingAllResult(
            clients_state=lines.expect(prefix + r"for clients = (.+)")[1],
            clients={},
        )
        for label, key in (
            ("Probe Count", "probe_count"),
            ("Probe Interval", "probe_interval"),
            ("Probe Delay Interval", "probe_delay_interval"),
        ):
            if row := lines.take(prefix + label + " = " + NUMBER):
                cast(dict, result).update(number_fields(row, key))
        result["clients"] = _bindings(lines)
        if (
            count := lines.number(r"Total number interfaces enabled: (.+)")
        ) is not None:
            result["total_interfaces_enabled"] = count
        if not lines.take("Enabled interfaces:"):
            lines.finish()
            return result
        result["enabled_interfaces"] = []
        while lines.rows:
            row = lines.expect(rf"{INTERFACE_NAME}(?:,\s*{INTERFACE_NAME})*,?")
            for name in row[0].rstrip(",").split(","):
                result["enabled_interfaces"].append(
                    canonical_interface_name(name.strip(), os=cls.os)
                )
        return result

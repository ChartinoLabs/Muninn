"""Parse IOS-XE show ip dhcp server statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_server_statistics import (
        ShowIpDhcpServerStatisticsResultWithNulls,
    )

ServerCounter = Annotated[
    str,
    SchemaDoc(
        "DHCP server counter name in lowercase with words separated by underscores."
    ),
]
Direction = Annotated[
    str, SchemaDoc("Message direction, either `received`, `sent` or `forwarded`.")
]
MessageType = Annotated[str, SchemaDoc("DHCP or BOOTP message type.")]
DpmCounter = Annotated[
    str,
    SchemaDoc(
        "DHCP-DPM counter name in lowercase with words separated by underscores."
    ),
]

PortAllocationCounter = Annotated[
    str,
    SchemaDoc(
        "Port-based allocation counter name in lowercase with words separated by "
        "underscores."
    ),
]


class ShowIpDhcpServerStatisticsResult(TypedDict):
    """Server, message, DHCP-DPM and port-based allocation counters."""

    counters: NotRequired[dict[ServerCounter, int]]
    messages: NotRequired[dict[Direction, dict[MessageType, int]]]
    dhcp_dpm: NotRequired[dict[DpmCounter, int]]
    port_based_allocation: NotRequired[dict[PortAllocationCounter, int]]


_COUNTERS = {
    "Memory usage",
    "Address pools",
    "Database agents",
    "Automatic bindings",
    "Manual bindings",
    "Expired bindings",
    "Malformed messages",
    "Secure arp entries",
    "Renew messages",
    "Workspace timeouts",
    "Static routes",
    "Relay bindings",
    "Relay bindings active",
    "Relay bindings expired",
    "Relay bindings terminated",
    "Relay bindings selecting",
    "DHCP Relay ACK drop",
    "DHCP Discovers dropped",
}
_DPM = {
    "Offer notifications sent",
    "Offer callbacks received",
    "Classname requests sent",
    "Classname callbacks received",
}
_PORT_ALLOCATION = {
    "Discover MAC change",
    "Request MAC change",
    "Invalid binding in fwd req",
}
_TABLES = {
    "counters": _COUNTERS,
    "dhcp_dpm": _DPM,
    "port_based_allocation": _PORT_ALLOCATION,
}
_MESSAGE = re.compile(r"[A-Z][A-Z0-9_-]*")


def _counter(result: ShowIpDhcpServerStatisticsResult, section: str, line: str) -> None:
    label, _, value = line.rpartition(" ")
    if table := next((name for name in _TABLES if label in _TABLES[name]), ""):
        target = cast(dict[str, dict[str, int]], result).setdefault(table, {})
        label = label.lower().replace(" ", "_")
    elif _MESSAGE.fullmatch(label) and (
        (section and value.isdecimal()) or label.startswith(("DHCP", "BOOT"))
    ):
        if section not in result.get("messages", {}):
            raise ValueError(f"Missing message direction: {line}")
        target = result["messages"][section]
    elif any(line in labels for labels in _TABLES.values()) or (
        section and line.startswith(("DHCP", "BOOT"))
    ):
        raise ValueError(f"Missing count: {line}")
    else:
        return
    if label in target:
        raise ValueError(f"Repeated counter: {line}")
    target[label] = int(value)


@register(OS.CISCO_IOSXE, r"show ip dhcp server statistics")
class ShowIpDhcpServerStatisticsParser(
    BaseParser[
        ShowIpDhcpServerStatisticsResult, "ShowIpDhcpServerStatisticsResultWithNulls"
    ]
):
    """Parse show ip dhcp server statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpServerStatisticsResult:
        """Extract show ip dhcp server statistics data."""
        result = ShowIpDhcpServerStatisticsResult()
        direction = ""
        for raw in output.splitlines():
            line = " ".join(raw.split())
            if header := re.fullmatch(r"Message (\S+)", line):
                direction = header[1].lower()
                result.setdefault("messages", {}).setdefault(direction, {})
            elif line == "DHCP-DPM Statistics":
                result.setdefault("dhcp_dpm", {})
                direction = ""
            else:
                _counter(result, direction, line)
        if not (
            result.get("counters")
            or result.get("dhcp_dpm")
            or any(result.get("messages", {}).values())
        ):
            raise ValueError("Missing DHCP statistics")
        return result

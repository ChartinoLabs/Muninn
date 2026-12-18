"""Parse IOS-XE show ip dhcp server statistics output."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class ShowIpDhcpServerStatisticsResult(TypedDict):
    """Server counters, message counts by direction, and DHCP-DPM counters."""

    counters: dict[str, int]
    messages: dict[str, dict[str, int]]
    dhcp_dpm: dict[str, int]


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
_MESSAGE = re.compile(r"[A-Z][A-Z0-9_-]*")


def _counter(result: ShowIpDhcpServerStatisticsResult, section: str, line: str) -> None:
    label, _, value = line.rpartition(" ")
    if label in _COUNTERS or label in _DPM:
        target = result["counters"] if label in _COUNTERS else result["dhcp_dpm"]
        label = label.lower().replace(" ", "_")
    elif _MESSAGE.fullmatch(label) and (
        (section and value.isdecimal()) or label.startswith(("DHCP", "BOOT"))
    ):
        if section not in result["messages"]:
            raise ValueError(f"Missing message direction: {line}")
        target = result["messages"][section]
    elif (
        line in _COUNTERS
        or line in _DPM
        or (section and line.startswith(("DHCP", "BOOT")))
    ):
        raise ValueError(f"Missing count: {line}")
    else:
        return
    if label in target:
        raise ValueError(f"Repeated counter: {line}")
    target[label] = int(value)


@register(OS.CISCO_IOSXE, r"show ip dhcp server statistics")
class ShowIpDhcpServerStatisticsParser(BaseParser[ShowIpDhcpServerStatisticsResult]):
    """Parse show ip dhcp server statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpServerStatisticsResult:
        """Extract show ip dhcp server statistics data."""
        result = ShowIpDhcpServerStatisticsResult(counters={}, messages={}, dhcp_dpm={})
        direction = ""
        for raw in output.splitlines():
            line = " ".join(raw.split())
            if header := re.fullmatch(r"Message (\S+)", line):
                direction = header[1].lower()
                result["messages"].setdefault(direction, {})
            elif line == "DHCP-DPM Statistics":
                direction = ""
            else:
                _counter(result, direction, line)
        if not (
            result["counters"] or result["dhcp_dpm"] or any(result["messages"].values())
        ):
            raise ValueError("Missing DHCP statistics")
        return result

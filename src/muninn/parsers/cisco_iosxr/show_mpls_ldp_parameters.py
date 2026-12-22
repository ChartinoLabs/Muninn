"""IOS XR LDP settings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_parameters import LdpParametersWithNulls

LdpFamily = Annotated[str, SchemaDoc("Address family, either `IPv4` or `IPv6`.")]


class LdpParameters(TypedDict, total=False):
    """LDP protocol configuration, with timers in seconds."""

    router_id: str
    null_label: dict[LdpFamily, str]
    transport_address: dict[LdpFamily, str]
    hold_time: int
    keepalive_interval: int
    initial_backoff: int
    maximum_backoff: int
    link_holdtime: int
    link_interval: int
    targeted_holdtime: int
    targeted_interval: int
    quick_start: bool
    graceful_restart: bool
    nsr: bool
    memory_state: str


def _timers(output: str, result: LdpParameters) -> None:
    if m := re.search(r"Hold time: (\d+) sec", output):
        result["hold_time"] = int(m[1])
    if m := re.search(r"Keepalive interval: (\d+) sec", output):
        result["keepalive_interval"] = int(m[1])
    if m := re.search(r"Backoff: Initial:\s*(\d+) sec, Maximum:\s*(\d+) sec", output):
        result["initial_backoff"], result["maximum_backoff"] = int(m[1]), int(m[2])
    hello = r" Hellos:\s+Holdtime:\s*(\d+) sec, Interval:\s*(\d+) sec"
    if m := re.search("Link" + hello, output):
        result["link_holdtime"], result["link_interval"] = int(m[1]), int(m[2])
    if m := re.search("Targeted" + hello, output):
        result["targeted_holdtime"], result["targeted_interval"] = int(m[1]), int(m[2])


def _families(output: str, section: str) -> dict[str, str]:
    block = re.search(section + r":((?:\s+IPv[46]:\s*\S+)+)", output)
    return dict(re.findall(r"(IPv[46]):\s*(\S+)", block[1])) if block else {}


@register(OS.CISCO_IOSXR, "show mpls ldp parameters")
class ShowMplsLdpParametersParser(BaseParser[LdpParameters, "LdpParametersWithNulls"]):
    """Parse LDP session, discovery and recovery settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> LdpParameters:
        """Read optional settings without inventing disabled defaults."""
        result: LdpParameters = {}
        _timers(output, result)
        if m := re.search(r"Router ID: (\S+)", output):
            result["router_id"] = m[1]
        if labels := _families(output, "Null Label"):
            result["null_label"] = labels
        if addresses := _families(output, "Transport address"):
            result["transport_address"] = addresses
        if m := re.search(r"Quick-start: (Enabled|Disabled)", output):
            result["quick_start"] = m[1] == "Enabled"
        if m := re.search(r"Graceful Restart:\s+(Enabled|Disabled)", output):
            result["graceful_restart"] = m[1] == "Enabled"
        if m := re.search(r"NSR: (Enabled|Disabled)", output):
            result["nsr"] = m[1] == "Enabled"
        if m := re.search(r"Memory: (\S+)", output):
            result["memory_state"] = m[1]
        if not result:
            raise ValueError("Missing LDP parameters")
        return result

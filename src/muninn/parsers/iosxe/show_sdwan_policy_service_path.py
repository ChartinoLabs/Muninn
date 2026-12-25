"""Parse show sdwan policy service-path on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fhs import NUMBER
from ._fields import blocks, cli_lines
from ._sdwan import read_field
from ._sdwan_tables import missing

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_service_path import (
        ShowSdwanPolicyServicePathResultWithNulls,
    )


class NextHop(TypedDict):
    """One possible next hop with its transport or outgoing interface."""

    type: str
    source_ip: NotRequired[str]
    source_port: NotRequired[int]
    dest_ip: NotRequired[str]
    dest_port: NotRequired[int]
    local_color: NotRequired[str]
    remote_color: NotRequired[str]
    remote_system_ip: NotRequired[str]
    remote_ip: NotRequired[str]
    interface: NotRequired[str]
    index: NotRequired[int]


class ShowSdwanPolicyServicePathResult(TypedDict):
    """Possible next hops in CLI order."""

    number_of_possible_next_hops: NotRequired[int]
    next_hops: list[NextHop]


_TRANSPORT = re.compile(
    rf"Source:\s+([\da-fA-F.:]+)\s+({NUMBER})\s+Destination:\s+([\da-fA-F.:]+)\s+({NUMBER})"
    r"\s+Local Color:\s+(\S+)\s+Remote Color:\s+(\S+)"
    rf"\s+Remote System IP:\s+({IPV4_ADDRESS})"
)
_REMOTE = re.compile(
    rf"Remote IP:\s+({IPV4_ADDRESS}),\s+Interface\s+({INTERFACE_NAME})"
    rf"\s+Index:\s+({NUMBER})"
)


def _next_hop(kind: str, lines: list[str]) -> NextHop:
    hop = NextHop(type=kind)
    if not lines:
        return hop
    line = " ".join(lines)
    if match := _TRANSPORT.fullmatch(line):
        hop.update(
            source_ip=match[1],
            dest_ip=match[3],
            local_color=match[5],
            remote_color=match[6],
            remote_system_ip=match[7],
        )
        if match[2].isdecimal():
            hop["source_port"] = int(match[2])
        if match[4].isdecimal():
            hop["dest_port"] = int(match[4])
    elif match := _REMOTE.fullmatch(line):
        hop.update(
            remote_ip=match[1],
            interface=canonical_interface_name(match[2], os=OS.CISCO_IOSXE),
        )
        if match[3].isdecimal():
            hop["index"] = int(match[3])
    else:
        raise ValueError(f"Invalid next hop details: {line}")
    return hop


_COMMAND = (
    r"show sdwan policy service-path vpn (?P<vpn>\d+) interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) "
    r"source-ip (?P<source_ip>[\da-fA-F.:]+) dest-ip (?P<dest_ip>[\da-fA-F.:]+) "
    r"protocol (?P<protocol>[^\s|]+)"
)
_TEMPLATE = (
    "show sdwan policy service-path vpn <vpn> interface <interface> "
    "source-ip <source-ip> dest-ip <dest-ip> protocol <protocol>"
)


@register(OS.CISCO_IOSXE, _COMMAND + " all", doc_template=_TEMPLATE + " all")
@register(OS.CISCO_IOSXE, _COMMAND, doc_template=_TEMPLATE)
class ShowSdwanPolicyServicePathParser(
    BaseParser[
        ShowSdwanPolicyServicePathResult, "ShowSdwanPolicyServicePathResultWithNulls"
    ]
):
    """Parse show sdwan policy service-path output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyServicePathResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        result = ShowSdwanPolicyServicePathResult(next_hops=[])
        if rows and rows[0].startswith("Number of possible next hops:"):
            count = read_field(rows, "Number of possible next hops:", NUMBER)
            if not missing(count):
                result["number_of_possible_next_hops"] = int(count)
        for header, body in blocks(list(rows), r"Next Hop:\s+(.+)"):
            result["next_hops"].append(_next_hop(header[1], body))
        if not result["next_hops"]:
            raise ValueError("Missing service path next hops")
        return result

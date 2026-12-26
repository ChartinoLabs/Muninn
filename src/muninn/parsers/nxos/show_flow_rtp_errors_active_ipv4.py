"""Parse NX-OS 'show flow rtp errors active ipv4' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, SourceAddress, VrfName
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name
from ._multicast import aligned
from ._routing import MISSING, present
from ._tables import NUMBER, fields, raw_lines, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_flow_rtp_errors_active_ipv4 import (
        ShowFlowRtpErrorsActiveIpv4ResultWithNulls,
    )


Destination = Annotated[str, SchemaDoc("Destination IPv4 address.")]
SourcePort = Annotated[str, SchemaDoc("Source port number.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]


class Flow(TypedDict, total=False):
    """Bridge domain, interface, traffic, and packet loss for an RTP flow."""

    bd_id: int
    interface: str
    packet_count: int
    bits_per_sec: int
    flow_start: str
    packet_loss: int
    loss_start: str
    loss_end: str


class Vrf(TypedDict):
    """Flows by source, destination, and port pair."""

    flows: dict[
        SourceAddress, dict[Destination, dict[SourcePort, dict[DestinationPort, Flow]]]
    ]


class ShowFlowRtpErrorsActiveIpv4Result(TypedDict):
    """RTP timeout and active errors grouped by family and VRF."""

    flow_timeout_minutes: NotRequired[int]
    address_families: dict[AddressFamily, dict[VrfName, Vrf]]


_HEADER = (
    "SIP DIP BD ID S-Port D-Port Intf/Vlan Name Vrf Packet Count BitsPerSec "
    "FlowStart Packet Loss Loss Start Loss End"
)
_TIME = r"(?:\d+:\d+:\d+ \S+ \S+ \d+ \d{4}|(?i:n/a|--?|none|unknown|not set|never))"
_KEY = (
    rf"({IPV4_ADDRESS}) ({IPV4_ADDRESS}) ({NUMBER}) (\d+) (\d+) "
    rf"({INTERFACE_NAME}|{MISSING}) (\S+) "
)
_STATS = (
    rf"(?P<packet_count>{NUMBER}) (?P<bits_per_sec>{NUMBER}) "
    rf"(?P<flow_start>{_TIME}) (?P<packet_loss>{NUMBER}) "
    rf"(?P<loss_start>{_TIME})(?: (?P<loss_end>{_TIME}))?",
)


def _flow_line(raw: str) -> str:
    if len(raw.split()) <= 7:
        return " ".join(raw.split())
    starts = (0, 16, 32, 40, 48, 56, 76, 84, 101, 114, 140, 152, 178)
    line = aligned(raw, starts, rf"{_TIME}|\S+")
    return " ".join(line.split())


def _add_flow(vrfs: dict[str, Vrf], line: str) -> None:
    flow = Flow()
    if not (row := re.fullmatch(_KEY + "(.+)", line)) or not fields(
        row[8], _STATS, flow, {"packet_count", "bits_per_sec", "packet_loss"}
    ):
        raise ValueError(f"Invalid RTP flow: {line}")
    if present(row[3]):
        flow["bd_id"] = int(row[3])
    if present(row[6]):
        flow["interface"] = interface_name(row[6], line)
    flows = vrfs.setdefault(row[7], {"flows": {}})["flows"]
    ports = flows.setdefault(row[1], {}).setdefault(row[2], {})
    insert(ports.setdefault(row[4], {}), row[5], flow, line)


@register(OS.CISCO_NXOS, "show flow rtp errors active ipv4")
class ShowFlowRtpErrorsActiveIpv4Parser(
    BaseParser[
        ShowFlowRtpErrorsActiveIpv4Result, "ShowFlowRtpErrorsActiveIpv4ResultWithNulls"
    ]
):
    """Parse show flow rtp errors active ipv4 on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFlowRtpErrorsActiveIpv4Result:
        """Read the CLI output."""
        rows = iter(raw_lines(output))
        timeout = next(rows, "")
        if not (
            match := re.fullmatch(
                rf"RTP Flow timeout is ({NUMBER}) minutes", " ".join(timeout.split())
            )
        ):
            raise ValueError(f"Invalid RTP timeout: {timeout}")
        heading = next(rows, "")
        if not (family := re.fullmatch(r"(\S+) Entries", " ".join(heading.split()))):
            raise ValueError(f"Invalid address family: {heading}")
        header = next(rows, "")
        if " ".join(header.split()) != _HEADER:
            raise ValueError(f"Invalid RTP columns: {header}")
        vrfs: dict[str, Vrf] = {}
        pattern = _KEY + _STATS[0]
        for line in wrapped((_flow_line(raw) for raw in rows), pattern):
            _add_flow(vrfs, line)
        if not vrfs:
            raise ValueError("No active RTP flows")
        result = ShowFlowRtpErrorsActiveIpv4Result(address_families={family[1]: vrfs})
        if present(match[1]):
            result["flow_timeout_minutes"] = int(match[1])
        return result

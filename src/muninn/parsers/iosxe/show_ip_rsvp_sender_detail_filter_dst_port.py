"""Parse IOS-XE show ip rsvp sender detail filter dst-port 30 output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rsvp_sender_detail_filter_dst_port import (
        ShowIpRsvpSenderDetailFilterDstPortResultWithNulls,
    )


SessionType = Annotated[str, SchemaDoc("RSVP session type number.")]
PathHandle = Annotated[str, SchemaDoc("RSVP path ID handle.")]


class Sender(TypedDict):
    """Tunnel sender and LSP identifier."""

    tunnel_sender: str
    lsp_id: int


class Refresh(TypedDict):
    """Path refresh transmission."""

    next_hop: str
    interface: str


class Attributes(TypedDict, total=False):
    """Session priorities, flags, and name."""

    setup_priority: int
    holding_priority: int
    flags_value: str
    flags: list[str]
    session_name: str


class Hop(TypedDict):
    """One ordered explicit route subobject."""

    address: str
    type: str
    length_bytes: int
    prefix_length: int


class Traffic(TypedDict, total=False):
    """Traffic parameters with scale suffixes as printed."""

    rate_bits_per_second: str
    max_burst_bytes: str
    min_policed_unit_bytes: int
    max_packet_size_bytes: int


class FastReroute(TypedDict):
    """Fast reroute state and selected backup."""

    inbound: str
    outbound: str
    backup_tunnel: NotRequired[str]
    label: NotRequired[int]
    backup_sender_template: NotRequired[Sender]
    backup_filter_spec: NotRequired[Sender]


class OutputPolicy(TypedDict):
    """Policy on an output interface."""

    status: str
    handle: str
    sources: NotRequired[str]


class Path(Sender):
    """Tunnel identity, explicit routes, traffic, and policy."""

    tunnel_destination: str
    tunnel_id: int
    extended_tunnel_id: str
    path_refresh_sent: NotRequired[Refresh]
    session_attributes: NotRequired[Attributes]
    incoming_ero: NotRequired[list[Hop]]
    outgoing_ero: NotRequired[list[Hop]]
    traffic_parameters: NotRequired[Traffic]
    fast_reroute: NotRequired[FastReroute]
    incoming_policy: NotRequired[str]
    incoming_policy_sources: NotRequired[str]
    status: NotRequired[str]
    outputs: NotRequired[dict[InterfaceName, OutputPolicy]]


class Session(TypedDict):
    """Session type name with any reported paths."""

    name: str
    paths: NotRequired[dict[PathHandle, Path]]


class ShowIpRsvpSenderDetailFilterDstPortResult(TypedDict):
    """RSVP sender paths grouped by session type."""

    session_types: dict[SessionType, Session]


def _sender(lines: Lines) -> Sender:
    row = lines.expect(rf"Tun Sender:\s+({IPV4_ADDRESS}),?\s+LSP ID: (\d+)")
    return Sender(tunnel_sender=row[1], lsp_id=int(row[2]))


def _attributes(lines: Lines) -> Attributes:
    attributes = Attributes()
    if priority := lines.take(rf"Setup Prio: {NUMBER}, Holding Prio: {NUMBER}"):
        if priority[1]:
            attributes["setup_priority"] = int(priority[1])
        if priority[2]:
            attributes["holding_priority"] = int(priority[2])
    if flags := lines.take(r"Flags: \((\S+)\)(?: (.+))?"):
        attributes["flags_value"] = flags[1]
        if flags[2] and has_value(flags[2]):
            attributes["flags"] = flags[2].split(", ")
    if name := lines.value(r"Session Name:\s*(.*)"):
        attributes["session_name"] = name
    return attributes


def _route(lines: Lines) -> list[Hop]:
    hops = []
    while row := lines.take(rf"({IPV4_ADDRESS}) \((.+?), (\d+) bytes, /(\d+)\)"):
        hops.append(
            Hop(
                address=row[1],
                type=row[2],
                length_bytes=int(row[3]),
                prefix_length=int(row[4]),
            )
        )
    if not hops:
        raise ValueError(f"Missing explicit route before: {lines.next_line}")
    return hops


def _backup(lines: Lines) -> FastReroute:
    backup = FastReroute(
        inbound=lines.expect(r"Inbound\s+FRR: (.+)")[1],
        outbound=lines.expect(r"Outbound\s+FRR: (.+)")[1],
    )
    if tunnel := lines.take(rf"Backup Tunnel: ({INTERFACE_NAME})\s+\(label {NUMBER}\)"):
        backup["backup_tunnel"] = canonical_interface_name(tunnel[1], os=OS.CISCO_IOSXE)
        if tunnel[2]:
            backup["label"] = int(tunnel[2])
    if lines.take("Bkup Sender Template:"):
        backup["backup_sender_template"] = _sender(lines)
    if lines.take("Bkup FilerSpec:"):
        backup["backup_filter_spec"] = _sender(lines)
    return backup


def _policy(lines: Lines, path: Path) -> None:
    if policy := lines.take(r"Incoming policy: (.+?)\. Policy source\(s\): (.+)"):
        path["incoming_policy"] = policy[1]
        path["incoming_policy_sources"] = policy[2]
    if status := lines.value(r"Status: (.+)"):
        path["status"] = status
    while row := lines.take(
        rf"Output on ({INTERFACE_NAME})\. Policy status: (.+?)\. Handle: (\S+)"
    ):
        sources = lines.value(r"Policy source\(s\): (.+)")
        interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        entry = OutputPolicy(status=row[2], handle=row[3])
        if sources:
            entry["sources"] = sources
        add(path.setdefault("outputs", {}), interface, entry, row[0])


def _traffic(rate: str, burst: str, lines: Lines) -> Traffic:
    params = Traffic()
    if has_value(rate):
        params["rate_bits_per_second"] = rate
    if has_value(burst):
        params["max_burst_bytes"] = burst
    if limits := lines.take(
        rf"Min Policed Unit: {NUMBER} bytes, Max Pkt Size {NUMBER} bytes"
    ):
        if limits[1]:
            params["min_policed_unit_bytes"] = int(limits[1])
        if limits[2]:
            params["max_packet_size_bytes"] = int(limits[2])
    return params


def _path(lines: Lines, session: Session) -> None:
    tunnel = lines.expect(
        rf"Tun Dest:\s+({IPV4_ADDRESS})\s+Tun ID: (\d+)\s+Ext Tun ID: (\S+)"
    )
    path = Path(
        tunnel_destination=tunnel[1],
        tunnel_id=int(tunnel[2]),
        extended_tunnel_id=tunnel[3],
        **_sender(lines),
    )
    if lines.take("Path refreshes:"):
        refresh = lines.expect(
            rf"sent:\s+to\s+NHOP ({IPV4_ADDRESS}) on ({INTERFACE_NAME})"
        )
        path["path_refresh_sent"] = Refresh(
            next_hop=refresh[1],
            interface=canonical_interface_name(refresh[2], os=OS.CISCO_IOSXE),
        )
    if lines.take("Session Attr:"):
        path["session_attributes"] = _attributes(lines)
    if lines.take(r"ERO: \(incoming\)"):
        path["incoming_ero"] = _route(lines)
    if lines.take(r"ERO: \(outgoing\)"):
        path["outgoing_ero"] = _route(lines)
    if traffic := lines.take(
        r"Traffic params - Rate: (\S+) bits/sec, Max\. burst: (\S+) bytes"
    ):
        path["traffic_parameters"] = _traffic(traffic[1], traffic[2], lines)
    if lines.take("Fast-Reroute Backup info:"):
        path["fast_reroute"] = _backup(lines)
    handle = lines.expect(r"Path ID handle: (\S+)\.")
    _policy(lines, path)
    add(session.setdefault("paths", {}), handle[1], path, handle[0])


@register(OS.CISCO_IOSXE, "show ip rsvp sender detail filter dst-port 30")
class ShowIpRsvpSenderDetailFilterDstPortParser(
    BaseParser[
        ShowIpRsvpSenderDetailFilterDstPortResult,
        "ShowIpRsvpSenderDetailFilterDstPortResultWithNulls",
    ]
):
    """Read RSVP PATH records for the destination port filter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpRsvpSenderDetailFilterDstPortResult:
        """Parse show ip rsvp sender detail filter dst-port 30 output."""
        result = ShowIpRsvpSenderDetailFilterDstPortResult(session_types={})
        for header, rows in blocks(cli_lines(output), r"Session Type (\d+) \((.+)\)"):
            session = Session(name=header[2])
            lines = Lines("\n".join(rows))
            while lines.take("PATH:"):
                _path(lines, session)
            lines.finish()
            add(result["session_types"], header[1], session, header[0])
        if not result["session_types"]:
            raise ValueError("Missing RSVP session types")
        return result

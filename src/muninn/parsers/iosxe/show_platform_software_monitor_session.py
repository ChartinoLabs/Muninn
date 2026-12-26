"""Parse IOS-XE SPAN and ERSPAN monitor sessions."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, blocks, cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_monitor_session import (
        ShowPlatformSoftwareMonitorSessionResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("SPAN session number.")]


class Erspan(TypedDict, total=False):
    """Source or destination ERSPAN tunnel settings."""

    id: int
    origin_ip: str
    destination_ip: str
    origin_ipv6: str
    destination_ipv6: str
    ip_ttl: int
    dscp: int
    ipv6_flow_label: int
    mtu: int
    vrf_id: int
    vrf: str
    state: str
    tunnel_id: int


class SpanSession(TypedDict, total=False):
    """Session configuration and forwarding state."""

    fed_session: str
    type: str
    previous_type: str
    ingress_source_ports: list[str]
    egress_source_ports: list[str]
    ingress_local_source_ports: list[str]
    egress_local_source_ports: list[str]
    destination_ports: list[str]
    ingress_source_vlans: list[str]
    egress_source_vlans: list[str]
    ingress_up_source_vlans: list[str]
    egress_up_source_vlans: list[str]
    source_trunk_filter_vlans: list[str]
    rspan_destination_vlan: int
    rspan_source_vlan: int
    rspan_source_vlan_sav: int
    dest_port_encap: str
    dest_port_ingress_encap: str
    dest_port_ingress_vlan: str
    src_sess: int
    dst_sess: int
    dst_port_cfgd: int
    rspn_dst_cfg: int
    rspn_src_vld: int
    dst_cli_cfg: int
    dst_prt_init: int
    ps_lcl_cfgd: int
    flags: str
    remote_dest_port: int
    dest_port_group: int
    fspan: list[str]
    erspan: Erspan


class ShowPlatformSoftwareMonitorSessionResult(TypedDict):
    """SPAN sessions indexed by session number."""

    sessions: dict[SessionId, SpanSession]


_HEADER = rf"Span Session (\d+) \(FED Session ({CELL})\):"
_PORTS = {
    "Ingress Src Ports": "ingress_source_ports",
    "Egress Src Ports": "egress_source_ports",
    "Ingress Local Src Ports": "ingress_local_source_ports",
    "Egress Local Src Ports": "egress_local_source_ports",
    "Destination Ports": "destination_ports",
}
_VLANS = {
    "Ingress Src Vlans": "ingress_source_vlans",
    "Egress Src Vlans": "egress_source_vlans",
    "Ingress Up Src Vlans": "ingress_up_source_vlans",
    "Egress Up Src Vlans": "egress_up_source_vlans",
    "Src Trunk filter Vlans": "source_trunk_filter_vlans",
}
_NUMBERS = {
    "RSPAN dst vlan": "rspan_destination_vlan",
    "RSPAN src vlan": "rspan_source_vlan",
    "RSPAN src vlan sav": "rspan_source_vlan_sav",
    "SrcSess": "src_sess",
    "DstSess": "dst_sess",
    "DstPortCfgd": "dst_port_cfgd",
    "RspnDstCfg": "rspn_dst_cfg",
    "RspnSrcVld": "rspn_src_vld",
    "DstCliCfg": "dst_cli_cfg",
    "DstPrtInit": "dst_prt_init",
    "PsLclCfgd": "ps_lcl_cfgd",
    "Remote dest port": "remote_dest_port",
    "Dest port group": "dest_port_group",
}
_NEXT_NUMBER = re.compile(r"\s+(?=(?:" + "|".join(_NUMBERS) + r"):)")
_SPAN = {
    **_NUMBERS,
    **_PORTS,
    **_VLANS,
    "Type": "type",
    "Prev type": "previous_type",
    "Dest port encap": "dest_port_encap",
    "Dest port ingress encap": "dest_port_ingress_encap",
    "Dest port ingress vlan": "dest_port_ingress_vlan",
    "Flags": "flags",
}
_ERSPAN = {
    "ERSPAN Id": "id",
    "ERSPAN Org Ip": "origin_ip",
    "ERSPAN Dst Ip": "destination_ip",
    "ERSPAN Org Ipv6": "origin_ipv6",
    "ERSPAN Dst Ipv6": "destination_ipv6",
    "ERSPAN Ip Ttl": "ip_ttl",
    "ERSPAN DSCP": "dscp",
    "ERSPAN Ipv6 flow label": "ipv6_flow_label",
    "ERSPAN MTU": "mtu",
    "ERSPAN VRFID": "vrf_id",
    "ERSPAN Vrf": "vrf",
    "ERSPAN State": "state",
    "ERSPAN Tun id": "tunnel_id",
}
_ERSPAN_NUMBERS = {
    "id",
    "ip_ttl",
    "dscp",
    "ipv6_flow_label",
    "mtu",
    "vrf_id",
    "tunnel_id",
}


def _value(label: str, value: str, line: str) -> object:
    if value == "(null)" or (value and is_placeholder(value)):
        return None
    if label in _NUMBERS or _ERSPAN.get(label) in _ERSPAN_NUMBERS:
        return counter_value(value, line)
    # A blank list is explicitly empty, unlike a null list.
    if label in _PORTS:
        return [
            canonical_interface_name(port, os=OS.CISCO_IOSXE) for port in value.split()
        ]
    if label in _VLANS:
        return value.split()
    return value or None


def _session_row(fields: dict[str, object], line: str) -> None:
    # Keep the full CLI row for diagnostics when several flags share a line.
    for item in _NEXT_NUMBER.split(line):
        label, sep, raw = item.replace(" = ", ": ", 1).partition(":")
        label = label.strip()
        if not sep or (label not in _SPAN and label not in _ERSPAN):
            raise ValueError(f"Invalid SPAN row: {line}")
        add(fields, label, _value(label, raw.strip(), line), line)


def _fspan(states: list[str], line: str) -> None:
    state = line.removeprefix("FSPAN ").strip()
    if state in states:
        raise ValueError(f"Duplicate FSPAN state: {line}")
    if not is_placeholder(state):
        states.append(state)


def _join_ports(lines: list[str]) -> list[str]:
    """Only interface tokens can continue a wrapped port list."""
    rows: list[str] = []
    for line in lines:
        if (
            rows
            and rows[-1].partition(":")[0] in _PORTS
            and all(INTERFACE_NAME_RE.fullmatch(port) for port in line.split())
        ):
            rows[-1] += " " + line
        else:
            rows.append(line)
    return rows


def _session(fed: str, lines: list[str]) -> SpanSession:
    values: dict[str, object] = {}
    fspan: list[str] = []
    for line in _join_ports(lines):
        if line.startswith("FSPAN "):
            _fspan(fspan, line)
        else:
            _session_row(values, line)

    # Drop placeholders only after checking for repeated labels.
    fields: dict[str, object] = {}
    tunnel: dict[str, object] = {}
    for label, value in values.items():
        if value is None:
            continue
        if label in _ERSPAN:
            tunnel[_ERSPAN[label]] = value
        else:
            fields[_SPAN[label]] = value
    if not is_placeholder(fed):
        fields["fed_session"] = fed
    if tunnel:
        fields["erspan"] = tunnel
    if fspan:
        fields["fspan"] = fspan
    return cast(SpanSession, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software monitor session (?P<session>\d+)",
    doc_template="show platform software monitor session <session>",
)
class ShowPlatformSoftwareMonitorSessionParser(
    BaseParser[
        ShowPlatformSoftwareMonitorSessionResult,
        "ShowPlatformSoftwareMonitorSessionResultWithNulls",
    ]
):
    """Parse SPAN and ERSPAN monitor sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareMonitorSessionResult:
        """Read each session and its optional ERSPAN section."""
        sessions: dict[str, SpanSession] = {}
        for header, lines in blocks(cli_lines(output), _HEADER):
            if not lines:
                raise ValueError(f"Missing SPAN details: {header[0]}")
            add(sessions, header[1], _session(header[2], lines), header[0])
        if not sessions:
            raise ValueError("Missing SPAN sessions")
        return {"sessions": sessions}

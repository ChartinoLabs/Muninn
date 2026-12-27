"""Parse IOS-XE FED monitor sessions."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report
from ._fields import add, is_placeholder, named_blocks, number_fields
from ._security import NUMBER
from ._timing import Fields, interface, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_monitor import (
        ShowPlatformSoftwareFedMonitorResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("Monitor session number.")]


class Session(TypedDict, total=False):
    """Local and ERSPAN session settings."""

    session_type: str
    source_rspan_vlan: int
    dst_rspan_vlan: int
    encap: str
    ingress_forwarding: str
    erspan_enable: int
    erspan_hw_programmed: int
    erspan_mandatory_cfg: int
    erspan_id: str
    gre_prot: str
    mtu: int
    ip_ttl: int
    ipv6_flow_label: int
    cos: int
    vrf_id: str
    tunnel_if_id: str
    dst_ip: str
    org_ip: str
    dst_ipv6: str
    org_ipv6: str
    sgt_count: int
    ip_tos: int
    dscp: int
    source_ports_rx: list[str]
    source_ports_tx: list[str]
    destination_ports: list[str]
    source_vlans: list[str]
    source_vlans_rx: list[str]
    source_vlans_tx: list[str]
    destination_vlans: list[str]
    filter_vlans: list[str]
    sgt_tags: list[str]


class ShowPlatformSoftwareFedMonitorResult(TypedDict):
    """Monitoring configuration by session number."""

    sessions: dict[SessionId, Session]


_FIELDS: Fields = {
    "Session Type": ("session_type", str),
    "Source RSPAN VLAN": ("source_rspan_vlan", int),
    "DST RSPAN VLAN": ("dst_rspan_vlan", int),
    "Encap": ("encap", str),
    "Ingress Forwarding": ("ingress_forwarding", str),
    "ERSPAN Enable": ("erspan_enable", int),
    "ERSPAN Hw Programmed": ("erspan_hw_programmed", int),
    "ERSPAN Mandatory Cfg": ("erspan_mandatory_cfg", int),
    "ERSPAN Id": ("erspan_id", str),
    "Gre Prot": ("gre_prot", str),
    "MTU": ("mtu", int),
    "Ip Ttl": ("ip_ttl", int),
    "Ipv6 flow label": ("ipv6_flow_label", int),
    "Cos": ("cos", int),
    "Vrf Id": ("vrf_id", str),
    "Tunnel IfId": ("tunnel_if_id", str),
    "Dst Ip": ("dst_ip", str),
    "Org Ip": ("org_ip", str),
    "Dst Ipv6": ("dst_ipv6", str),
    "Org Ipv6": ("org_ipv6", str),
    "SGT count": ("sgt_count", int),
}

_LISTS = {
    "Source Ports": "source_ports",
    "Source VLANs": "source_vlans",
    "Destination Ports": "destination_ports",
    "Destination VLANs": "destination_vlans",
    "Filter VLANs": "filter_vlans",
    "SGT Tag(s)": "sgt_tags",
}


def _members(fields: dict[str, object], key: str, value: str, line: str) -> None:
    if is_placeholder(value):
        return
    items = value.split()
    if "ports" in key:
        items = [interface(port) for port in items]
    add(fields, key, items, line)


def _members_by_direction(
    fields: dict[str, object], label: str, value: str, line: str
) -> None:
    key = _LISTS[label]
    if label in {"Source Ports", "Source VLANs"}:
        if value.startswith(("RX:", "TX:")):
            rx, _, tx = value.partition("TX:")
            _members(fields, key + "_rx", rx.removeprefix("RX:").strip(), line)
            _members(fields, key + "_tx", tx.strip(), line)
            return
        if not is_placeholder(value) and (label == "Source Ports" or ":" in value):
            raise ValueError(f"Invalid monitor source: {line}")
    _members(fields, key, value, line)


def _join_ports(body: list[str]) -> list[str]:
    """Join only interface lists and the TX continuation of a source port list."""
    rows: list[str] = []
    for line in body:
        if (
            rows
            and rows[-1].partition(":")[0].strip()
            in {"Source Ports", "Destination Ports"}
            and all(
                word == "TX:"
                or INTERFACE_NAME_RE.fullmatch(word)
                or is_placeholder(word)
                for word in line.split()
            )
        ):
            rows[-1] += " " + line
        else:
            rows.append(line)
    return rows


def _session(body: list[str]) -> Session:
    fields: dict[str, object] = {}
    seen: set[str] = set()
    for line in _join_ports(body):
        label, sep, raw = line.partition(":")
        label = label.strip()
        value = raw.strip()
        if not sep or label in seen:
            raise ValueError(f"Invalid or duplicate session field: {line}")
        seen.add(label)
        if label == "Ip Tos":
            if is_placeholder(value):
                continue
            if not (row := re.fullmatch(rf"{NUMBER}\s+\(DSCP:\s*{NUMBER}\)", value)):
                raise ValueError(f"Invalid TOS: {line}")
            fields.update(number_fields(row, "ip_tos", "dscp"))
        elif label in _LISTS:
            _members_by_direction(fields, label, value, line)
        else:
            read_field(fields, _FIELDS, line)
    if not fields:
        raise ValueError("Missing monitor session data")
    return cast(Session, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) monitor (?P<session>\d+)",
    doc_template="show platform software fed switch <switch> monitor <session>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) monitor (?P<session>\d+)",
    doc_template="show platform software fed <mode> monitor <session>",
)
class ShowPlatformSoftwareFedMonitorParser(
    BaseParser[
        ShowPlatformSoftwareFedMonitorResult,
        "ShowPlatformSoftwareFedMonitorResultWithNulls",
    ]
):
    """Parse FED monitor sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMonitorResult:
        """Read FED monitor sessions."""
        sessions = named_blocks(report(output).rows, re.compile(r"Session\s+(\d+)"))
        return {"sessions": {name: _session(rows) for name, rows in sessions.items()}}

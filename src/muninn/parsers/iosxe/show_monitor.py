"""Parse IOS-XE show monitor output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import (
    CpuLoad,
    add,
    blocks,
    cli_lines,
    is_placeholder,
    read_fields,
    report_header,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor import ShowMonitorResultWithNulls


SessionNumber = Annotated[str, SchemaDoc("Monitor session number.")]
SessionType = Annotated[
    str, SchemaDoc("Session type, including source or destination.")
]
Direction = Annotated[str, SchemaDoc("Monitored traffic direction.")]


class MonitorSession(TypedDict, total=False):
    """SPAN, RSPAN or ERSPAN sources, destination and filters."""

    status: str
    description: str
    source_ports: dict[Direction, list[str]]
    source_subinterfaces: dict[Direction, list[str]]
    source_vlans: dict[Direction, list[str]]
    source_efps: dict[Direction, list[str]]
    source_drop_cause: str
    source_rspan_vlan: int
    destination_ports: list[str]
    encapsulation: str
    ingress: str
    filter_vlans: list[str]
    filter_sgt: str
    filter_access_group: str
    destination_rspan_vlan: int
    ip_access_group: str
    mac_access_group: str
    ipv6_access_group: str
    destination_ip: str
    destination_erspan_id: int
    origin_ip: str
    source_ip: str
    source_erspan_id: int
    mtu: int


class ShowMonitorResult(TypedDict):
    """Monitor sessions by number and type."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    sessions: dict[SessionNumber, dict[SessionType, MonitorSession]]


_SOURCES = {
    "Source Ports": "source_ports",
    "Source Subinterfaces": "source_subinterfaces",
    "Source VLANs": "source_vlans",
    "Source EFPs": "source_efps",
}
_LABELS = {
    "Type": "type",
    "Status": "status",
    "Description": "description",
    "Source Drop-cause": "source_drop_cause",
    "Source RSPAN VLAN": "source_rspan_vlan",
    "Destination Ports": "destination_ports",
    "Encapsulation": "encapsulation",
    "Ingress": "ingress",
    "Filter VLANs": "filter_vlans",
    "Filter SGT": "filter_sgt",
    "Filter Access-Group": "filter_access_group",
    "Dest RSPAN VLAN": "destination_rspan_vlan",
    "IP Access-group": "ip_access_group",
    "MAC Access-group": "mac_access_group",
    "IPv6 Access-group": "ipv6_access_group",
    "Destination IP Address": "destination_ip",
    "Destination ERSPAN ID": "destination_erspan_id",
    "Origin IP Address": "origin_ip",
    "Source IP Address": "source_ip",
    "Source ERSPAN ID": "source_erspan_id",
    "MTU": "mtu",
}
_INTEGERS = {
    "source_rspan_vlan",
    "destination_rspan_vlan",
    "destination_erspan_id",
    "source_erspan_id",
    "mtu",
}


def _items(field: str, value: str) -> list[str]:
    items = value.replace(",", " ").split()
    if field in {"source_ports", "source_subinterfaces", "destination_ports"}:
        if not all(INTERFACE_NAME_RE.fullmatch(item) for item in items):
            raise ValueError(f"Invalid monitor ports: {value}")
        return [canonical_interface_name(item, os=OS.CISCO_IOSXE) for item in items]
    return items


def _session(rows: list[str]) -> tuple[str, MonitorSession]:
    labels = []
    sources: dict[str, dict[str, list[str]]] = {}
    section = ""
    for row in rows:
        label, sep, value = row.partition(":")
        label, value = label.strip(), value.strip()
        if label in _SOURCES and sep and is_placeholder(value):
            section = _SOURCES[label]
            add(sources, section, {}, row)
        elif section and label in {"Both", "RX Only", "TX Only"} and sep:
            if not is_placeholder(value):
                add(sources[section], label, _items(section, value), row)
        else:
            section = ""
            labels.append(row)
    fields: dict[str, object] = dict(
        read_fields(labels, _LABELS, _INTEGERS, strict=True)
    )
    if "type" not in fields:
        raise ValueError(f"Missing session type: {rows[:1]}")
    for field in ("destination_ports", "filter_vlans"):
        if field in fields:
            fields[field] = _items(field, str(fields[field]))
    fields.update({key: group for key, group in sources.items() if group})
    return str(fields.pop("type")), cast(MonitorSession, fields)


def _lines(output: str) -> list[str]:
    # One capture includes the command log immediately before its echo.
    output = re.sub(
        r"^\s*[^\n]*%UNICON-INFO: \+\+\+ .*executing command "
        r"'show monitor session all' \+\+\+\s*",
        "",
        output,
    )
    output = re.sub(
        r"^\s*[\w.-]+\s+#\s*show monitor session \d+[ \t]*\r?\n", "", output
    )
    output = re.sub(rf",[ \t]*\r?\n[ \t]+(?={INTERFACE_NAME}\b)", ", ", output)
    return [line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)]


@register(
    OS.CISCO_IOSXE,
    r"show monitor session (?P<session>\d+|all)",
    doc_template="show monitor session <session>",
)
@register(OS.CISCO_IOSXE, "show monitor")
class ShowMonitorParser(BaseParser[ShowMonitorResult, "ShowMonitorResultWithNulls"]):
    """Parse show monitor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMonitorResult:
        """Read the CLI output."""
        lines = _lines(output)
        result = ShowMonitorResult(sessions={}, **report_header(lines))
        for header, rows in blocks(lines, r"Session\s+(\d+)"):
            kind, details = _session(rows)
            types = result["sessions"].setdefault(header[1], {})
            add(types, kind, details, header[0])
        if not result["sessions"]:
            raise ValueError("Missing monitor sessions")
        return result

"""Parse NX-OS 'show monitor session' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, field_value, interface_name
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_monitor_session import ShowMonitorSessionResultWithNulls


SessionNumber = Annotated[str, SchemaDoc("Monitor session number.")]
FeatureName = Annotated[str, SchemaDoc("Monitor session feature name.")]


class SessionFeature(TypedDict, total=False):
    """Session feature state and module support."""

    enabled: str
    value: str
    modules_supported: list[int]
    modules_not_supported: list[int]


class SimpleFilter(TypedDict, total=False):
    """Simple filter fields."""

    trace_route: str
    eth_type: str
    frame_type: str
    dest_ip: str
    src_ip: str


class Sources(TypedDict, total=False):
    """Sources by traffic direction."""

    rx: list[str]
    tx: list[str]
    both: list[str]


class MonitorSession(TypedDict, total=False):
    """Local SPAN or ERSPAN session configuration."""

    type: str
    mode: str
    ssn_direction: str
    state: str
    erspan_id: int
    vrf_name: str
    acl_name: str
    ip_ttl: int
    ip_dscp: int
    destination_ip: str
    origin_ip: str
    origin_ip_scope: str
    source_ip: str
    source_interfaces: Sources
    source_vlans: Sources
    source_vsans: Sources
    source_fwd_drops: str
    pfc_on_interfaces: list[str]
    source_exception: str
    src_intf_all: str
    filter_vlans: list[str]
    destination_ports: list[str]
    simple_filter: SimpleFilter
    features: dict[FeatureName, SessionFeature]


class ShowMonitorSessionResult(TypedDict):
    """Monitor sessions by session number."""

    sessions: dict[SessionNumber, MonitorSession]


_SECTIONS = {
    "source intf": "source_interfaces",
    "source VLANs": "source_vlans",
    "source VSANs": "source_vsans",
    "simple filter": "simple_filter",
}
_UNSET = {
    "acl_name": "acl-name not specified",
    "filter_vlans": "filter not specified",
}
_FEATURE_HEADER = "Feature Enabled Value Modules Supported Modules Not-Supported"
_LEGEND = {
    "MCBE = Multicast Best Effort",
    "L3-TX = L3 Multicast Egress SPAN",
    "ExSP-X = Exception Span for type X (L3, FP, or misc)",
}


def _feature(
    features: dict[str, SessionFeature], line: str, columns: tuple[int, ...]
) -> None:
    # Feature names and module lists can both contain spaces.
    cells = [
        line[start:end].strip()
        for start, end in zip(columns, (*columns[1:], len(line)), strict=True)
    ]
    name, enabled, value, supported, unsupported = cells
    if (
        not name
        or not any(cells[1:])
        or len(enabled.split()) > 1
        or any(
            len(line) > pos and not line[pos - 1].isspace() and not line[pos].isspace()
            for pos in columns[1:]
        )
    ):
        raise ValueError(f"Invalid session feature: {line}")
    row: dict[str, object] = {}
    add_field(row, SessionFeature, "enabled", enabled, line)
    add_field(row, SessionFeature, "value", value, line)
    for key, modules in (
        ("modules_supported", supported),
        ("modules_not_supported", unsupported),
    ):
        if not placeholder(modules):
            if not all(token.isdecimal() for token in modules.split()):
                raise ValueError(f"Invalid module list: {line}")
            row[key] = [int(token) for token in modules.split()]
    insert(features, name, cast(SessionFeature, row), line)


def _sources(
    data: dict[str, object], field: str, value: str, line: str, *, ports: bool
) -> None:
    if value and placeholder(value):
        return
    items = value.replace(",", " ").split()
    if ports:
        items = [interface_name(name, line) for name in items]
    insert(data, field, items, line)


def _setting(data: dict[str, object], section: str, line: str) -> str:
    label, value = field_value(line)
    field = label.lower().replace(" ", "_").replace("-", "_")
    if label in _SECTIONS and not value:
        section = _SECTIONS[label]
        insert(data, section, {}, line)
        return section
    if field in Sources.__annotations__ and section in {
        "source_interfaces",
        "source_vlans",
        "source_vsans",
    }:
        _sources(
            cast(dict[str, object], data[section]),
            field,
            value,
            line,
            ports=section == "source_interfaces",
        )
        return section
    if section == "simple_filter" and field in SimpleFilter.__annotations__:
        add_field(
            cast(dict[str, object], data[section]), SimpleFilter, field, value, line
        )
        return section
    if _UNSET.get(field) == value:
        return ""
    if field in {"filter_vlans", "destination_ports", "pfc_on_interfaces"}:
        _sources(data, field, value, line, ports=field != "filter_vlans")
    elif field == "origin_ip" and (match := re.fullmatch(r"(\S+) \((.+)\)", value)):
        add_field(data, MonitorSession, field, match[1], line)
        add_field(data, MonitorSession, "origin_ip_scope", match[2], line)
    else:
        add_field(data, MonitorSession, field, value, line)
    return ""


def _session(block: list[str]) -> MonitorSession:
    data: dict[str, object] = {}
    section = ""
    columns: tuple[int, ...] = ()
    features: dict[str, SessionFeature] = {}
    for line in block:
        normalized = " ".join(line.split())
        if normalized == _FEATURE_HEADER:
            columns = (
                0,
                line.index("Enabled"),
                line.index("Value"),
                line.index("Modules Supported"),
                line.index("Modules Not-Supported"),
            )
            insert(data, "features", features, line)
        elif line == "Legend:" or normalized in _LEGEND:
            continue
        elif columns:
            _feature(features, line, columns)
        else:
            section = _setting(data, section, line)
    if not data:
        raise ValueError("No monitor session details")
    return cast(MonitorSession, data)


@register(OS.CISCO_NXOS, "show monitor session all")
@register(
    OS.CISCO_NXOS,
    r"show monitor session (?P<session_number>\d+)",
    doc_template="show monitor session <session-number>",
)
class ShowMonitorSessionParser(
    BaseParser[ShowMonitorSessionResult, "ShowMonitorSessionResultWithNulls"]
):
    """Parse 'show monitor session'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMonitorSessionResult:
        """Read the CLI output."""
        sessions: dict[str, MonitorSession] = {}
        number = ""
        block: list[str] = []
        for line in lines(output, r"show monitor session (?:\d+|all)"):
            if match := re.fullmatch(r"session (\d+)", line):
                if number:
                    insert(sessions, number, _session(block), number)
                number = match[1]
                block = []
            elif number:
                block.append(line)
            else:
                raise ValueError(f"Expected session number: {line}")
        if not number:
            raise ValueError("Missing monitor session")
        insert(sessions, number, _session(block), number)
        return {"sessions": sessions}

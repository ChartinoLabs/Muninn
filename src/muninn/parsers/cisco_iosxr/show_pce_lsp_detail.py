"""Parse IOS-XR show pce lsp detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers
from ._mpls import IP_ADDRESS, binding_sid
from .show_pce_lsp import (
    MAXIMUM_SID_DEPTH,
    Lsp as BaseLsp,
    LspIndex,
    PccAddress,
    TunnelName,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_lsp_detail import (
        ShowPceLspDetailResultWithNulls,
    )


Flag = Annotated[str, SchemaDoc("PCEP flag name.")]
SidIndex = Annotated[str, SchemaDoc("SID index along the path.")]


class Segment(TypedDict):
    """Segment and its local and remote addresses."""

    sid_type: str
    label: NotRequired[int]
    local_address: str
    remote_address: str


class NodeSegment(TypedDict):
    """A segment with a single node address."""

    sid_type: str
    label: NotRequired[int]
    address: str


class Computation(TypedDict, total=False):
    """Path computation information, even when no route was found."""

    pce: str
    computed_time: str
    computed_age: str


class Path(Computation):
    """Metric and segments of a path."""

    metric_type: str
    accumulated_metric: NotRequired[int]
    sids: NotRequired[dict[SidIndex, Segment]]
    node_sids: NotRequired[dict[SidIndex, NodeSegment]]


class Association(TypedDict, total=False):
    """SR policy association of an LSP."""

    color: int
    endpoint: str
    policy_name: str
    preference: int
    cp_name: str


class Event(TypedDict, total=False):
    """Details of a tunnel history event."""

    timestamp: Required[str]
    event: Required[str]
    symbolic_name: str
    lsp_id: int
    plsp_id: int
    source: str
    destination: str
    flags: dict[Flag, int]
    signaled_bandwidth: int
    actual_bandwidth: int
    peer: str


class Lsp(BaseLsp, total=False):
    """PCEP data, paths, and event history for one LSP."""

    plsp_id: int
    flags: dict[Flag, int]
    color: int
    interface_name: str
    preference: int
    requested_bandwidth_kbps: int
    applied_bandwidth_kbps: int
    protection_type: str
    prefix_sid_algorithm: int
    prefix_sid_algorithm_set: int
    lsp_role: str
    state_sync_pce: str
    subdelegated_to: str
    pcc: str
    reported_path: Path
    reverse_path: Computation
    sr_policy_association_group: Association
    computed_path: Path
    event_history: list[Event]


Tunnels = dict[PccAddress, dict[TunnelName, dict[LspIndex, Lsp]]]


def _flags(value: str, line: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for token in value.replace(",", " ").split():
        name, _, flag = token.partition(":")
        if not name or not flag.isdecimal():
            raise ValueError(line)
        check_new(result, name, line)
        result[name] = int(flag)
    return result


def _segment(path: Path, line: str) -> None:
    m = re.fullmatch(
        rf"SID\[(\d+)\]: ([^,]+), Label {NUMBER}, "
        rf"(?:Address: local ({IP_ADDRESS}) remote ({IP_ADDRESS})"
        rf"|Address ({IP_ADDRESS}))",
        line,
    )
    if not m:
        raise ValueError(line)
    check_new(path.get("sids", {}), m[1], line)
    check_new(path.get("node_sids", {}), m[1], line)
    if m[6]:
        path.setdefault("node_sids", {})[m[1]] = NodeSegment(
            sid_type=m[2], address=m[6], **numbers(label=m[3])
        )
    else:
        path.setdefault("sids", {})[m[1]] = Segment(
            sid_type=m[2],
            local_address=m[4],
            remote_address=m[5],
            **numbers(label=m[3]),
        )


def _computation(lines: Lines, pce: str | None) -> Computation:
    info = Computation()
    if pce and not placeholder(pce):
        info["pce"] = pce
    if m := lines.take(r"Computed Time: (.+) \((\S+) ago\)"):
        info.update(computed_time=m[1], computed_age=m[2])
    return info


def _path(lines: Lines, pce: str | None = None) -> Path:
    info = _computation(lines, pce)
    metric = lines.require(rf"Metric type: ([^,]+), Accumulated Metric {NUMBER}")
    path = Path(metric_type=metric[1], **info, **numbers(accumulated_metric=metric[2]))
    while lines.line.startswith("SID["):
        _segment(path, lines.require(".+")[0])
    return path


def _history(lines: Lines) -> list[Event]:
    lines.require(r"Time\s+Event")
    history: list[Event] = []
    while m := lines.take(r"(\w+\s+\d+ \d+ \d+:\d+:\d+)\s+(.+)"):
        name = lines.require(r"Symbolic-name: (.+), (P?LSP-ID): (\d+),")
        event = Event(timestamp=m[1], event=m[2], symbolic_name=name[1])
        if name[2] == "PLSP-ID":
            event["plsp_id"] = int(name[3])
        else:
            event["lsp_id"] = int(name[3])
        if peer := lines.take(rf"Peer: ({IP_ADDRESS})"):
            event["peer"] = peer[1]
        else:
            endpoints = lines.require(
                rf"Source: ({IP_ADDRESS}) Destination: ({IP_ADDRESS}),"
            )
            row = lines.require(rf"(.+), Sig\.BW: {NUMBER}, Act\.BW: {NUMBER}")
            event.update(
                source=endpoints[1],
                destination=endpoints[2],
                flags=_flags(row[1], row[0]),
            )
            if row[2].isdecimal():
                event["signaled_bandwidth"] = int(row[2])
            if row[3].isdecimal():
                event["actual_bandwidth"] = int(row[3])
        history.append(event)
    return history


def _state(lines: Lines, lsp: Lsp) -> None:
    if m := lines.take(
        rf"source ({IP_ADDRESS}), destination ({IP_ADDRESS}), "
        rf"tunnel ID {NUMBER}, LSP ID {NUMBER}"
    ):
        lsp.update(source=m[1], destination=m[2])
        if m[3].isdecimal():
            lsp["tunnel_id"] = int(m[3])
        if m[4].isdecimal():
            lsp["lsp_id"] = int(m[4])
    if m := lines.take(r"State: Admin ([^,]+), Operation (.+)"):
        if not placeholder(m[1]):
            lsp["admin_state"] = m[1]
        if not placeholder(m[2]):
            lsp["operational_state"] = m[2]
    if (m := lines.take(r"Setup type: (.+)")) and not placeholder(m[1]):
        lsp["setup_type"] = m[1]
    if (m := lines.take(r"Binding SID: (.+)")) and not placeholder(m[1]):
        lsp["binding_sid"] = binding_sid(m[1])


_SETTINGS = (
    MAXIMUM_SID_DEPTH,
    r"Preference: (?P<n_preference>.+)",
    r"Bandwidth: requested (?P<n_requested_bandwidth_kbps>.+) kbps, "
    r"applied (?P<n_applied_bandwidth_kbps>.+) kbps",
    r"Protection type: (?P<protection_type>.+)",
    r"Prefix-SID algorithm: (?P<n_prefix_sid_algorithm>.+) "
    r"\(set: (?P<n_prefix_sid_algorithm_set>.+)\)",
    r"LSP Role: (?P<lsp_role>.+)",
    r"State-sync PCE: (?P<state_sync_pce>.+)",
    r"LSP is subdelegated to: (?P<subdelegated_to>.+)",
    rf"PCC: (?P<pcc>{IP_ADDRESS}|{MISSING})",
)
_ASSOCIATION = (
    rf"Color: (?P<n_color>[^,]+), Endpoint: (?P<endpoint>{IP_ADDRESS})",
    r"Policy Name: (?P<policy_name>.+)",
    r"Preference: (?P<n_preference>.+)",
    r"CP Name: (?P<cp_name>.+)",
)


def _paths(lines: Lines, lsp: Lsp) -> None:
    if lines.take("Reported path:") and not lines.take(MISSING):
        lsp["reported_path"] = _path(lines)
    computed = lines.take(r"Computed path:(?: \((.+)\))?")
    if computed and not lines.take(MISSING):
        lsp["computed_path"] = _path(lines, computed[1])
    if reverse := lines.take(r"Reverse path: \((.+)\)"):
        lines.take(MISSING)
        if info := _computation(lines, reverse[1]):
            lsp["reverse_path"] = info
    # These sections only report an absent value in the supported replies.
    for heading in ("Recorded path:", "Disjoint Group Information:"):
        if lines.take(heading):
            lines.require(MISSING)
    if lines.take("SR Policy Association Group:"):
        group = Association()
        while fields(group, lines.line, _ASSOCIATION):
            lines.take(".+")
        if group:
            lsp["sr_policy_association_group"] = group


def _lsp(lines: Lines, tunnel: Lsp) -> Lsp:
    lsp = Lsp()
    _state(lines, lsp)
    while fields(lsp, lines.line, _SETTINGS):
        lines.take(".+")
    if lines.take("PCEP information:"):
        m = lines.require(rf"(?i:plsp-id) (0x[\da-fA-F]+|\d+|{MISSING}), flags: (.+)")
        if not placeholder(m[1]):
            lsp["plsp_id"] = int(m[1], 16 if m[1].startswith("0x") else 10)
        if not placeholder(m[2]):
            lsp["flags"] = _flags(m[2], m[0])
    while fields(lsp, lines.line, _SETTINGS):
        lines.take(".+")
    _paths(lines, lsp)
    if lines.take(r"Event history \(latest first\):"):
        lsp["event_history"] = _history(lines)
    if not lsp:
        raise ValueError(lines.line or "Missing LSP data")
    lsp.update(tunnel)
    return lsp


def _tunnel(lines: Lines, paths: dict[str, Lsp]) -> None:
    # The released result keys the tunnel directly by LSP index.
    tunnel = Lsp()
    if fields(tunnel, lines.line, (r"Color: (?P<n_color>.+)",)):
        lines.take(".+")
    if (m := lines.take(r"Interface Name:\s*(.*)")) and m[1] and not placeholder(m[1]):
        tunnel["interface_name"] = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
    lines.require("LSPs:")
    while m := lines.take(r"LSP\[(\d+)\]:"):
        check_new(paths, m[1], m[0])
        paths[m[1]] = _lsp(lines, tunnel)
    if not paths:
        raise ValueError(lines.line or "Missing LSPs")


# The detail parser reads ordered sections. Keep recognizable rows (including
# damaged ones) for validation and skip unrelated informational lines in place.
_ROW = re.compile(
    r"PCE's tunnel database:|-+$|PCC:|PCC \S+:$|Tunnel Name:|Color:|Interface Name:|"
    r"LSPs:|LSP\[|source \S+, destination |State:|Setup type:|Binding SID:|"
    r"Maximum SID Depth:|"
    r"Preference:|Bandwidth:|Protection type:|Prefix-SID algorithm:|"
    r"PCEP information:|(?i:plsp-id) |LSP Role:|State-sync PCE:|"
    r"LSP is subdelegated to:|"
    r"(?:Reported|Computed|Reverse|Recorded) path:|Computed Time:|Metric type:|"
    r"SID\[|\S+\[\d+\]: [^,]+, Label\b|.+, Label .+, Address|"
    r"Disjoint Group Information:|"
    r"SR Policy Association Group:|Policy Name:|CP Name:|"
    r"Event history |Time\s+Event|\w+\s+\d+ \d+ \d+:\d+:|"
    rf"Symbolic-name:|Peer:|Source:|.+, Sig\.BW:|{MISSING}$"
)


@register(OS.CISCO_IOSXR, "show pce lsp detail")
class ShowPceLspDetailParser(BaseParser[Tunnels, "ShowPceLspDetailResultWithNulls"]):
    """Read show pce lsp detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Tunnels:
        """Parse the command output."""
        lines = Lines(
            "\n".join(line for line in output.splitlines() if _ROW.match(line.strip()))
        )
        lines.require("PCE's tunnel database:")
        lines.require("-+")
        result: Tunnels = {}
        while lines.line:
            pcc = lines.require(rf"PCC ({IP_ADDRESS}):")
            tunnels = result.setdefault(pcc[1], {})
            while name := lines.take(r"Tunnel Name:\s+(.+)"):
                paths = tunnels.setdefault(name[1], {})
                _tunnel(lines, paths)
            if not tunnels:
                raise ValueError(lines.line or pcc[0])
        if not result:
            raise ValueError("Missing PCE tunnels")
        return result

"""Parse IOS-XR show pce lsp detail."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers
from ._mpls import IP_ADDRESS, binding_sid
from .show_pce_lsp import Lsp as BaseLsp, LspIndex, PccAddress, TunnelName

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


class Path(TypedDict):
    """Metric and segments of a path."""

    metric_type: str
    accumulated_metric: NotRequired[int]
    sids: NotRequired[dict[SidIndex, Segment]]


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
    reported_path: Path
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


def _path(lines: Lines) -> Path:
    metric = lines.require(rf"Metric type: ([^,]+), Accumulated Metric {NUMBER}")
    path = Path(metric_type=metric[1], **numbers(accumulated_metric=metric[2]))
    while m := lines.take(
        rf"SID\[(\d+)\]: ([^,]+), Label {NUMBER}, "
        rf"Address: local ({IP_ADDRESS}) remote ({IP_ADDRESS})"
    ):
        sids = path.setdefault("sids", {})
        check_new(sids, m[1], m[0])
        sids[m[1]] = Segment(
            sid_type=m[2],
            local_address=m[4],
            remote_address=m[5],
            **numbers(label=m[3]),
        )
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


def _lsp(lines: Lines) -> Lsp:
    lsp = Lsp()
    _state(lines, lsp)
    if lines.take("PCEP information:"):
        m = lines.require(rf"plsp-id {NUMBER}, flags: (.+)")
        if m[1].isdecimal():
            lsp["plsp_id"] = int(m[1])
        if not placeholder(m[2]):
            lsp["flags"] = _flags(m[2], m[0])
    if lines.take("Reported path:") and not lines.take(MISSING):
        lsp["reported_path"] = _path(lines)
    if lines.take("Computed path:") and not lines.take(MISSING):
        lsp["computed_path"] = _path(lines)
    if lines.take("Recorded path:"):
        lines.require(MISSING)
    if lines.take(r"Event history \(latest first\):"):
        lsp["event_history"] = _history(lines)
    return lsp


@register(OS.CISCO_IOSXR, "show pce lsp detail")
class ShowPceLspDetailParser(BaseParser[Tunnels, "ShowPceLspDetailResultWithNulls"]):
    """Read show pce lsp detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Tunnels:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("PCE's tunnel database:")
        lines.require("-+")
        result: Tunnels = {}
        while lines.line:
            pcc = lines.require(rf"PCC ({IP_ADDRESS}):")
            tunnels = result.setdefault(pcc[1], {})
            while name := lines.take(r"Tunnel Name:\s+(.+)"):
                paths = tunnels.setdefault(name[1], {})
                lines.require("LSPs:")
                while m := lines.take(r"LSP\[(\d+)\]:"):
                    check_new(paths, m[1], m[0])
                    paths[m[1]] = _lsp(lines)
                    if not paths[m[1]]:
                        raise ValueError(lines.line or m[0])
                if not paths:
                    raise ValueError(lines.line or name[0])
            if not tunnels:
                raise ValueError(lines.line or pcc[0])
        if not result:
            raise ValueError("Missing PCE tunnels")
        return result

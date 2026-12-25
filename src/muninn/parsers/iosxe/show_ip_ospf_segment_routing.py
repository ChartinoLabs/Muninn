"""Parser for 'show ip ospf segment-routing' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    ADDRESS,
    NUMBER,
    check_key,
    join_wrapped,
    processes,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing import (
        ShowIpOspfSegmentRoutingResultWithNulls,
    )


TopologyName = Annotated[str, SchemaDoc("OSPF topology name.")]
Algorithm = Annotated[str, SchemaDoc("SR algorithm number.")]
MapName = Annotated[str, SchemaDoc("SR map name, such as Connected or Active policy.")]


class TopologyEntry(TypedDict):
    """Segment routing capabilities of a topology."""

    forwarding: NotRequired[str]
    strict_spf: NotRequired[str]


class LabelBlock(TypedDict):
    """Label range and state for an SRGB or SRLB."""

    range_start: NotRequired[int]
    range_end: NotRequired[int]
    state: NotRequired[str]


class NotificationEntry(TypedDict):
    """Map notification registration for one algorithm."""

    state: NotRequired[str]
    handle: NotRequired[str]
    bitmask: NotRequired[str]


class ProcessEntry(TypedDict):
    """Global segment routing state and optional configuration."""

    router_id: str
    global_state: str
    areas: NotRequired[dict[AreaId, dict[TopologyName, TopologyEntry]]]
    as_external: NotRequired[dict[TopologyName, TopologyEntry]]
    sr_attributes: NotRequired[list[str]]
    global_block: NotRequired[LabelBlock]
    local_block: NotRequired[LabelBlock]
    sr_app_client_handle: NotRequired[int]
    notifications: NotRequired[dict[Algorithm, dict[MapName, NotificationEntry]]]
    mpls_client_id: NotRequired[int]
    max_labels_platform: NotRequired[int]
    max_labels_available: NotRequired[int]
    max_labels_uloop_tunnels: NotRequired[int]
    max_labels_ti_lfa_tunnels: NotRequired[int]
    mfi_label_reservation_ack: NotRequired[str]
    bind_retry_timer: NotRequired[str]
    adj_label_bind_retry_timer: NotRequired[str]
    srgb_locks_requested: NotRequired[int]
    srlb_locks_requested: NotRequired[int]
    te_router_id: NotRequired[str]


class ShowIpOspfSegmentRoutingResult(TypedDict):
    """Segment routing status by OSPF process."""

    processes: dict[OspfProcessId, ProcessEntry]


_GLOBAL = re.compile(r"Global segment-routing state: (.+)")
_NAME = re.compile(rf"(AS external|\d+|{IPV4_ADDRESS})\s+(\S+)")
_AREA = re.compile(rf"{_NAME.pattern}(\s+)(\S+)(?:\s+(.+))?")
_NOTIFICATION = re.compile(
    r"SR algo (\d+) (.+) map notifications (.+) \(handle (\S+)\), bitmask (\S+)"
)
_RANGE = re.compile(rf"Range: ({NUMBER}) - ({NUMBER})")
_STATE = re.compile(r"State: (.+)")
_COUNTERS = (
    re.compile(
        rf"Registered with SR App, client handle: (?P<sr_app_client_handle>{NUMBER})"
    ),
    re.compile(rf"Registered with MPLS, client-id: (?P<mpls_client_id>{NUMBER})"),
    re.compile(
        rf"Max labels: platform (?P<max_labels_platform>{NUMBER}), "
        rf"available (?P<max_labels_available>{NUMBER})"
    ),
    re.compile(
        "Max labels pushed by OSPF: uloop tunnels "
        rf"(?P<max_labels_uloop_tunnels>{NUMBER}), "
        rf"TI-LFA tunnels (?P<max_labels_ti_lfa_tunnels>{NUMBER})"
    ),
    re.compile(
        rf"sr-app locks requested: srgb (?P<srgb_locks_requested>{NUMBER}), "
        rf"srlb (?P<srlb_locks_requested>{NUMBER})"
    ),
)
_STATES = (
    re.compile(r"mfi label reservation ack (?P<mfi_label_reservation_ack>.+)"),
    re.compile(r"Bind Retry timer (?P<bind_retry_timer>.+)"),
    re.compile(r"Adj Label Bind Retry timer (?P<adj_label_bind_retry_timer>.+)"),
    re.compile(rf"TE Router ID (?P<te_router_id>{ADDRESS})"),
)


def _add_topology(process: ProcessEntry, match: re.Match[str]) -> None:
    area, name, gap, forwarding, strict = match.groups()
    # Forwarding starts 17 columns after the topology name, Strict SPF 31.
    if len(name + gap) >= 30 and len(gap) > 17:
        strict = match.string[match.start(4) :]
        forwarding = ""
    if area == "AS external":
        entries = process.setdefault("as_external", {})
    else:
        entries = process.setdefault("areas", {}).setdefault(area, {})
    check_key(entries, name, match[0])
    entry: TopologyEntry = {}
    if reported(forwarding):
        entry["forwarding"] = forwarding
    if reported(strict):
        entry["strict_spf"] = strict
    entries[name] = entry


def _block(lines: deque[str], heading: str) -> LabelBlock:
    block: LabelBlock = {}
    if lines and (bounds := _RANGE.fullmatch(lines[0])):
        lines.popleft()
        if reported(bounds[1]):
            block["range_start"] = int(bounds[1])
        if reported(bounds[2]):
            block["range_end"] = int(bounds[2])
    if lines and (match := _STATE.fullmatch(lines[0])):
        lines.popleft()
        if reported(match[1]):
            block["state"] = match[1]
    if not block:
        raise ValueError(
            f"Expected range or state after {heading} {next(iter(lines), '')}"
        )
    return block


def _registration(process: ProcessEntry, line: str) -> None:
    if match := _NOTIFICATION.fullmatch(line):
        algorithm, name, state, handle, bitmask = match.groups()
        maps = process.setdefault("notifications", {}).setdefault(algorithm, {})
        check_key(maps, name, line)
        entry: NotificationEntry = {}
        if reported(state):
            entry["state"] = state
        if reported(handle):
            entry["handle"] = handle
        if reported(bitmask):
            entry["bitmask"] = bitmask
        maps[name] = entry
        return
    for pattern in (*_COUNTERS, *_STATES):
        if match := pattern.fullmatch(line):
            for field, value in match.groupdict().items():
                check_key(process, field, line)
                if not reported(value):
                    continue
                cast(dict[str, object], process)[field] = (
                    int(value) if pattern in _COUNTERS else value
                )
            return
    raise ValueError(f"Unrecognized segment routing row: {line}")


def _process(router: str, rows: list[str]) -> ProcessEntry:
    lines = deque(join_wrapped(rows, _NAME, re.compile(r"\S+\s+\S+")))
    first = lines.popleft() if lines else ""
    if not (state := _GLOBAL.fullmatch(first)):
        raise ValueError(f"Expected global segment-routing state: {first}")
    process: ProcessEntry = {"router_id": router, "global_state": state[1]}
    while lines:
        line = lines.popleft()
        if " ".join(line.split()) in {
            "Segment Routing enabled:",
            "Area Topology name Forwarding Strict SPF",
            "SR Attributes",
            "TEAPP:",
        }:
            continue
        if match := _AREA.fullmatch(line):
            _add_topology(process, match)
        elif line.startswith(("Prefer ", "Do not advertise ")):
            attributes = process.setdefault("sr_attributes", [])
            if line in attributes:
                raise ValueError(f"Duplicate SR attribute: {line}")
            attributes.append(line)
        elif line == "Global Block (SRGB):":
            check_key(process, "global_block", line)
            process["global_block"] = _block(lines, line)
        elif line == "Local Block (SRLB):":
            check_key(process, "local_block", line)
            process["local_block"] = _block(lines, line)
        else:
            _registration(process, line)
    return process


@register(OS.CISCO_IOSXE, "show ip ospf segment-routing")
class ShowIpOspfSegmentRoutingParser(
    BaseParser[
        ShowIpOspfSegmentRoutingResult, "ShowIpOspfSegmentRoutingResultWithNulls"
    ]
):
    """Parse 'show ip ospf segment-routing' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingResult:
        """Parse the OSPF segment-routing output."""
        return {
            "processes": {
                pid: _process(router, rows) for pid, router, rows in processes(output)
            }
        }

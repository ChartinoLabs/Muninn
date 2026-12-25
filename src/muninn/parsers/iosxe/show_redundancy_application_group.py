"""Parse IOS-XE 'show redundancy application group' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_application_group import (
        ShowRedundancyApplicationGroupResultWithNulls,
    )


GroupId = Annotated[str, SchemaDoc("Redundancy group ID.")]


class Faults(TypedDict, total=False):
    """Fault state, runtime priority, and transitions due to faults."""

    runtime_priority: int
    state: str
    switchovers: int
    down_up_state_changes: int


class ProtocolPeer(TypedDict, total=False):
    """Local peer designation or remote peer information."""

    status: str
    address: str
    priority: int
    interface: str


class LogCounters(TypedDict, total=False):
    """RG protocol log counters."""

    role_change_to_active: int
    role_change_to_standby: int
    disable_rg_down_state: int
    disable_rg_shut: int
    ctrl_intf_up: int
    ctrl_intf_down: int
    ctrl_intf_admin_down: int
    reload_local_request: int
    reload_peer_request: int


class Protocol(TypedDict, total=False):
    """Negotiation and peer roles for the group."""

    role: str
    negotiation: str
    priority: int
    state: str
    ctrl_intf_state: str
    active_peer: ProtocolPeer
    standby_peer: ProtocolPeer
    log_counters: LogCounters


class PacketCounters(TypedDict, total=False):
    """Media sequence and traffic counters."""

    packets: int
    bytes: int
    ha_seq: int
    seq_number: int
    packet_loss: int


class MediaPeer(TypedDict, total=False):
    """Active peer in the media context."""

    status: str
    hold_timer: int
    stats: PacketCounters


class MediaContext(TypedDict, total=False):
    """Media timers, authentication, and statistics."""

    ctx_state: str
    protocol_id: str
    media_type: str
    control_interface: str
    current_hello_timer: int
    configured_hello_timer: int
    hold_timer: int
    peer_hello_timer: int
    peer_hold_timer: int
    stats: PacketCounters
    authentication: str
    authentication_failure: int
    reload_peer_tx: int
    reload_peer_rx: int
    resign_tx: int
    resign_rx: int
    active_peer: MediaPeer


class GroupEntry(TypedDict, total=False):
    """Group status with optional fault, protocol, and media sections."""

    group_name: str
    administrative_state: str
    aggregate_operational_state: str
    my_role: str
    peer_role: str
    peer_presence: str
    peer_comm: str
    peer_progression_started: str
    rf_domain: str
    rf_state: str
    peer_rf_state: str
    faults: Faults
    protocol: Protocol
    media_context: MediaContext


class ShowRedundancyApplicationGroupResult(TypedDict):
    """Application redundancy information keyed by group ID."""

    groups: dict[GroupId, GroupEntry]


_HEADINGS = {
    "faults": re.compile(r"Faults states Group (\d+) info:"),
    "group": re.compile(r"Group ID:\s*(\d+)"),
    "protocol": re.compile(r"RG Protocol RG (\d+)"),
    "media_context": re.compile(r"RG Media Context for RG (\d+)"),
}
_LABELS = {
    "group": {
        "Group Name": "group_name",
        "Administrative State": "administrative_state",
        "Aggregate operational state": "aggregate_operational_state",
        "My Role": "my_role",
        "Peer Role": "peer_role",
        "Peer Presence": "peer_presence",
        "Peer Comm": "peer_comm",
        "Peer Progression Started": "peer_progression_started",
        "RF Domain": "rf_domain",
        "RF state": "rf_state",
        "Peer RF state": "peer_rf_state",
    },
    "protocol": {
        "Role": "role",
        "Negotiation": "negotiation",
        "Protocol state": "state",
        "Ctrl Intf(s) state": "ctrl_intf_state",
    },
    "media_context": {
        "Ctx State": "ctx_state",
        "Protocol ID": "protocol_id",
        "Media type": "media_type",
        "Control Interface": "control_interface",
    },
}

# Each capture group in a numeric line corresponds to one field, in order.
_NUMBERS = {
    "faults": (
        (rf"Runtime priority:\s*\[({NUMBER})\]", ("runtime_priority",)),
        (rf"Total # of switchovers due to faults:\s*({NUMBER})", ("switchovers",)),
        (
            rf"Total # of down/up state changes due to faults:\s*({NUMBER})",
            ("down_up_state_changes",),
        ),
    ),
    "protocol": ((rf"Priority:\s*({NUMBER})", ("priority",)),),
    "log_counters": (
        (rf"role change to active:\s*({NUMBER})", ("role_change_to_active",)),
        (rf"role change to standby:\s*({NUMBER})", ("role_change_to_standby",)),
        (
            rf"disable events: rg down state ({NUMBER}), rg shut ({NUMBER})",
            ("disable_rg_down_state", "disable_rg_shut"),
        ),
        (
            rf"ctrl intf events: up ({NUMBER}), down ({NUMBER}), admin_down ({NUMBER})",
            ("ctrl_intf_up", "ctrl_intf_down", "ctrl_intf_admin_down"),
        ),
        (
            rf"reload events: local request ({NUMBER}), peer request ({NUMBER})",
            ("reload_local_request", "reload_peer_request"),
        ),
    ),
    "media_context": (
        (rf"Current Hello timer: ({NUMBER})", ("current_hello_timer",)),
        (
            rf"Configured Hello timer: ({NUMBER}), Hold timer: ({NUMBER})",
            ("configured_hello_timer", "hold_timer"),
        ),
        (
            rf"Peer Hello timer: ({NUMBER}), Peer Hold timer: ({NUMBER})",
            ("peer_hello_timer", "peer_hold_timer"),
        ),
        (rf"Authentication Failure: ({NUMBER})", ("authentication_failure",)),
        (
            rf"Reload Peer: TX ({NUMBER}), RX ({NUMBER})",
            ("reload_peer_tx", "reload_peer_rx"),
        ),
        (rf"Resign: TX ({NUMBER}), RX ({NUMBER})", ("resign_tx", "resign_rx")),
    ),
}
_PACKETS = re.compile(
    rf"Pkts ({NUMBER}), Bytes ({NUMBER}), HA Seq ({NUMBER}), "
    rf"Seq Number ({NUMBER}), Pkt Loss ({NUMBER})"
)
_REMOTE = re.compile(rf"address (\S+), priority ({NUMBER}), intf(?:\s+(\S+))?")


def _protocol_peer(value: str, line: str) -> ProtocolPeer:
    if match := _REMOTE.fullmatch(value):
        peer = ProtocolPeer()
        if not is_unset(match[1]):
            peer["address"] = match[1]
        if not is_unset(match[2]):
            peer["priority"] = int(match[2])
        if match[3] and not is_unset(match[3]):
            peer["interface"] = canonical_interface_name(match[3], os=OS.CISCO_IOSXE)
        return peer
    if value.startswith("address "):
        raise ValueError(f"Invalid peer: {line}")
    return ProtocolPeer(status=value)


def _numbers(keys: tuple[str, ...], match: re.Match[str]) -> dict[str, int]:
    return {
        key: int(value)
        for key, value in zip(keys, match.groups(), strict=True)
        if not is_unset(value)
    }


def _values(section: str, line: str) -> dict[str, object]:
    label, sep, value = line.partition(":")
    key = _LABELS.get(section, {}).get(label.strip())
    if key and sep:
        value = value.strip()
        if is_unset(value):
            return {}
        if key == "control_interface":
            value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        return {key: value}
    for pattern, keys in _NUMBERS.get(section, ()):
        if match := re.fullmatch(pattern, line):
            return dict(_numbers(keys, match))
    return _special_values(section, line)


def _special_values(section: str, line: str) -> dict[str, object]:
    if section == "faults" and (
        match := re.fullmatch(r"RG Faults RG State: (.+)\.", line)
    ):
        return {} if is_unset(match[1]) else {"state": match[1]}
    if section == "protocol" and (
        match := re.fullmatch(r"(Active|Standby) Peer: (.+)", line)
    ):
        if is_unset(match[2]):
            return {}
        peer = _protocol_peer(match[2], line)
        return {match[1].lower() + "_peer": peer} if peer else {}
    if section == "media_context" and re.fullmatch(
        r"(?:\S+ )?Authentication (?:not )?configured", line
    ):
        return {"authentication": line}
    if section in {"media_context", "active_peer"} and (
        match := _PACKETS.fullmatch(line)
    ):
        keys = ("packets", "bytes", "ha_seq", "seq_number", "packet_loss")
        stats = _numbers(keys, match)
        return {"stats": stats} if stats else {}
    raise ValueError(f"Invalid {section} row: {line}")


def _subsection(parent: dict[str, object], key: str, line: str) -> dict[str, object]:
    if key in parent:
        raise ValueError(f"Repeated group section: {line}")
    child: dict[str, object] = {}
    parent[key] = child
    return child


def _parse_section(section: str, fields: dict[str, object], lines: list[str]) -> None:
    for line in lines:
        if section == "protocol" and line == "Log counters:":
            section = "log_counters"
            fields = _subsection(fields, section, line)
        elif section == "media_context" and line == "Stats:":
            continue
        elif section == "media_context" and (
            match := re.fullmatch(
                rf"Active Peer: ([^.]+)(?:\. Hold Timer: ({NUMBER}))?", line
            )
        ):
            section = "active_peer"
            fields = _subsection(fields, section, line)
            if not is_unset(match[1]):
                fields["status"] = match[1]
            if match[2] and not is_unset(match[2]):
                fields["hold_timer"] = int(match[2])
        else:
            values = _values(section, line)
            if fields.keys() & values.keys():
                raise ValueError(f"Repeated group property: {line}")
            fields.update(values)


def _sections(output: str) -> Iterator[tuple[str, str, list[str]]]:
    seen: set[tuple[str, str]] = set()
    lines: list[str] = []
    current = None
    for raw in output_lines(output, r"redundancy application group (?:\d+|all)"):
        line = raw.strip()
        if SEPARATOR_DASH_RE.fullmatch(line):
            continue
        for name, pattern in _HEADINGS.items():
            if match := pattern.fullmatch(line):
                if current and lines:
                    yield *current, lines
                current = (name, match[1])
                if current in seen:
                    raise ValueError(f"Repeated group section: {line}")
                seen.add(current)
                lines = []
                break
        else:
            if current is None:
                raise ValueError(f"Missing group heading: {line}")
            lines.append(line)
    if current and lines:
        yield *current, lines


@register(OS.CISCO_IOSXE, "show redundancy application group all")
@register(
    OS.CISCO_IOSXE,
    r"show redundancy application group (?P<group_id>\d+)",
    doc_template="show redundancy application group <group-id>",
)
class ShowRedundancyApplicationGroupParser(
    BaseParser[
        ShowRedundancyApplicationGroupResult,
        "ShowRedundancyApplicationGroupResultWithNulls",
    ]
):
    """Parse 'show redundancy application group' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyApplicationGroupResult:
        """Attach sections using their printed RG numbers."""
        groups: dict[str, dict[str, object]] = {}
        for section, number, lines in _sections(output):
            group = groups.setdefault(number, {})
            fields = (
                group if section == "group" else _subsection(group, section, lines[0])
            )
            _parse_section(section, fields, lines)
        if not groups:
            raise ValueError("No application groups")
        return {"groups": cast(dict[str, GroupEntry], groups)}

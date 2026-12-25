"""Parse IOS-XE show segment-routing traffic-eng policy all detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER, MplsLines, has_value
from ._segment_routing import PolicyName, check_key, sr_lines
from ._sr_policy import Policy, read_policy

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_traffic_eng_policy_detail import (
        ShowSegmentRoutingTrafficEngPolicyDetailResultWithNulls,
    )

Owner = Annotated[str, SchemaDoc("Policy configuration owner.")]


class OwnerConfig(TypedDict):
    """Binding SID requested by the owner."""

    binding_sid: NotRequired[str]


class Stats(TypedDict, total=False):
    """Output rate and cumulative counters."""

    interval_minutes: int
    output_bits_per_second: int
    output_packets_per_second: int
    packets: int
    bytes: int


class Event(TypedDict):
    """One entry in the ordered policy history."""

    timestamp: str
    client: NotRequired[str]
    event_type: str
    context: str
    value: NotRequired[str]


class PolicyDetail(Policy):
    """SR-TE policy, forwarding information, and history."""

    tunnel_id: NotRequired[int]
    interface_handle: NotRequired[str]
    forwarding_id: NotRequired[int]
    forwarding_handle: NotRequired[str]
    owner_configs: NotRequired[dict[Owner, OwnerConfig]]
    stats: NotRequired[Stats]
    event_history: NotRequired[list[Event]]


class ShowSegmentRoutingTrafficEngPolicyDetailResult(TypedDict):
    """Detailed SR-TE policies by name."""

    policies: dict[PolicyName, PolicyDetail]


def _stats(lines: MplsLines) -> Stats:
    stats = Stats()
    if rate := lines.accept(
        rf"{NUMBER} minute output rate {NUMBER} bits/sec, {NUMBER} packets/sec"
    ):
        if rate[1]:
            stats["interval_minutes"] = int(rate[1])
        if rate[2]:
            stats["output_bits_per_second"] = int(rate[2])
        if rate[3]:
            stats["output_packets_per_second"] = int(rate[3])
    if row := lines.accept(rf"Packets: {NUMBER}\s+Bytes: {NUMBER}"):
        if row[1]:
            stats["packets"] = int(row[1])
        if row[2]:
            stats["bytes"] = int(row[2])
    return stats


def _events(lines: MplsLines) -> list[Event]:
    header = lines.take(r"Timestamp\s+(Client)\s+(Event type)\s+(Context): Value")
    lines.take(r"-+\s+-+\s+-+\s+-+: -+")
    events: list[Event] = []
    while lines.line and not lines.line.startswith("Name: "):
        row = lines.take(r"(\d+-\d+ \d+:\d+:\d+\.\d+)\s+(.+?):(?: (.*))?")
        # Tabs and variable padding occur in older histories. Use column
        # boundaries for a client or event type that fills its entire width.
        parts = re.split(r"\s{2,}|\t", row[2], maxsplit=2)
        if len(parts) != 3 or row.start(2) >= header.start(2):
            client, event, context = header.start(1), header.start(2), header.start(3)
            parts = [
                row[0][client:event],
                row[0][event:context],
                row[0][context : row.end(2)],
            ]
        client_name, event_type, context_name = (part.strip() for part in parts)
        if not event_type or not context_name:
            raise ValueError(f"Invalid event: {row[0]}")
        entry = Event(timestamp=row[1], event_type=event_type, context=context_name)
        if has_value(client_name):
            entry["client"] = client_name
        if has_value(row[3]):
            entry["value"] = row[3]
        events.append(entry)
    return events


def _owners(lines: MplsLines) -> dict[str, OwnerConfig]:
    configs: dict[str, OwnerConfig] = {}
    while owner := lines.accept(r"([^\s:]+)"):
        check_key(configs, owner[1], owner[0])
        config = OwnerConfig()
        if not (sid := lines.accept(r"Binding SID: (.+)")):
            raise ValueError(f"Invalid owner config: {owner[0]} {lines.line}")
        if has_value(sid[1]):
            config["binding_sid"] = sid[1]
        configs[owner[1]] = config
    return configs


def _detail(lines: MplsLines, policy: Policy) -> PolicyDetail:
    detail = PolicyDetail(**policy)
    if row := lines.accept(rf"Tunnel ID: {NUMBER} \(Interface Handle: (\S+)\)"):
        if row[1]:
            detail["tunnel_id"] = int(row[1])
        if has_value(row[2]):
            detail["interface_handle"] = row[2]
    if row := lines.accept(rf"Forwarding-ID: {NUMBER} \((\S+)\)"):
        if row[1]:
            detail["forwarding_id"] = int(row[1])
        if has_value(row[2]):
            detail["forwarding_handle"] = row[2]
    if lines.accept("Per owner configs:"):
        detail["owner_configs"] = _owners(lines)
    if lines.accept("Stats:") and (stats := _stats(lines)):
        detail["stats"] = stats
    if lines.accept("Event history:"):
        detail["event_history"] = _events(lines)
    return detail


@register(
    OS.CISCO_IOSXE,
    r"show segment-routing traffic-eng policy name (?P<name>[^\s|]+) detail",
    doc_template="show segment-routing traffic-eng policy name <name> detail",
)
@register(OS.CISCO_IOSXE, "show segment-routing traffic-eng policy all detail")
class ShowSegmentRoutingTrafficEngPolicyDetailParser(
    BaseParser[
        ShowSegmentRoutingTrafficEngPolicyDetailResult,
        "ShowSegmentRoutingTrafficEngPolicyDetailResultWithNulls",
    ]
):
    """Parse show segment-routing traffic-eng policy all detail on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingTrafficEngPolicyDetailResult:
        """Read policies keyed by their printed names."""
        lines = sr_lines(output)
        policies: dict[str, PolicyDetail] = {}
        while lines.line:
            header = lines.line
            name, policy = read_policy(lines)
            check_key(policies, name, header)
            policies[name] = _detail(lines, policy)
        if not policies:
            raise ValueError("Missing SR-TE policies")
        return {"policies": policies}

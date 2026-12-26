"""Parse IOS-XE show policy-map session out output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._bng import columns
from ._cli import NUMBER
from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_session_out import (
        ShowPolicyMapSessionOutResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("SSS session identifier.")]
ClassMapName = Annotated[str, SchemaDoc("Class map name.")]
PolicyMapName = Annotated[str, SchemaDoc("Output service policy name.")]


class Queueing(TypedDict, total=False):
    """Queue limits and counters."""

    queue_limit_packets: int
    queue_depth: int
    total_drops: int
    no_buffer_drops: int
    pkts_output: int
    bytes_output: int


class Shape(TypedDict, total=False):
    """Configured and target shaping rates."""

    type: str
    cir: int
    bc: int
    be: int
    target_rate: int


class ClassMap(TypedDict):
    """Match criteria and optional class statistics."""

    match_type: str
    match: NotRequired[list[str]]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    interval_seconds: NotRequired[int]
    offered_rate_bps: NotRequired[int]
    drop_rate_bps: NotRequired[int]
    queueing: NotRequired[Queueing]
    shape: NotRequired[Shape]


class ServicePolicy(TypedDict):
    """Classes on a session policy."""

    direction: str
    classes: dict[ClassMapName, ClassMap]


class Session(TypedDict):
    """Output policies attached to the session."""

    service_policies: dict[PolicyMapName, ServicePolicy]


class ShowPolicyMapSessionOutResult(TypedDict):
    """Output policies by SSS session ID."""

    sessions: dict[SessionId, Session]


def _counters(lines: Lines, *patterns: str) -> dict[str, str | int]:
    values: dict[str, str | int] = {}
    for pattern in patterns:
        if row := lines.take(pattern):
            values.update(columns(row, numbers=tuple(row.groupdict())))
    return values


def _queue(lines: Lines) -> Queueing:
    return cast(
        Queueing,
        _counters(
            lines,
            rf"queue limit (?P<queue_limit_packets>{NUMBER}) packets",
            r"\(queue depth/total drops/no-buffer drops\) "
            rf"(?P<queue_depth>{NUMBER})/(?P<total_drops>{NUMBER})"
            rf"/(?P<no_buffer_drops>{NUMBER})",
            rf"\(pkts output/bytes output\) (?P<pkts_output>{NUMBER})"
            rf"/(?P<bytes_output>{NUMBER})",
        ),
    )


def _class(lines: Lines, match_type: str) -> ClassMap:
    stats = _counters(
        lines,
        rf"(?P<packets>{NUMBER}) packets, (?P<bytes>{NUMBER}) bytes",
        rf"(?P<interval_seconds>{NUMBER}) second offered rate "
        rf"(?P<offered_rate_bps>{NUMBER}) bps, "
        rf"drop rate (?P<drop_rate_bps>{NUMBER}) bps",
    )
    entry = cast(ClassMap, stats)
    entry["match_type"] = match_type
    while match := lines.take(r"Match: (.+)"):
        if not is_placeholder(match[1]):
            entry.setdefault("match", []).append(match[1])
    if lines.take("Queueing"):
        entry["queueing"] = _queue(lines)
    if shape := lines.take(
        rf"shape \((?P<type>.+)\) cir (?P<cir>{NUMBER}), "
        rf"bc (?P<bc>{NUMBER}), be (?P<be>{NUMBER})"
    ):
        config = cast(Shape, columns(shape, numbers=("cir", "bc", "be")))
        if (rate := lines.number(r"target shape rate (.+)")) is not None:
            config["target_rate"] = rate
        entry["shape"] = config
    return entry


def _policy(lines: Lines, direction: str) -> ServicePolicy:
    classes: dict[str, ClassMap] = {}
    while row := lines.take(r"Class-map: (\S+) \((.+)\)"):
        add(classes, row[1], _class(lines, row[2]), row[0])
    if not classes:
        raise ValueError(f"Expected session class: {lines.next_line}")
    return ServicePolicy(direction=direction, classes=classes)


@register(OS.CISCO_IOSXE, "show policy-map session out")
class ShowPolicyMapSessionOutParser(
    BaseParser[ShowPolicyMapSessionOutResult, "ShowPolicyMapSessionOutResultWithNulls"]
):
    """Parse show policy-map session out."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapSessionOutResult:
        """Read the reported entries."""
        lines = Lines(output, "show policy-map session out")
        sessions: dict[str, Session] = {}
        while lines.rows:
            row = lines.expect(r"SSS session identifier (\d+) -")
            policies: dict[str, ServicePolicy] = {}
            while header := lines.take(r"Service-policy (\S+): (\S+)"):
                add(policies, header[2], _policy(lines, header[1]), header[0])
            if not policies:
                raise ValueError(f"Expected session policy: {lines.next_line}")
            add(sessions, row[1], Session(service_policies=policies), row[0])
        return ShowPolicyMapSessionOutResult(sessions=sessions)

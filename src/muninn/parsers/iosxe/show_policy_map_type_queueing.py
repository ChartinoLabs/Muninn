"""Parse IOS-XE show policy-map type queueing output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._policy_map_stats import ClassName, PolicyName
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_queueing import (
        ShowPolicyMapTypeQueueingResultWithNulls,
    )

DiscardClass = Annotated[str, SchemaDoc("Discard class in the WRED table.")]


class Thresholds(TypedDict):
    """Reported thresholds and mark probability."""

    min_threshold: NotRequired[int]
    max_threshold: NotRequired[int]
    mark_probability: NotRequired[str]


class Wred(TypedDict):
    """WRED settings by discard class."""

    type: str
    exponential_weight: NotRequired[int]
    discard_classes: dict[DiscardClass, Thresholds]


class Shape(TypedDict):
    """Shaping rate expressed as a percentage or in bits per second."""

    type: str
    cir_percent: NotRequired[int]
    cir_bps: NotRequired[int]


class ClassEntry(TypedDict, total=False):
    """Configured queue actions for one class."""

    priority_level: int
    shape: Shape
    bandwidth_remaining_ratio: int
    queue_limit_bytes: int
    wred: Wred


class PolicyMap(TypedDict):
    """Queueing policy classes."""

    classes: dict[ClassName, ClassEntry]


class ShowPolicyMapTypeQueueingResult(TypedDict):
    """Queueing policies by name."""

    policy_maps: dict[PolicyName, PolicyMap]


def _wred(lines: Lines, kind: str, weight: str | None) -> Wred:
    header = lines.expect(
        r"discard-class\s+min-threshold\s+max-threshold\s+mark-probablity"
    )
    lines.expect("-+")
    classes: dict[str, Thresholds] = {}
    while row := lines.take(r"\d+(?:\s+.+)?"):
        key, low, high, mark = table_fields(row[0], header[0])
        thresholds = Thresholds()
        if any(has_value(v) and not v.isdecimal() for v in (low, high)):
            raise ValueError(f"Invalid threshold: {row[0]}")
        if has_value(low):
            thresholds["min_threshold"] = int(low)
        if has_value(high):
            thresholds["max_threshold"] = int(high)
        if has_value(mark):
            if not re.fullmatch(r"\d+/\d+", mark):
                raise ValueError(f"Invalid mark probability: {row[0]}")
            thresholds["mark_probability"] = mark
        add(classes, key, thresholds, row[0])
    wred = Wred(type=kind, discard_classes=classes)
    if weight:
        wred["exponential_weight"] = int(weight)
    return wred


def _class(lines: Lines) -> ClassEntry:
    entry = ClassEntry()
    if (level := lines.number(r"priority level (.+)")) is not None:
        entry["priority_level"] = level
    if kind := lines.take(r"(\S+) Rate Traffic Shaping"):
        shape = Shape(type=kind[1])
        if rate := lines.take(rf"cir {NUMBER}(%| \(bps\))"):
            if rate[1]:
                key = "cir_percent" if rate[2] == "%" else "cir_bps"
                shape[key] = int(rate[1])
        entry["shape"] = shape
    if (ratio := lines.number(r"bandwidth remaining ratio (.+)")) is not None:
        entry["bandwidth_remaining_ratio"] = ratio
    if (limit := lines.number(r"queue-limit (.+) bytes")) is not None:
        entry["queue_limit_bytes"] = limit
    if wred := lines.take(rf"(\S+) wred, exponential weight {NUMBER}"):
        entry["wred"] = _wred(lines, wred[1], wred[2])
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type queueing (?P<policy_name>[^\s|]+)",
    doc_template="show policy-map type queueing <policy-name>",
)
class ShowPolicyMapTypeQueueingParser(
    BaseParser[
        ShowPolicyMapTypeQueueingResult, "ShowPolicyMapTypeQueueingResultWithNulls"
    ]
):
    """Parse show policy-map type queueing output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeQueueingResult:
        """Read the reported policy-map type queueing data."""
        lines = Lines(command_body(output, r"show policy-map type queueing \S+"))
        policies: dict[str, PolicyMap] = {}
        while lines.rows:
            header = lines.expect(r"Policy Map type queueing (\S+)")
            policy = PolicyMap(classes={})
            while row := lines.take(r"Class (\S+)"):
                add(policy["classes"], row[1], _class(lines), row[0])
            add(policies, header[1], policy, header[0])
        return ShowPolicyMapTypeQueueingResult(policy_maps=policies)

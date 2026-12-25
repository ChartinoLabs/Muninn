"""Parse IOS-XE show policy-map type queueing interface output."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters, join_class_headers
from muninn.parsers.iosxe._policy_map_stats import CLASS_HEADER, ClassName, PolicyName
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_queueing_interface_output import (
        ShowPolicyMapTypeQueueingInterfaceOutputResultWithNulls,
    )

PriorityLevel = Annotated[str, SchemaDoc("Queue priority level.")]


class Queueing(TypedDict, total=False):
    """Queue limit and output counters."""

    queue_limit_bytes: int
    total_drops: int
    bytes_output: int


class Shape(TypedDict):
    """Shaping parameters in the units printed by the interface report."""

    type: str
    cir: NotRequired[int]
    bc: NotRequired[int]
    be: NotRequired[int]
    target_rate: NotRequired[int]


class Priority(TypedDict):
    """Scheduling mode and priority level."""

    type: str
    level: NotRequired[int]


class ClassMap(TypedDict):
    """Queueing class, including its child service policy if present."""

    match_type: str
    packets: NotRequired[int]
    match: NotRequired[list[str]]
    queueing: NotRequired[Queueing]
    shape: NotRequired[Shape]
    priority: NotRequired[Priority]
    child_policy: NotRequired[str]
    child_classes: NotRequired[dict[ClassName, "ClassMap"]]
    child_priority_queues: NotRequired[dict[PriorityLevel, Queueing]]


class ServicePolicy(TypedDict):
    """Output policy and shared priority queues."""

    direction: str
    priority_queues: NotRequired[dict[PriorityLevel, Queueing]]
    classes: NotRequired[dict[ClassName, ClassMap]]


class ShowPolicyMapTypeQueueingInterfaceOutputResult(TypedDict):
    """Output policies with the interface when the heading is present."""

    interface: NotRequired[InterfaceName]
    service_policies: dict[PolicyName, ServicePolicy]


def _queue(lines: Lines) -> Queueing:
    queue = Queueing()
    if (limit := lines.number(r"queue limit (.+) bytes")) is not None:
        queue["queue_limit_bytes"] = limit
    if (drops := lines.number(r"\(total drops\) (.+)")) is not None:
        queue["total_drops"] = drops
    if (sent := lines.number(r"\(bytes output\) (.+)")) is not None:
        queue["bytes_output"] = sent
    return queue


def _priority_queues(lines: Lines) -> dict[str, Queueing]:
    queues: dict[str, Queueing] = {}
    while lines.take("queue stats for all priority classes:"):
        lines.expect("Queueing")
        level = lines.expect(r"priority level (\d+)")
        add(queues, level[1], _queue(lines), level[0])
    return queues


def _shape(lines: Lines) -> Shape | None:
    row = lines.take(rf"shape \((\S+)\) cir ({NUMBER}), bc ({NUMBER}), be ({NUMBER})")
    if not row:
        return None
    shape = Shape(type=row[1], **counters(cir=row[2], bc=row[3], be=row[4]))
    if (rate := lines.number(r"target shape rate (.+)")) is not None:
        shape["target_rate"] = rate
    return shape


def _class(lines: Lines, match_type: str) -> ClassMap:
    entry = ClassMap(match_type=match_type)
    if (packets := lines.number(r"(.+) packets")) is not None:
        entry["packets"] = packets
    while criterion := lines.take(r"Match: (.+)"):
        if has_value(criterion[1]):
            entry.setdefault("match", []).append(criterion[1])
    lines.take("Queueing")
    if queue := _queue(lines):
        entry["queueing"] = queue
    # The priority block can precede or follow shaping.
    if shape := _shape(lines):
        entry["shape"] = shape
    if mode := lines.take(r"Priority: (.+),"):
        entry["priority"] = Priority(type=mode[1])
        if (level := lines.number(r"Priority Level: (.+)")) is not None:
            entry["priority"]["level"] = level
        if "shape" not in entry and (shape := _shape(lines)):
            entry["shape"] = shape
    return entry


def _classes(
    lines: Lines, indents: deque[int], parent_indent: int | None = None
) -> dict[str, ClassMap]:
    classes: dict[str, ClassMap] = {}
    # Some reports are entirely flush left. When the child is indented,
    # stop at the next class at the parent level.
    nested_block = parent_indent is not None and indents and indents[0] > parent_indent
    while indents:
        indent = indents[0]
        if nested_block and indent == parent_indent:
            break
        if not (header := lines.take(CLASS_HEADER)):
            break
        indents.popleft()
        entry = _class(lines, header[2])
        add(classes, header[1], entry, header[0])
        if parent_indent is None and (
            child := lines.take(r"Service-policy queueing\s*:\s*(\S+)")
        ):
            entry["child_policy"] = child[1]
            if queues := _priority_queues(lines):
                entry["child_priority_queues"] = queues
            if nested := _classes(lines, indents, indent):
                entry["child_classes"] = nested
    return classes


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type queueing interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) output",
    doc_template="show policy-map type queueing interface <interface> output",
)
@register(
    OS.CISCO_IOSXE,
    r"show policy-map type queueing interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) output class (?P<class_name>[^\s|]+)",
    doc_template="show policy-map type queueing interface <interface> output "
    "class <class-name>",
)
class ShowPolicyMapTypeQueueingInterfaceOutputParser(
    BaseParser[
        ShowPolicyMapTypeQueueingInterfaceOutputResult,
        "ShowPolicyMapTypeQueueingInterfaceOutputResultWithNulls",
    ]
):
    """Parse show policy-map type queueing interface output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeQueueingInterfaceOutputResult:
        """Read the reported policy-map type queueing interface output data."""
        command = (
            rf"show policy-map type queueing interface {INTERFACE_ARGUMENT} "
            r"output(?: class \S+)?"
        )
        body = join_class_headers(command_body(output, command).expandtabs())
        indents = deque(len(s) for s in re.findall(r"(?m)^([ ]*)Class-map:", body))
        lines = Lines(body)
        result = ShowPolicyMapTypeQueueingInterfaceOutputResult(service_policies={})
        if interface := lines.take(INTERFACE_NAME):
            result["interface"] = canonical_interface_name(
                interface[0], os=OS.CISCO_IOSXE
            )
        header = lines.expect(r"Service-policy queueing (\S+): (\S+)")
        policy = ServicePolicy(direction=header[1])
        if queues := _priority_queues(lines):
            policy["priority_queues"] = queues
        if classes := _classes(lines, indents):
            policy["classes"] = classes
        lines.finish()
        result["service_policies"][header[2]] = policy
        return result

"""Parse Junos 'show interfaces queue <interface>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    InterfaceStatus,
    QueueNumber,
    blocks,
    counters,
    insert,
    lines_for,
    physical_header,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_queue import (
        ShowInterfacesQueueResultWithNulls,
    )


LossPriority = Annotated[str, SchemaDoc("RED packet loss priority.")]


class QueueCounts(TypedDict):
    """Counts and rates in their original units."""

    packets: NotRequired[int]
    rate_pps: NotRequired[int]
    bytes: NotRequired[int]
    rate_bps: NotRequired[int]


class QueueEntry(TypedDict):
    """Traffic and drop counters for one egress queue."""

    forwarding_classes: NotRequired[str]
    queued: NotRequired[QueueCounts]
    transmitted: NotRequired[QueueCounts]
    tail_dropped: NotRequired[QueueCounts]
    red_dropped: NotRequired[QueueCounts]
    red_by_priority: NotRequired[dict[LossPriority, QueueCounts]]


class QueueInterface(InterfaceStatus):
    """Interface queue capacity and detailed queue statistics."""

    interface_index: NotRequired[int]
    snmp_ifindex: NotRequired[int]
    description: NotRequired[str]
    forwarding_classes_supported: NotRequired[int]
    forwarding_classes_in_use: NotRequired[int]
    egress_queues_supported: NotRequired[int]
    egress_queues_in_use: NotRequired[int]
    queues: NotRequired[dict[QueueNumber, QueueEntry]]


class ShowInterfacesQueueResult(TypedDict):
    """Interface queues keyed by physical name and queue number."""

    interfaces: dict[InterfaceName, QueueInterface]


_SUMMARY = (
    (
        r"Interface index: (\S+), SNMP ifIndex: (\S+)",
        ("interface_index", "snmp_ifindex"),
    ),
    (
        r"Forwarding classes: (\S+) supported, (\S+) in use",
        ("forwarding_classes_supported", "forwarding_classes_in_use"),
    ),
    (
        r"Egress queues: (\S+) supported, (\S+) in use",
        ("egress_queues_supported", "egress_queues_in_use"),
    ),
)


def _summary(lines: list[str]) -> tuple[str, QueueInterface]:
    name, state = physical_header(lines[0])
    entry = dict(state)
    for line in lines[1:]:
        if line.startswith("Description: "):
            if populated(value := line.removeprefix("Description: ")):
                insert(entry, "description", value, line)
            continue
        for pattern, keys in _SUMMARY:
            if match := re.fullmatch(pattern, line):
                for key, count in counters(line, list(match.groups()), keys).items():
                    insert(entry, key, count, line)
                break
        else:
            raise ValueError(f"Invalid queue summary: {line}")
    return name, cast(QueueInterface, entry)


def _counts(entry: QueueCounts, kind: str, line: str, match: re.Match[str]) -> None:
    unit = "pps" if kind == "packets" else "bps"
    if match[4] and unit != match[4]:
        raise ValueError(f"Unexpected queue units: {line}")
    values = counters(line, [match[2], match[3] or ""], (kind, f"rate_{unit}"))
    for key, value in values.items():
        insert(cast(dict[str, int], entry), key, value, line)


def _queue(lines: list[str], entry: QueueInterface) -> None:
    header = re.fullmatch(r"Queue: (\d+), Forwarding classes: (.+)", lines[0])
    if not header:
        raise ValueError(f"Invalid queue header: {lines[0]}")
    queue = QueueEntry()
    if populated(header[2]):
        queue["forwarding_classes"] = header[2]
    insert(entry.setdefault("queues", {}), header[1], queue, lines[0])
    current = None
    red_kind = None
    for line in lines[1:]:
        if line in ("Queued:", "Transmitted:"):
            current = QueueCounts()
            insert(cast(dict[str, object], queue), line[:-1].lower(), current, line)
            red_kind = None
            continue
        match = re.fullmatch(r"(.+?)\s*:\s+(\S+)(?:\s+(\S+)\s+(pps|bps))?", line)
        if not match or current is None:
            raise ValueError(f"Invalid queue counter: {line}")
        label = match[1]
        if label in ("Packets", "Bytes"):
            _counts(current, label.lower(), line, match)
        elif label == "Tail-dropped packets":
            _counts(queue.setdefault("tail_dropped", {}), "packets", line, match)
        elif label in ("RED-dropped packets", "RED-dropped bytes"):
            red_kind = label.split()[-1]
            _counts(queue.setdefault("red_dropped", {}), red_kind, line, match)
        elif red_kind and label in ("Low", "Medium-low", "Medium-high", "High"):
            priority = queue.setdefault("red_by_priority", {}).setdefault(label, {})
            _counts(priority, red_kind, line, match)
        else:
            raise ValueError(f"Unexpected queue counter: {line}")


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces queue (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show interfaces queue <interface>",
)
class ShowInterfacesQueueParser(
    BaseParser[ShowInterfacesQueueResult, "ShowInterfacesQueueResultWithNulls"]
):
    """Read show interfaces queue <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesQueueResult:
        """Read each queue below its interface summary."""
        lines = lines_for(output, r"show interfaces queue \S+")
        interfaces: dict[str, QueueInterface] = {}
        for block in blocks(lines, "Physical interface:"):
            sections = blocks(block, "Queue:")
            name, entry = _summary(next(sections))
            insert(interfaces, name, entry, block[0])
            for queue in sections:
                _queue(queue, entry)
        if not interfaces:
            raise ValueError("Missing physical interface")
        return {"interfaces": interfaces}

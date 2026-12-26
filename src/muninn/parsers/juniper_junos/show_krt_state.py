"""Parser for 'show krt state' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    insert_unique,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_krt_state import ShowKrtStateResultWithNulls


class Operations(TypedDict):
    """Queued operations by kind."""

    adds: NotRequired[int]
    changes: NotRequired[int]
    adds_changes: NotRequired[int]
    deletes: NotRequired[int]


QueueName = Annotated[str, SchemaDoc("KRT operation queue or priority.")]


class GeneralState(TypedDict, total=False):
    """Kernel installation job and queue statistics."""

    install_job: str
    operations_queued: int
    routing_table_adds: int
    interface_routes: int
    queues: dict[QueueName, Operations]
    normal_pri_indirects: int
    gmp_gencfg_objects: int
    routing_table_deletes: int
    operations_deferred: int
    operations_canceled: int
    async_queue_entries: int
    async_non_queue_entries: int
    time_until_next_queue_run: int
    routes_learned_from_kernel: int


class RoutingSocketLossage(TypedDict):
    """Routing socket scan timer."""

    time_until_next_scan: NotRequired[int]


class ShowKrtStateResult(TypedDict):
    """Kernel routing state and routing socket lossage."""

    general_state: GeneralState
    routing_socket_lossage: NotRequired[RoutingSocketLossage]


_COUNTER = re.compile(rf"(Adds/Changes|Adds|Changes|Deletes):\s+({COUNT})")
_QUEUE = re.compile(rf"([^:]+?)\s+((?:{_COUNTER.pattern}\s*)+)")


def _queue_counts(m: re.Match[str]) -> Operations:
    counts: dict[str, int] = {}
    for label, number in _COUNTER.findall(m[2]):
        if populated(number):
            insert_unique(counts, label.lower().replace("/", "_"), int(number), m[0])
    return cast(Operations, counts)


def _general(lines: list[str]) -> GeneralState:
    values: dict[str, object] = {}
    queues: dict[str, Operations] = {}
    for line in lines:
        if m := re.fullmatch(r"Install job is (.+)", line):
            insert_unique(values, "install_job", m[1], line)
        elif m := _QUEUE.fullmatch(line):
            insert_unique(queues, m[1], _queue_counts(m), line)
        else:
            label, _, number = line.partition(":")
            key = label.removeprefix("Number of ").lower().replace(" ", "_")
            if (
                key not in GeneralState.__annotations__
                or key in {"install_job", "queues"}
                or not re.fullmatch(COUNT, number.strip())
            ):
                raise ValueError(f"Invalid KRT counter: {line}")
            if populated(number.strip()):
                insert_unique(values, key, int(number), line)
    if queues:
        values["queues"] = queues
    if not values:
        raise ValueError("Missing general state data")
    return cast(GeneralState, values)


@register(OS.JUNIPER_JUNOS, "show krt state")
class ShowKrtStateParser(BaseParser[ShowKrtStateResult, "ShowKrtStateResultWithNulls"]):
    """Parse Junos KRT state output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowKrtStateResult:
        """Read the installation job, operation queues, and scan timer."""
        lines = output_lines(output)
        if lines[0] != "General state:":
            raise ValueError(f"Missing KRT state heading: {lines[0]}")
        if "Routing socket lossage:" not in lines:
            return ShowKrtStateResult(general_state=_general(lines[1:]))
        index = lines.index("Routing socket lossage:")
        tail = lines[index + 1 :]
        if len(tail) != 1 or not (
            timer := re.fullmatch(rf"Time until next scan:\s+({COUNT})", tail[0])
        ):
            raise ValueError(f"Invalid socket lossage: {tail}")
        result = ShowKrtStateResult(general_state=_general(lines[1:index]))
        if populated(timer[1]):
            result["routing_socket_lossage"] = {"time_until_next_scan": int(timer[1])}
        return result

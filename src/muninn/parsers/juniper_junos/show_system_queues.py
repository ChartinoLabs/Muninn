"""Parse Junos 'show system queues' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.juniper_junos._output import (
    counter_row,
    insert,
    interface_name,
    output_lines,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_queues import (
        ShowSystemQueuesResultWithNulls,
    )


ProtocolName = Annotated[str, SchemaDoc("Input protocol queue name.")]


class QueueEntry(TypedDict):
    """Queue depth, limits, and drops."""

    bytes: NotRequired[int]
    max_bytes: NotRequired[int]
    packets: NotRequired[int]
    max_packets: NotRequired[int]
    drops: NotRequired[int]


class ShowSystemQueuesResult(TypedDict):
    """Output queues by interface and input queues by protocol."""

    output_interfaces: NotRequired[dict[InterfaceName, QueueEntry]]
    input_protocols: NotRequired[dict[ProtocolName, QueueEntry]]


_FIELDS = ("bytes", "max_bytes", "packets", "max_packets", "drops")


@register(OS.JUNIPER_JUNOS, "show system queues no-forwarding")
@register(OS.JUNIPER_JUNOS, "show system queues")
class ShowSystemQueuesParser(
    BaseParser[ShowSystemQueuesResult, "ShowSystemQueuesResultWithNulls"]
):
    """Parse Junos input and output queues."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemQueuesResult:
        """Read the two max columns in the units of their queue depths."""
        result = ShowSystemQueuesResult()
        queues = None
        lines = output_lines(
            output, r"show system queues(?: no-forwarding)?", indent=True
        )
        for line in unwrap_names(lines):
            heading = " ".join(line.split())
            if heading == "output interface bytes max packets max drops":
                header = line
                queues = result.setdefault("output_interfaces", {})
            elif heading == "input protocol bytes max packets max drops":
                header = line
                queues = result.setdefault("input_protocols", {})
            elif queues is not None:
                name, values = counter_row(line, header, _FIELDS)
                if queues is result.get("output_interfaces"):
                    name = interface_name(name)
                insert(queues, name, cast(QueueEntry, values), line)
            else:
                raise ValueError(f"Missing queue heading: {line}")
        if not all(result.values()):
            raise ValueError("No queue entries")
        return result

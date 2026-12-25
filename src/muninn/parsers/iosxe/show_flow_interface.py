"""Parse IOS-XE show flow interface output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_interface import ShowFlowInterfaceResultWithNulls

MonitorName = Annotated[str, SchemaDoc("Flow monitor name.")]
Direction = Annotated[str, SchemaDoc("Traffic direction.")]
TrafficType = Annotated[str, SchemaDoc("Traffic type in the traffic label.")]


class Traffic(TypedDict):
    """State or sampler for one traffic type."""

    state: NotRequired[str]
    sampler: NotRequired[str]


class Interface(TypedDict):
    """Flexible NetFlow assignments by monitor, direction, and traffic type."""

    monitors: dict[MonitorName, dict[Direction, dict[TrafficType, Traffic]]]


class ShowFlowInterfaceResult(TypedDict):
    """Flow monitors by interface."""

    interfaces: dict[InterfaceName, Interface]


def _traffic(line: str, entries: dict[str, Traffic]) -> None:
    match = re.fullmatch(r"traffic\(([^)]+)\):\s*(.*)", line)
    if not match or match[1] in entries:
        raise ValueError(f"Invalid or duplicate traffic row: {line}")
    kind, value = match.groups()
    entries[kind] = Traffic()
    if value.startswith("sampler "):
        sampler = value.removeprefix("sampler ").strip()
        if not is_placeholder(sampler):
            entries[kind]["sampler"] = sampler
    elif not is_placeholder(value):
        entries[kind]["state"] = value


def _interface(lines: list[str]) -> Interface:
    entry = Interface(monitors={})
    monitor = None
    traffic = None
    for line in lines:
        if match := re.fullmatch(r"FNF:\s+monitor:\s+(\S+)", line):
            if monitor and traffic is None:
                raise ValueError(f"Missing direction for monitor {monitor}: {line}")
            monitor = match[1]
            traffic = None
        elif monitor and (match := re.fullmatch(r"direction:\s+(\S+)", line)):
            directions = entry["monitors"].setdefault(monitor, {})
            traffic = directions.setdefault(match[1], {})
        elif traffic is not None:
            _traffic(line, traffic)
        else:
            raise ValueError(f"Invalid monitor assignment: {line}")
    if not entry["monitors"] or traffic is None:
        raise ValueError(f"Incomplete monitor assignment: {lines}")
    return entry


@register(OS.CISCO_IOSXE, "show flow interface")
class ShowFlowInterfaceParser(
    BaseParser[ShowFlowInterfaceResult, "ShowFlowInterfaceResultWithNulls"]
):
    """Parse show flow interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFlowInterfaceResult:
        """Extract the reported values."""
        output = command_body(output, r"show flow interface")
        blocks = named_blocks(output.splitlines(), re.compile(r"Interface (\S+)"))
        interfaces: dict[str, Interface] = {}
        for name, lines in blocks.items():
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            if interface in interfaces:
                raise ValueError(f"Duplicate interface: {name}")
            interfaces[interface] = _interface(lines)
        return {"interfaces": interfaces}

"""Parse IOS-XE IP virtual fragment reassembly."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_virtual_reassembly import (
        ShowIpVirtualReassemblyResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("VFR direction on the interface.")]


class Reassembly(TypedDict):
    """Directional VFR configuration and counters."""

    status: str
    max_reassemblies: NotRequired[int]
    max_fragments: NotRequired[int]
    timeout_seconds: NotRequired[int]
    drop_fragments: NotRequired[str]
    current_reassembly_count: NotRequired[int]
    current_fragment_count: NotRequired[int]
    total_reassembly_count: NotRequired[int]
    total_reassembly_timeout_count: NotRequired[int]


class VfrInterface(TypedDict):
    """Directional settings for one interface."""

    directions: dict[Direction, Reassembly]


class ShowIpVirtualReassemblyResult(TypedDict):
    """Virtual fragment reassembly by interface."""

    interfaces: dict[InterfaceName, VfrInterface]


_VFR = r"Virtual Fragment Reassembly \(VFR\)"


def _direction(lines: Lines, entry: Reassembly) -> None:
    if (
        count := lines.number(r"Concurrent reassemblies \(max-reassemblies\): (.+)")
    ) is not None:
        entry["max_reassemblies"] = count
    if (
        count := lines.number(r"Fragments per reassembly \(max-fragments\): (.+)")
    ) is not None:
        entry["max_fragments"] = count
    if (
        count := lines.number(r"Reassembly timeout \(timeout\): (.+) seconds")
    ) is not None:
        entry["timeout_seconds"] = count
    if state := lines.value(r"Drop fragments: (.+)"):
        entry["drop_fragments"] = state
    if (count := lines.number(r"Current reassembly count:\s*(\S+)")) is not None:
        entry["current_reassembly_count"] = count
    if (count := lines.number(r"Current fragment count:\s*(\S+)")) is not None:
        entry["current_fragment_count"] = count
    if (count := lines.number(r"Total reassembly count:\s*(\S+)")) is not None:
        entry["total_reassembly_count"] = count
    if (count := lines.number(r"Total reassembly timeout count:\s*(\S+)")) is not None:
        entry["total_reassembly_timeout_count"] = count


@register(
    OS.CISCO_IOSXE,
    rf"show ip virtual-reassembly (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show ip virtual-reassembly <interface>",
)
class ShowIpVirtualReassemblyParser(
    BaseParser[ShowIpVirtualReassemblyResult, "ShowIpVirtualReassemblyResultWithNulls"]
):
    """Parse IOS-XE IP virtual fragment reassembly."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpVirtualReassemblyResult:
        """Preserve separate input and output counters for the same interface."""
        lines = Lines(
            command_body(output, rf"show ip virtual-reassembly {INTERFACE_ARGUMENT}")
        )
        interfaces: dict[str, VfrInterface] = {}
        while lines.rows:
            header = lines.expect(rf"({INTERFACE_NAME}):")
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            row = lines.expect(rf"{_VFR} is (.+) \[(\S+)\]")
            directions = interfaces.setdefault(name, {"directions": {}})["directions"]
            if row[2] in directions:
                raise ValueError(f"Duplicate VFR direction on {name}: {row[0]}")
            directions[row[2]] = {"status": row[1]}
            _direction(lines, directions[row[2]])
        if not interfaces:
            raise ValueError("Missing interface")
        return {"interfaces": interfaces}

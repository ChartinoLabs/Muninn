"""Parse IOS-XE show ospfv3 <process-id> flood-list output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import NUMBER, insert, parse_processes, reported
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_flood_list import (
        ShowOspfv3FloodListResultWithNulls,
    )


class InterfaceEntry(TypedDict):
    """Flood queue on one interface."""

    queue_length: NotRequired[int]


class FamilyEntry(TypedDict):
    """Flood queues by interface."""

    router_id: str
    interfaces: dict[InterfaceName, InterfaceEntry]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3FloodListResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_QUEUE = re.compile(rf"Interface (\S+), Queue length(?: ({NUMBER}))?")


def _parse_family(lines: list[str]) -> dict[str, dict[str, InterfaceEntry]]:
    interfaces: dict[str, InterfaceEntry] = {}
    for line in lines:
        if not (match := _QUEUE.fullmatch(line)):
            raise ValueError(f"Invalid flood queue: {line}")
        name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
        entry = InterfaceEntry()
        if reported(match[2]):
            entry["queue_length"] = int(match[2])
        insert(interfaces, name, entry, line)
    return {"interfaces": interfaces}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) flood-list",
    doc_template="show ospfv3 <process-id> flood-list",
)
class ShowOspfv3FloodListParser(
    BaseParser[ShowOspfv3FloodListResult, "ShowOspfv3FloodListResultWithNulls"]
):
    """Parse show ospfv3 <process-id> flood-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3FloodListResult:
        """Read the reported ospfv3 flood-list data."""
        return ShowOspfv3FloodListResult(
            processes=parse_processes(output, _parse_family)
        )

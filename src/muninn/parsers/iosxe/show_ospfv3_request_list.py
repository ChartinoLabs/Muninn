"""Parse IOS-XE show ospfv3 <process-id> request-list output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    blocks,
    insert,
    parse_processes,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    LocalInterface,
    NeighborRouterId,
    OspfProcessId,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_request_list import (
        ShowOspfv3RequestListResultWithNulls,
    )


class RequestListEntry(TypedDict):
    """Reported address and request counts for one adjacency."""

    address: NotRequired[str]
    request_list_size: NotRequired[int]
    maximum_list_size: NotRequired[int]


Neighbors = dict[LocalInterface, dict[NeighborRouterId, RequestListEntry]]


class FamilyEntry(TypedDict):
    """Request lists by local interface and neighbor router ID."""

    router_id: str
    neighbors: Neighbors


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3RequestListResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_NEIGHBOR = re.compile(rf"Neighbor ({IPV4_ADDRESS}), interface (\S+) address (\S+)")
_SIZE = re.compile(rf"Request list size ({NUMBER}), maximum list size ({NUMBER})")


def _parse_family(lines: list[str]) -> dict[str, Neighbors]:
    neighbors: Neighbors = {}
    for header, body in blocks(lines, _NEIGHBOR):
        interface = canonical_interface_name(header[2], os=OS.CISCO_IOSXE)
        entry = RequestListEntry()
        if reported(header[3]):
            entry["address"] = header[3]
        if body:
            if len(body) != 1 or not (size := _SIZE.fullmatch(body[0])):
                raise ValueError(f"Invalid request list for {header[0]}: {body}")
            if reported(size[1]):
                entry["request_list_size"] = int(size[1])
            if reported(size[2]):
                entry["maximum_list_size"] = int(size[2])
        insert(neighbors.setdefault(interface, {}), header[1], entry, header[0])
    return {"neighbors": neighbors}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) request-list",
    doc_template="show ospfv3 <process-id> request-list",
)
class ShowOspfv3RequestListParser(
    BaseParser[ShowOspfv3RequestListResult, "ShowOspfv3RequestListResultWithNulls"]
):
    """Parse show ospfv3 <process-id> request-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3RequestListResult:
        """Read the reported ospfv3 request-list data."""
        return ShowOspfv3RequestListResult(
            processes=parse_processes(output, _parse_family)
        )

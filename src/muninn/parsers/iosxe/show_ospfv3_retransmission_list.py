"""Parse IOS-XE show ospfv3 <process-id> retransmission-list output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import parse_processes
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, LocalInterface, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_retransmission_list import (
        ShowOspfv3RetransmissionListResultWithNulls,
    )


class FamilyEntry(TypedDict):
    """Neighbors by local interface for one address family."""

    router_id: str
    neighbors: dict[LocalInterface, list[str]]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3RetransmissionListResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


def _parse_family(lines: list[str]) -> dict[str, object]:
    neighbors: dict[str, list[str]] = {}
    for line in lines:
        match = re.fullmatch(rf"Neighbor ({IPV4_ADDRESS}), interface (\S+)", line)
        if not match:
            raise ValueError(f"Invalid retransmission list: {line}")
        name = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
        ids = neighbors.setdefault(name, [])
        if match[1] in ids:
            raise ValueError(f"Duplicate neighbor: {line}")
        ids.append(match[1])
    return {"neighbors": neighbors}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) retransmission-list",
    doc_template="show ospfv3 <process-id> retransmission-list",
)
class ShowOspfv3RetransmissionListParser(
    BaseParser[
        ShowOspfv3RetransmissionListResult,
        "ShowOspfv3RetransmissionListResultWithNulls",
    ]
):
    """Parse show ospfv3 <process-id> retransmission-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3RetransmissionListResult:
        """Read the reported ospfv3 <process-id> retransmission-list data."""
        return ShowOspfv3RetransmissionListResult(
            processes=parse_processes(output, _parse_family)
        )

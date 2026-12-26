"""Parse IOS-XE show ospfv3 <process-id> events output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    insert,
    parse_processes,
    read_fields,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, OspfProcessId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_events import (
        ShowOspfv3EventsResultWithNulls,
    )


EventIndex = Annotated[str, SchemaDoc("Printed event number.")]


class EventEntry(TypedDict):
    """An SPF or LSA event."""

    timestamp: str
    action: str
    status: NotRequired[str]
    spf_time_ms: NotRequired[int]
    next_wait_interval_ms: NotRequired[int]
    wait_interval_ms: NotRequired[int]
    area: NotRequired[str]
    reason: NotRequired[str]
    lsa_type: NotRequired[str]
    lsid: NotRequired[str]
    adv_router: NotRequired[str]
    sequence: NotRequired[str]
    age: NotRequired[int]


class FamilyEntry(TypedDict):
    """Events for one address family."""

    router_id: str
    events: dict[EventIndex, EventEntry]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3EventsResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_EVENT = re.compile(r"(\d+)\s+(\S+\s+\d+\s+\d+:\d+:\d+\.\d+):\s+(.+)")
_ACTIONS = (
    re.compile(
        rf"(?P<action>[^,]+), SPF time (?P<spf_time_ms>{NUMBER})ms, "
        rf"next wait-interval (?P<next_wait_interval_ms>{NUMBER})ms"
    ),
    re.compile(rf"(?P<action>[^,]+), wait-interval (?P<wait_interval_ms>{NUMBER})ms"),
    re.compile(
        r"(?P<action>[^,]+), Area (?P<area>\S+), (?P<reason>.+?) "
        rf"LSA type (?P<lsa_type>\S+?)\s*LSID (?P<lsid>{IPV4_ADDRESS}), "
        rf"Adv-Rtr (?P<adv_router>{IPV4_ADDRESS})"
    ),
    re.compile(
        r"(?P<action>\S+) (?P<status>\S+) Type-(?P<lsa_type>\S+) LSA, "
        rf"LSID (?P<lsid>{IPV4_ADDRESS}), Seq# (?P<sequence>\S+), "
        rf"Age (?P<age>{NUMBER}), Area (?P<area>\S+)"
    ),
)
_NUMBERS = frozenset(
    {"spf_time_ms", "next_wait_interval_ms", "wait_interval_ms", "age"}
)


def _parse_family(lines: list[str]) -> dict[str, object]:
    events: dict[str, dict] = {}
    for line in lines:
        match = _EVENT.fullmatch(line)
        entry: dict = {}
        if not match or not read_fields(match[3], entry, _ACTIONS, numbers=_NUMBERS):
            raise ValueError(f"Invalid event: {line}")
        entry["timestamp"] = match[2]
        insert(events, match[1], entry, line)
    return {"events": events}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) events",
    doc_template="show ospfv3 <process-id> events",
)
class ShowOspfv3EventsParser(
    BaseParser[ShowOspfv3EventsResult, "ShowOspfv3EventsResultWithNulls"]
):
    """Parse show ospfv3 <process-id> events."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3EventsResult:
        """Read the reported ospfv3 <process-id> events data."""
        return ShowOspfv3EventsResult(processes=parse_processes(output, _parse_family))

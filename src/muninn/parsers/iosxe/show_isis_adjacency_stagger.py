"""Parse 'show isis adjacency stagger' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    TAG,
    SystemId,
    check_key,
    fields,
    interface,
    lines,
    number,
    read_fields,
    sections,
    table_rows,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import IsisInstance, LocalInterface
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_adjacency_stagger import (
        ShowIsisAdjacencyStaggerResultWithNulls,
    )


class StaggerNeighbor(TypedDict):
    """Synchronization state for one point-to-point neighbor."""

    type: str
    state: NotRequired[str]
    timer_expire: NotRequired[str]
    timer_expire_seconds: NotRequired[int]
    csnp_received: NotRequired[str]
    initial_flood: NotRequired[str]
    request_list_size: NotRequired[int]
    request_list: NotRequired[list[str]]


class StaggerInstance(TypedDict, total=False):
    """Stagger configuration and neighbor counters."""

    adjacency_stagger: str
    init: int
    max: int
    full_or_expired_p2p_neighbors: int
    syncing_p2p_neighbors: int
    neighbors: dict[SystemId, dict[LocalInterface, StaggerNeighbor]]


class ShowIsisAdjacencyStaggerResult(TypedDict):
    """Adjacency staggering by instance tag."""

    tags: dict[IsisInstance, StaggerInstance]


_SETTINGS = (
    (
        r"Adjacency stagger ([^\s:]+)(?:: init (\d+), max (\d+))?",
        "adjacency_stagger init max",
    ),
    (r"Full or expired P2P nbrs: (\d+)", "full_or_expired_p2p_neighbors"),
    (r"Syncing P2P nbrs: (\d+)", "syncing_p2p_neighbors"),
)
_COLUMNS = "System Id Type Interface State Timer CSNP Init ReqList"
_ROW = re.compile(
    rf"(\S+)\s+(\S+)\s+({INTERFACE_NAME})\s+(\S+)\s+"
    rf"(?:({NUMBER}) sec|(\S+))\s+(\S+)\s+(\S+)\s+({NUMBER})"
)


def _neighbor(match: re.Match[str], rows: list[str]) -> StaggerNeighbor:
    entry = StaggerNeighbor(type=match[2])
    fields(
        entry,
        match[0],
        state=match[4],
        timer_expire_seconds=number(match[5]),
        timer_expire=match[6],
        csnp_received=match[7],
        initial_flood=match[8],
        request_list_size=number(match[9]),
    )
    for i, row in enumerate(rows):
        if not i and not row.startswith("Req list: "):
            raise ValueError(f"Invalid stagger row: {row}")
        requests = row.removeprefix("Req list: ").split()
        if not requests or not all(
            re.fullmatch(r"\S+\.\w+-\w+/\d+", item) for item in requests
        ):
            raise ValueError(f"Invalid request list: {row}")
        entry.setdefault("request_list", []).extend(requests)
    return entry


def _instance(rows: list[str]) -> StaggerInstance:
    result = StaggerInstance()
    for i, row in enumerate(rows):
        if " ".join(row.split()) == _COLUMNS:
            if (
                i + 1 >= len(rows)
                or " ".join(rows[i + 1].split()) != "Expire Rcvd Flood size"
            ):
                raise ValueError(f"Invalid timer heading: {rows[i + 1 : i + 2]}")
            result["neighbors"] = {}
            if rows[i + 2 :]:
                columns = [
                    row.index(label)
                    for label in (
                        "System",
                        "Type",
                        "Interface",
                        "State",
                        "Timer",
                        "CSNP",
                        "Init",
                        "ReqList",
                    )
                ]
                data = table_rows(rows[i + 2 :], _ROW, columns)
                for match, details in sections(data, _ROW):
                    entries = result["neighbors"].setdefault(match[1], {})
                    name = interface(match[3])
                    check_key(entries, name, match[0])
                    entries[name] = _neighbor(match, details)
            break
        if not read_fields(result, row, _SETTINGS):
            raise ValueError(f"Invalid adjacency stagger setting: {row}")
    return result


@register(OS.CISCO_IOSXE, "show isis adjacency stagger detail")
@register(OS.CISCO_IOSXE, "show isis adjacency stagger all")
@register(OS.CISCO_IOSXE, "show isis adjacency stagger")
class ShowIsisAdjacencyStaggerParser(
    BaseParser[
        ShowIsisAdjacencyStaggerResult, "ShowIsisAdjacencyStaggerResultWithNulls"
    ]
):
    """Parser for 'show isis adjacency stagger'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisAdjacencyStaggerResult:
        """Parse show isis adjacency stagger output."""
        tags: dict[str, StaggerInstance] = {}
        for header, rows in sections(lines(output), TAG):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _instance(rows)
        if not any(tags.values()):
            raise ValueError("Missing adjacency stagger information")
        return {"tags": tags}

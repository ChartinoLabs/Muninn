"""Parse 'show redundancy detail' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    cells,
    lines,
    match,
    put,
    quantity,
    settings,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_redundancy_detail import (
        ShowRedundancyDetailResultWithNulls,
    )


HistoryIndex = Annotated[str, SchemaDoc("Switchover history index.")]


class Switchover(TypedDict, total=False):
    """Active controllers before and after a switchover."""

    previous_active: str
    current_active: str
    reason: str
    time: str


class Timeouts(TypedDict, total=False):
    """Redundancy timers."""

    keep_alive_timeout_ms: int
    peer_search_timeout_seconds: int


class ShowRedundancyDetailResult(TypedDict, total=False):
    """Redundancy addresses, events, timers, and route count."""

    redundancy_management_ip_address: str
    peer_redundancy_management_ip_address: str
    redundancy_port_ip_address: str
    peer_redundancy_port_ip_address: str
    peer_service_port_ip_address: str
    switchover_history: dict[HistoryIndex, Switchover]
    redundancy_timeout_values: Timeouts
    number_of_routes: int
    routes: list[str]


_LABELS: dict[str, Field] = {
    "Redundancy Management IP Address": "redundancy_management_ip_address",
    "Peer Redundancy Management IP Address": "peer_redundancy_management_ip_address",
    "Redundancy Port IP Address": "redundancy_port_ip_address",
    "Peer Redundancy Port IP Address": "peer_redundancy_port_ip_address",
    "Peer Service Port IP Address": "peer_service_port_ip_address",
}


def _event(rows: list[str], row: str) -> dict:
    if len(rows) < 2:
        raise ValueError(f"Missing switchover details: {row}")
    active = match(r"Previous Active = (.+?), Current Active = (.+)", rows.pop(0))
    event = match(r"Switchover Reason = (.+), Switchover Time = (.+)", rows.pop(0))
    return cells(
        row,
        ("previous_active", "current_active", "reason", "time"),
        (*active.groups(), *event.groups()),
    )


def _timeouts(rows: list[str]) -> dict:
    if not rows:
        raise ValueError("Missing redundancy timers")
    match(r"-{3,}", rows.pop(0))
    timers = []
    while rows and ".." not in rows[0]:
        timers.append(rows.pop(0))
    return settings(
        timers,
        {
            "Keep Alive Timeout": ("keep_alive_timeout_ms", quantity("msecs")),
            "Peer Search Timeout": ("peer_search_timeout_seconds", quantity("secs")),
        },
        separator=":",
    )


@register(OS.CISCO_AIREOS, "show redundancy detail")
class ShowRedundancyDetailParser(
    BaseParser[ShowRedundancyDetailResult, "ShowRedundancyDetailResultWithNulls"]
):
    """Parse 'show redundancy detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyDetailResult:
        """Group switchovers by their printed history index."""
        rows = lines(output)
        result: dict = {}
        fields = []
        while rows:
            row = rows.pop(0)
            if event := re.fullmatch(r"Switchover History\[(\d+)\]:", row.strip()):
                put(
                    result.setdefault("switchover_history", {}),
                    event[1],
                    _event(rows, row),
                    row,
                )
            elif re.fullmatch(r"Redundancy Timeout Values\.+:", row.strip()):
                put(result, "redundancy_timeout_values", _timeouts(rows), row)
            elif row.startswith("Number of Routes"):
                count = settings([row], {"Number of Routes": ("number_of_routes", int)})
                data = table(
                    rows,
                    "Destination Network Netmask Gateway",
                    empty=count.get("number_of_routes", 0) == 0,
                )
                if data:
                    raise ValueError(f"Unexpected route: {data[0]}")
                result.update(count)
                result["routes"] = []
                break
            else:
                fields.append(row)
        result.update(settings(fields, _LABELS))
        if not result:
            raise ValueError("Missing redundancy details")
        return cast(ShowRedundancyDetailResult, result)

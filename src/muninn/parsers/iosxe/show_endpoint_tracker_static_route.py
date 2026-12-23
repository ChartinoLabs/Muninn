"""Parser for 'show endpoint-tracker static-route' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_endpoint_tracker_static_route import (
        ShowEndpointTrackerStaticRouteResultWithNulls,
    )

TrackerName = Annotated[str, SchemaDoc("Endpoint tracker name.")]


class EndpointTrackerStaticRouteRow(TypedDict):
    """One static-route tracker row."""

    tracker_name: str
    status: str
    rtt_msec: NotRequired[int]
    probe_id: int


class ShowEndpointTrackerStaticRouteResult(TypedDict):
    """Schema for 'show endpoint-tracker static-route' parsed output."""

    rows: dict[TrackerName, EndpointTrackerStaticRouteRow]


_ROW_RE = re.compile(
    r"^\s*(?P<name>\S+)\s+(?P<st>UP|DOWN)\s+(?P<rtt>\d+|Timeout)\s+(?P<pid>\d+)\s*$",
    re.I,
)


def _parse_static_route_row(line: str) -> EndpointTrackerStaticRouteRow | None:
    m = _ROW_RE.match(line.rstrip())
    if not m:
        return None
    row = EndpointTrackerStaticRouteRow(
        tracker_name=m.group("name"),
        status=m.group("st").upper(),
        probe_id=int(m.group("pid")),
    )
    # RTT is omitted when the value is "Timeout"
    if m.group("rtt").isdecimal():
        row["rtt_msec"] = int(m.group("rtt"))
    return row


@register(OS.CISCO_IOSXE, "show endpoint-tracker static-route")
class ShowEndpointTrackerStaticRouteParser(
    BaseParser[
        ShowEndpointTrackerStaticRouteResult,
        "ShowEndpointTrackerStaticRouteResultWithNulls",
    ]
):
    """Parser for 'show endpoint-tracker static-route' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowEndpointTrackerStaticRouteResult:
        """Parse 'show endpoint-tracker static-route' output."""
        rows: dict[str, EndpointTrackerStaticRouteRow] = {}
        for line in output.splitlines():
            s = line.strip()
            if not s or s.lower().startswith("tracker name"):
                continue
            if "show endpoint-tracker" in s.lower():
                continue
            row = _parse_static_route_row(line)
            if row:
                rows[row["tracker_name"]] = row
            elif re.search(r"\S\s{2,}\S", s):
                msg = f"Unreadable static-route tracker: {s}"
                raise ValueError(msg)
        if not rows:
            msg = "No endpoint-tracker static-route rows parsed"
            raise ValueError(msg)
        return {"rows": rows}

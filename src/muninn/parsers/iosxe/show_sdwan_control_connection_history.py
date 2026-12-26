"""Parser for 'show sdwan control connection-history' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import (
    PLACEHOLDERS,
    insert,
    read_cells,
    read_heading,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_control_connection_history import (
        ShowSdwanControlConnectionHistoryResultWithNulls,
    )


ErrorCode = Annotated[str, SchemaDoc("Control connection error code.")]


class ControlEvent(TypedDict):
    """One attempt or teardown in the control connection history."""

    peer_type: str
    peer_protocol: str
    peer_system_ip: NotRequired[str]
    site_id: NotRequired[int]
    domain_id: NotRequired[int]
    peer_private_ip: NotRequired[str]
    peer_private_port: NotRequired[int]
    peer_public_ip: NotRequired[str]
    peer_public_port: NotRequired[int]
    local_color: NotRequired[str]
    state: NotRequired[str]
    local_error: NotRequired[str]
    remote_error: NotRequired[str]
    repeat_count: NotRequired[int]
    organization: NotRequired[str]
    downtime: NotRequired[str]


class ShowSdwanControlConnectionHistoryResult(TypedDict):
    """Error descriptions and events in printed order."""

    error_legend: NotRequired[dict[ErrorCode, str]]
    history: list[ControlEvent]


_LEGEND = r"(\S+?)\s*-\s+(.+?)\s{2,}(\S+?)\s*-\s+(.+)"
_FIELDS = {
    "peer_system_ip": "ip",
    "site_id": "number",
    "domain_id": "number",
    "peer_private_ip": "ip",
    "peer_private_port": "number",
    "peer_public_ip": "ip",
    "peer_public_port": "number",
    "local_color": "token",
    "state": "token",
    "local_error": "token",
    "remote_error": "token",
    "repeat_count": "number",
}
_TIMESTAMP = r"\d{4}-\d\d-\d\dT\S+"


def _organization(fields: str, offset: int) -> tuple[str, str]:
    """Use the organization column when earlier cells are blank."""
    parts = re.split(r"(?<!\bnot)\s+", fields, maxsplit=14, flags=re.IGNORECASE)
    if len(parts) >= 14 and not (
        parts[13].isdecimal() or parts[13].lower() in PLACEHOLDERS
    ):
        if len(fields) > offset and fields[offset - 1].isspace():
            return fields[:offset].rstrip(), fields[offset:].strip()
    if len(parts) > 14:
        return fields.removesuffix(parts[14]).rstrip(), parts[14]
    return fields, ""


def _event(rows: deque[str], heading: str) -> ControlEvent:
    line = rows.popleft()
    if rows and re.fullmatch(_TIMESTAMP, rows[0]):
        line += " " + rows.popleft()
    # The timestamp can start in the organization column when the name is absent.
    fields, _, last = line.rpartition(" ")
    timestamp = re.fullmatch(_TIMESTAMP, last)
    if not timestamp:
        fields = line
    offset = heading.index("ORGANIZATION")
    fields, organization = _organization(fields, offset)
    row = re.fullmatch(r"(\S+)\s+(\S+)\s+(?P<cells>.+)", fields)
    if not row or re.search(_TIMESTAMP, organization):
        raise ValueError(f"Invalid control history row: {line}")
    event = cast(ControlEvent, read_cells(row, heading[:offset].rstrip(), _FIELDS))
    event.update(peer_type=row[1], peer_protocol=row[2])
    if organization and organization.lower() not in PLACEHOLDERS:
        event["organization"] = organization
    if timestamp:
        event["downtime"] = last
    return event


@register(OS.CISCO_VIPTELA, "show control connection-history")
@register(OS.CISCO_IOSXE, "show sdwan control connection-history")
class ShowSdwanControlConnectionHistoryParser(
    BaseParser[
        ShowSdwanControlConnectionHistoryResult,
        "ShowSdwanControlConnectionHistoryResultWithNulls",
    ]
):
    """Read control connection-history output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanControlConnectionHistoryResult:
        """Parse control connection-history records."""
        rows = read_rows(output, r"(?:sdwan )?control connection-history")
        result = ShowSdwanControlConnectionHistoryResult(history=[])
        if rows and rows[0] == "Legend for Errors":
            rows.popleft()
            legend: dict[str, str] = {}
            while rows and " ".join(rows[0].split()) != "PEER PEER":
                row = read_row(rows, _LEGEND)
                insert(legend, row[1], row[2], row[0])
                insert(legend, row[3], row[4], row[0])
            result["error_legend"] = legend
        heading = read_heading(
            rows,
            "PEER PEER",
            "PEER PEER PEER SITE DOMAIN PEER PRIVATE PEER PUBLIC LOCAL REMOTE REPEAT",
            "TYPE PROTOCOL SYSTEM IP ID ID PRIVATE IP PORT PUBLIC IP PORT LOCAL COLOR "
            "STATE ERROR ERROR COUNT ORGANIZATION DOWNTIME",
        )
        while rows:
            result["history"].append(_event(rows, heading))
        return result

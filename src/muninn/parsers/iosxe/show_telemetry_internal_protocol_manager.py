"""Parse IOS-XE telemetry protocol manager state and counters."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_internal_protocol_manager import (
        ShowTelemetryInternalProtocolManagerResultWithNulls,
    )


class ShowTelemetryInternalProtocolManagerResult(TypedDict):
    """Protocol manager statistics for a single connection."""

    connection_string: NotRequired[str]
    sockfd: NotRequired[int]
    protocol: NotRequired[str]
    state: NotRequired[str]
    table_id: NotRequired[str]
    profile: NotRequired[str]
    version: NotRequired[str]
    wait_mask: NotRequired[str]
    connection_retries: NotRequired[int]
    send_retries: NotRequired[int]
    pending_events: NotRequired[int]
    session_requests: NotRequired[int]
    session_replies: NotRequired[int]
    source_ip: NotRequired[str]
    bytes_sent: NotRequired[int]
    msgs_sent: NotRequired[int]
    msgs_received: NotRequired[int]
    creation_time: NotRequired[str]
    last_connected_time: NotRequired[str]
    last_disconnect_time: NotRequired[str]
    last_error: NotRequired[str]
    connection_flaps: NotRequired[int]
    last_flap_reason: NotRequired[str]
    keep_alive_timeouts: NotRequired[int]
    last_transport_error: NotRequired[str]


_COUNTERS = {
    "connection_retries",
    "send_retries",
    "pending_events",
    "session_requests",
    "session_replies",
    "bytes_sent",
    "msgs_sent",
    "msgs_received",
    "connection_flaps",
    "keep_alive_timeouts",
}


def _value(key: str, value: str, line: str) -> int | str:
    if key == "sockfd" and re.fullmatch(r"-?\d+", value):
        return int(value)
    if key in _COUNTERS and value.isdecimal():
        return int(value)
    if key == "sockfd" or key in _COUNTERS:
        raise ValueError(f"Invalid protocol manager statistic: {line}")
    return value


@register(
    OS.CISCO_IOSXE,
    r"show telemetry internal protocol (?P<protocol>[^|\s]+) "
    r"manager (?P<peer_ip>[^|\s]+) (?P<port>\d+) "
    r"source-vrf (?P<vrf_id>[^|\s]+) (?P<source_ip>[^|\s]+)",
    doc_template="show telemetry internal protocol <protocol> manager "
    "<peer-ip> <port> source-vrf <vrf-id> <source-ip>",
)
class ShowTelemetryInternalProtocolManagerParser(
    BaseParser[
        ShowTelemetryInternalProtocolManagerResult,
        "ShowTelemetryInternalProtocolManagerResultWithNulls",
    ]
):
    """Parse telemetry protocol manager state and counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryInternalProtocolManagerResult:
        """Read labels without splitting timestamps or errors."""
        fields: dict[str, int | str] = {}
        seen: set[str] = set()
        for line in cli_lines(output):
            if line == "Telemetry protocol manager stats:":
                continue
            match = re.fullmatch(r"([A-Za-z ]+?)(?::\s+)?\s*:\s*(.*)", line)
            if not match:
                raise ValueError(f"Invalid protocol manager row: {line}")
            key = "_".join(match[1].lower().split())
            if key == "con_str":
                key = "connection_string"
            if (
                key in seen
                or key not in ShowTelemetryInternalProtocolManagerResult.__annotations__
            ):
                raise ValueError(f"Unexpected protocol manager row: {line}")
            seen.add(key)
            if not is_placeholder(match[2]):
                fields[key] = _value(key, match[2], line)
        if not fields:
            raise ValueError("No protocol manager statistics")
        return cast(ShowTelemetryInternalProtocolManagerResult, fields)

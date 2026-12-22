"""Parser for 'show ip sla responder' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sla_responder import (
        ShowIpSlaResponderResultWithNulls,
    )

ResponderProtocol = Annotated[
    str, SchemaDoc("Responder protocol, either `udpEcho` or `tcpConnect`.")
]
ListenerAddress = Annotated[str, SchemaDoc("IP address the responder listens on.")]
ListenerPort = Annotated[str, SchemaDoc("Port number the responder listens on.")]


class PermanentResponder(TypedDict):
    """Permanent responder details keyed by protocol, address and port."""

    vrf: NotRequired[str]


_COUNTERS = re.compile(
    r"Number of control( v2)? message received:\s*(\d+)\s+Number of errors:\s*(\d+)"
)
_PROTOCOL = re.compile(r"(udpEcho|tcpConnect) Responder:")
_ENDPOINT = re.compile(r"([\da-fA-F:.]+)\s+(\d+)(?:\s+(\S+))?")


def _parse_details(output: str, result: dict) -> None:
    """Collect each control version and permanent listener independently."""
    protocol = None
    for raw in output.splitlines():
        line = raw.strip()
        if counts := _COUNTERS.fullmatch(line):
            prefix = "control_v2" if counts[1] else "control"
            result[f"{prefix}_messages_received"] = int(counts[2])
            result[f"{prefix}_errors"] = int(counts[3])
        elif header := _PROTOCOL.fullmatch(line):
            protocol = header[1]
        elif protocol and (row := _ENDPOINT.fullmatch(line)):
            listeners = result.setdefault("permanent_responders", {}).setdefault(
                protocol, {}
            )
            listeners.setdefault(row[1], {})[row[2]] = {"vrf": row[3]} if row[3] else {}


class ShowIpSlaResponderResult(TypedDict):
    """Schema for 'show ip sla responder' parsed output."""

    control_messages_received: NotRequired[int]
    control_errors: NotRequired[int]
    control_v2_messages_received: NotRequired[int]
    control_v2_errors: NotRequired[int]
    permanent_responders: NotRequired[
        dict[
            ResponderProtocol,
            dict[ListenerAddress, dict[ListenerPort, PermanentResponder]],
        ]
    ]
    general_responder_enabled: bool
    general_responder_control_port: NotRequired[int]
    general_responder_control_v2_port: NotRequired[int]
    permanent_port_responder_enabled: bool


@register(OS.CISCO_IOSXE, "show ip sla responder")
class ShowIpSlaResponderParser(
    BaseParser[ShowIpSlaResponderResult, "ShowIpSlaResponderResultWithNulls"]
):
    """Parser for 'show ip sla responder' command on IOS-XE.

    Parses the IP SLA responder global status output. The command reports
    two responder modes:

    * General IP SLA Responder, with its control port and (optionally)
      Control V2 port numbers.
    * Permanent Port IP SLA Responder.

    Each mode reports an enabled/disabled status.

    Example output::

        General IP SLA Responder on Control port 1967
                General IP SLA Responder on Control V2 port 1167
        General IP SLA Responder is: Disabled

                Permanent Port IP SLA Responder
        Permanent Port IP SLA Responder is: Disabled
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    _CONTROL_V2_PORT_RE = re.compile(
        r"General IP SLA Responder on Control V2 port (?P<port>\d+)"
    )
    _CONTROL_PORT_RE = re.compile(
        r"General IP SLA Responder on Control port (?P<port>\d+)"
    )
    _GENERAL_STATUS_RE = re.compile(r"General IP SLA Responder is:\s+(?P<status>\S+)")
    _PERMANENT_STATUS_RE = re.compile(
        r"Permanent Port IP SLA Responder is:\s+(?P<status>\S+)"
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSlaResponderResult:
        """Parse 'show ip sla responder' output.

        Args:
            output: Raw CLI output from 'show ip sla responder'.

        Returns:
            Parsed responder configuration and status.

        Raises:
            ValueError: If required responder status lines cannot be found.
        """
        result: dict = {}

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Check Control V2 first since it is a more specific match.
            match = cls._CONTROL_V2_PORT_RE.search(line)
            if match:
                result["general_responder_control_v2_port"] = int(match.group("port"))
                continue

            match = cls._CONTROL_PORT_RE.search(line)
            if match:
                result["general_responder_control_port"] = int(match.group("port"))
                continue

            match = cls._GENERAL_STATUS_RE.search(line)
            if match:
                result["general_responder_enabled"] = (
                    match.group("status").lower() == "enabled"
                )
                continue

            match = cls._PERMANENT_STATUS_RE.search(line)
            if match:
                result["permanent_port_responder_enabled"] = (
                    match.group("status").lower() == "enabled"
                )
                continue

        for required in (
            "general_responder_enabled",
            "permanent_port_responder_enabled",
        ):
            if required not in result:
                msg = f"Missing required field: {required}"
                raise ValueError(msg)

        _parse_details(output, result)
        return cast(ShowIpSlaResponderResult, result)

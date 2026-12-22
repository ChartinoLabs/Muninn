"""Parse IOS-XR show snmp."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_snmp import SnmpWithNulls

HostAddress = Annotated[str, SchemaDoc("Host address or hostname.")]
PortNumber = Annotated[str, SchemaDoc("Destination port number.")]
NotificationKind = Annotated[str, SchemaDoc("SNMP notification type, such as `Trap`.")]


class Destination(TypedDict, total=False):
    """Notification queue statistics."""

    queue_packets: int
    queue_max_length: int
    packets_sent: int
    packets_dropped: int


Destinations = dict[HostAddress, dict[PortNumber, dict[NotificationKind, Destination]]]


class Snmp(TypedDict, total=False):
    """SNMP engine counters and destinations."""

    chassis: str
    packets_input: int
    bad_version_errors: int
    unknown_community_name: int
    illegal_community_operation: int
    encoding_errors: int
    requested_variables: int
    altered_variables: int
    get_request_pdus: int
    get_next_pdus: int
    set_request_pdus: int
    packets_output: int
    too_big_errors: int
    maximum_packet_size: int
    no_such_name_errors: int
    bad_values_errors: int
    general_errors: int
    response_pdus: int
    trap_pdus: int
    logging: str
    hosts: Destinations
    vrfs: dict[VrfName, Destinations]
    informs_sent: int
    informs_retries: int
    informs_pending: int
    informs_dropped: int


_COUNTERS: dict[
    str,
    Literal[
        "packets_input",
        "bad_version_errors",
        "unknown_community_name",
        "illegal_community_operation",
        "encoding_errors",
        "requested_variables",
        "altered_variables",
        "get_request_pdus",
        "get_next_pdus",
        "set_request_pdus",
        "packets_output",
        "no_such_name_errors",
        "bad_values_errors",
        "general_errors",
        "response_pdus",
        "trap_pdus",
    ],
] = {
    "SNMP packets input": "packets_input",
    "Bad SNMP version errors": "bad_version_errors",
    "Unknown community name": "unknown_community_name",
    "Illegal operation for community name supplied": "illegal_community_operation",
    "Encoding errors": "encoding_errors",
    "Number of requested variables": "requested_variables",
    "Number of altered variables": "altered_variables",
    "Get-request PDUs": "get_request_pdus",
    "Get-next PDUs": "get_next_pdus",
    "Set-request PDUs": "set_request_pdus",
    "SNMP packets output": "packets_output",
    "No such name errors": "no_such_name_errors",
    "Bad values errors": "bad_values_errors",
    "General errors": "general_errors",
    "Response PDUs": "response_pdus",
    "Trap PDUs": "trap_pdus",
}
_QUEUE: dict[
    str, Literal["queue_packets", "queue_max_length", "packets_sent", "packets_dropped"]
] = {
    "Number of pkts in Trap Queue": "queue_packets",
    "Maximum length of Trap Queue": "queue_max_length",
    "Number of pkts sent": "packets_sent",
    "Number of pkts dropped": "packets_dropped",
}


_INFORMS: dict[
    str,
    Literal["informs_sent", "informs_retries", "informs_pending", "informs_dropped"],
] = {
    "sent": "informs_sent",
    "retries": "informs_retries",
    "pending": "informs_pending",
    "dropped": "informs_dropped",
}


def _counter(line: str, result: Snmp) -> None:
    count, _, label = line.partition(" ")
    if label.strip() in _COUNTERS:
        result[_COUNTERS[label.strip()]] = int(count)
    elif m := re.fullmatch(r"(\d+) Too big errors \(Maximum packet size (\d+)\)", line):
        result.update(too_big_errors=int(m[1]), maximum_packet_size=int(m[2]))
    elif label.startswith("Too big errors"):
        raise ValueError(f"Malformed SNMP counter: {line}")
    elif line.startswith("Number of Informs "):
        key, _, value = line.removeprefix("Number of Informs ").partition(":")
        if key in _INFORMS and value.strip():
            result[_INFORMS[key]] = int(value)
    elif line.startswith("Chassis: "):
        result["chassis"] = line.partition(":")[2].strip()
    elif line.startswith("SNMP logging: "):
        result["logging"] = line.partition(":")[2].strip()


def _notification_port(line: str, result: Snmp) -> dict[str, Destination]:
    m = re.fullmatch(
        r"Logging to Notification host:\s+(\S+),\s+udp-port:\s+(\d+)(?:-(\S+))?", line
    )
    if not m:
        raise ValueError(f"Invalid notification host: {line}")
    hosts = (
        result.setdefault("vrfs", {}).setdefault(m[3], {})
        if m[3]
        else result.setdefault("hosts", {})
    )
    return hosts.setdefault(m[1], {}).setdefault(m[2], {})


@register(OS.CISCO_IOSXR, "show snmp")
class ShowSnmpParser(BaseParser[Snmp, "SnmpWithNulls"]):
    """Parse show snmp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> Snmp:
        """Read IOS-XR snmp output."""
        result: Snmp = {}
        port: dict[str, Destination] | None = None
        host: Destination | None = None
        output = re.sub(r",\r?\n[ \t]+udp-port:", ", udp-port:", output)
        for raw in output.splitlines():
            line = raw.strip()
            label, _, value = line.partition(":")
            if line.startswith("Logging to Notification host:"):
                port = _notification_port(line, result)
                host = None
            elif port is not None and line.endswith(" Host Statistics"):
                kind = line.removesuffix(" Host Statistics")
                if kind in port:
                    raise ValueError(f"Duplicate notification type: {line}")
                host = port[kind] = {}
            elif line.startswith("Logging to ") or line.endswith(" Statistics"):
                host = port = None
            elif host is not None and label in _QUEUE and value.strip():
                host[_QUEUE[label]] = int(value)
            else:
                _counter(line, result)
        if not result:
            raise ValueError("No SNMP statistics")
        return result

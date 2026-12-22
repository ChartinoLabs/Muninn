"""Parse IOS-XE show snmp."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp import ShowSnmpResultWithNulls

NotificationHost = Annotated[str, SchemaDoc("Host address or hostname.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]

_SETTINGS = {
    "Contact": "contact",
    "Location": "location",
    "SNMP global trap": "global_trap",
    "SNMP logging": "logging",
}
_LIMITS = {
    "too_big": "max_packet_size",
    "input_drops": "input_queue_limit",
    "dispatcher_drops": "dispatcher_queue_limit",
}
_COUNTERS = {
    "SNMP packets input": "packets_input",
    "Bad SNMP version errors": "bad_versions",
    "Unknown community name": "unknown_community",
    "Illegal operation for community name supplied": "illegal_operations",
    "Encoding errors": "encoding_errors",
    "Input queue packet drops": "input_drops",
    "Dispatcher queue packet drops": "dispatcher_drops",
    "SNMP packets output": "packets_output",
    "Too big errors": "too_big",
    "No such name errors": "no_such_name",
    "Bad values errors": "bad_values",
    "General errors": "general_errors",
    "Trap PDUs": "traps",
}


class ShowSnmpResult(TypedDict):
    """Fields reported by show snmp."""

    contact: NotRequired[str]
    location: NotRequired[str]
    global_trap: NotRequired[str]
    logging: NotRequired[str]
    max_packet_size: NotRequired[int]
    input_queue_limit: NotRequired[int]
    dispatcher_queue_limit: NotRequired[int]
    packets_input: NotRequired[int]
    bad_versions: NotRequired[int]
    unknown_community: NotRequired[int]
    illegal_operations: NotRequired[int]
    encoding_errors: NotRequired[int]
    input_drops: NotRequired[int]
    dispatcher_drops: NotRequired[int]
    packets_output: NotRequired[int]
    too_big: NotRequired[int]
    no_such_name: NotRequired[int]
    bad_values: NotRequired[int]
    general_errors: NotRequired[int]
    traps: NotRequired[int]
    notification_drops: NotRequired[dict[NotificationHost, dict[DestinationPort, int]]]


@register(OS.CISCO_IOSXE, r"show snmp")
class ShowSnmpParser(BaseParser[ShowSnmpResult, "ShowSnmpResultWithNulls"]):
    """Parse show snmp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpResult:
        """Extract structured data from the CLI reply."""
        result: dict[str, str | int] = {}
        for line in output.splitlines():
            label, _, value = line.partition(":")
            if label.strip() in _SETTINGS and value.strip():
                result[_SETTINGS[label.strip()]] = value.strip()
            counter = re.match(
                r"\s*(\d+) (.+?)(?: \(Maximum (?:queue|packet) size (\d+)\))?\s*$", line
            )
            if counter and counter[2] in _COUNTERS:
                key = _COUNTERS[counter[2]]
                result[key] = int(counter[1])
                if counter[3] and key in _LIMITS:
                    result[_LIMITS[key]] = int(counter[3])
        if "packets_input" not in result:
            msg = "No SNMP packet statistics found"
            raise ValueError(msg)
        parsed = cast(ShowSnmpResult, result)
        # Multiple subscriptions can share an endpoint. Sum their drops.
        drops: dict[str, dict[str, int]] = {}
        for host, port, count in re.findall(
            r"Logging to (\S+)\.(\d+), [^\n]+ sent, (\d+) dropped", output
        ):
            ports = drops.setdefault(host, {})
            ports[port] = ports.get(port, 0) + int(count)
        if drops:
            parsed["notification_drops"] = drops
        return parsed

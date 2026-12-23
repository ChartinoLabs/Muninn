"""Parser for 'show endpoint-tracker' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_endpoint_tracker import (
        ShowEndpointTrackerResultWithNulls,
    )

RecordName = Annotated[str, SchemaDoc("Endpoint tracker record name.")]
TrackerInterface = Annotated[
    str,
    SchemaDoc(
        "Interface name or colon-separated identifier from the Interface column."
    ),
]

# Data line: interface, record name, status, RTT, probe ID, next hop
_DATA_RE = re.compile(
    r"^(?P<interface>\S+)\s+"
    r"(?P<record_name>\S+)\s+"
    r"(?P<status>Up|Down)\s+"
    r"(?:(?P<address_family>IPv4)\s+)?"
    r"(?P<rtt>\d+|Timeout|-)\s+"
    r"(?P<probe_id>\d+|-)\s+"
    rf"(?P<next_hop>{IPV4_ADDRESS}|-)\s*$",
    re.IGNORECASE,
)

# Header line used to skip the header row
_HEADER_RE = re.compile(r"^Interface\s+Record Name\s+Status")


class EndpointTrackerEntry(TypedDict):
    """Schema for a single endpoint tracker entry."""

    address_family: NotRequired[str]
    status: str
    rtt_msec: NotRequired[int]
    probe_id: NotRequired[int]
    next_hop: NotRequired[str]


class InterfaceTrackersEntry(TypedDict):
    """Schema for endpoint trackers on a specific interface."""

    trackers: dict[RecordName, EndpointTrackerEntry]


class ShowEndpointTrackerResult(TypedDict):
    """Schema for 'show endpoint-tracker' parsed output."""

    interfaces: dict[TrackerInterface, InterfaceTrackersEntry]


@register(OS.CISCO_IOSXE, "show endpoint-tracker")
@register(OS.CISCO_IOS, "show endpoint-tracker")
class ShowEndpointTrackerParser(
    BaseParser[ShowEndpointTrackerResult, "ShowEndpointTrackerResultWithNulls"],
):
    """Parser for 'show endpoint-tracker' on IOS and IOS-XE.

    Parses the endpoint tracker table showing interface, tracker name,
    endpoint, status (Up/Down), RTT, probe ID, and next hop.

    Output is keyed by interface, then tracker (record) name.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowEndpointTrackerResult:
        """Parse 'show endpoint-tracker' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed endpoint tracker entries keyed by interface, then record name.

        Raises:
            ValueError: If a data line cannot be parsed.
        """
        interfaces: dict[str, InterfaceTrackersEntry] = {}

        for line in output.splitlines():
            stripped = line.strip()

            if not stripped or _HEADER_RE.match(stripped):
                continue

            match = _DATA_RE.match(stripped)
            if not match:
                if re.search(r"\S\s{2,}\S", stripped):
                    msg = f"Unreadable endpoint tracker: {stripped}"
                    raise ValueError(msg)
                continue

            raw_interface = match.group("interface")
            interface = canonical_interface_name(raw_interface, os=OS.CISCO_IOS)
            record_name = match.group("record_name")
            status = match.group("status").upper()
            rtt_raw = match.group("rtt")

            entry: EndpointTrackerEntry = {"status": status}

            # A tracker group has "-" for the RTT, probe ID and next hop.
            if match["probe_id"] != "-":
                entry["probe_id"] = int(match["probe_id"])
            if match["next_hop"] != "-":
                entry["next_hop"] = match["next_hop"]

            if family := match.group("address_family"):
                entry["address_family"] = family

            # RTT is omitted when the value is "Timeout"
            if rtt_raw.isdecimal():
                entry["rtt_msec"] = int(rtt_raw)

            if interface not in interfaces:
                interfaces[interface] = {"trackers": {}}

            interfaces[interface]["trackers"][record_name] = entry

        return {"interfaces": interfaces}

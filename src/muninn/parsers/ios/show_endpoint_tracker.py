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

# Prompt or command echo around the table
_ECHO_RE = re.compile(r"\S+[#>]|(?:\S+[#>]\s*)?show endpoint-tracker", re.IGNORECASE)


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


def _build_entry(match: re.Match[str]) -> EndpointTrackerEntry:
    """Build one tracker, leaving out values the CLI did not report."""
    entry: EndpointTrackerEntry = {"status": match["status"].upper()}

    # A tracker group has "-" for the RTT, probe ID and next hop.
    if match["probe_id"] != "-":
        entry["probe_id"] = int(match["probe_id"])
    if match["next_hop"] != "-":
        entry["next_hop"] = match["next_hop"]
    if match["address_family"]:
        entry["address_family"] = match["address_family"]
    # RTT is omitted when the value is "Timeout"
    if match["rtt"].isdecimal():
        entry["rtt_msec"] = int(match["rtt"])
    return entry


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
            ValueError: If a data line cannot be parsed, or if there are no
                trackers and the output is more than the table heading.
        """
        interfaces: dict[str, InterfaceTrackersEntry] = {}
        has_header = False
        unknown = ""

        for line in output.splitlines():
            stripped = line.strip()

            if _HEADER_RE.match(stripped):
                has_header = True
                continue
            if not stripped or _ECHO_RE.fullmatch(stripped):
                continue

            match = _DATA_RE.match(stripped)
            if not match:
                if re.search(r"\S\s{2,}\S", stripped):
                    msg = f"Unreadable endpoint tracker: {stripped}"
                    raise ValueError(msg)
                unknown = unknown or stripped
                continue

            interface = canonical_interface_name(
                match.group("interface"), os=OS.CISCO_IOS
            )
            trackers = interfaces.setdefault(interface, {"trackers": {}})["trackers"]
            trackers[match.group("record_name")] = _build_entry(match)

        if not interfaces and (unknown or not has_header):
            msg = f"No endpoint tracker table found: {unknown}"
            raise ValueError(msg)
        return {"interfaces": interfaces}

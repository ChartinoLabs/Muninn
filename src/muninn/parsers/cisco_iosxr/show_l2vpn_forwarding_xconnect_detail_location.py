"""IOS-XR L2VPN forwarding cross-connect segments."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_forwarding_xconnect_detail_location import (  # noqa: E501
        ResultWithNulls,
    )

XconnectId = Annotated[str, SchemaDoc("Forwarding cross-connect ID.")]
SegmentNumber = Annotated[str, SchemaDoc("Cross-connect segment number.")]


class Counters(TypedDict, total=False):
    """Traffic counts in each direction."""

    received: int
    sent: int


class Statistics(TypedDict, total=False):
    """Traffic counters for a segment."""

    packets: Counters
    bytes: Counters


class Segment(TypedDict, total=False):
    """Local or EVPN segment."""

    type: str
    interface: str
    internal_id: str
    evi: int
    ac_id: int
    status: str
    control_word: str
    statistics: Statistics


class Xconnect(TypedDict):
    """Local attachment and segment details."""

    local_interface: str
    status: NotRequired[str]
    segments: NotRequired[dict[SegmentNumber, Segment]]


class Result(TypedDict):
    """Forwarding entries keyed by cross-connect ID."""

    xconnects: dict[XconnectId, Xconnect]


def _statistics(lines: Lines) -> Statistics:
    stats: Statistics = {}
    for key in ("packets", "bytes"):
        if m := lines.take(rf"{key}: received {NUMBER}, sent {NUMBER}"):
            cast(dict[str, object], stats)[key] = numbers(received=m[1], sent=m[2])
    if not stats:
        raise ValueError(lines.line or "Missing segment statistics")
    return stats


def _segment(lines: Lines) -> Segment:
    m = lines.require(
        rf"([^,]+), (?:Internal ID: (\S+), evi: {NUMBER}, ac-id: {NUMBER}|(\S+)), "
        r"status: (.+)"
    )
    entry = Segment(type=m[1])
    if m[2]:
        if not placeholder(m[2]):
            entry["internal_id"] = m[2]
        if m[3].isdigit():
            entry["evi"] = int(m[3])
        if m[4].isdigit():
            entry["ac_id"] = int(m[4])
    elif not placeholder(m[5]):
        entry["interface"] = canonical_interface_name(m[5], os=OS.CISCO_IOSXR)
    if not placeholder(m[6]):
        entry["status"] = m[6]
    if word := lines.take("Control word (.+)"):
        if not placeholder(word[1]):
            entry["control_word"] = word[1]
    if lines.take("Statistics:"):
        entry["statistics"] = _statistics(lines)
    return entry


@register(
    OS.CISCO_IOSXR,
    (
        r"show l2vpn forwarding xconnect (?P<xconnect>[^\s|]+) "
        r"detail location (?P<location>[^\s|]+)"
    ),
    doc_template="show l2vpn forwarding xconnect <xconnect> detail location <location>",
)
class ShowL2vpnForwardingXconnectDetailLocationParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read L2VPN forwarding cross-connect segments."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(xconnects={})
        while lines.line:
            m = lines.require(
                r"Local interface: (\S+), Xconnect id: (\S+), Status: (.+)"
            )
            check_new(result["xconnects"], m[2], m[0])
            entry = Xconnect(
                local_interface=canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            )
            if not placeholder(m[3]):
                entry["status"] = m[3]
            while segment := lines.take(r"Segment (\d+)"):
                segments = entry.setdefault("segments", {})
                check_new(segments, segment[1], segment[0])
                segments[segment[1]] = _segment(lines)
            result["xconnects"][m[2]] = entry
        if not result["xconnects"]:
            raise ValueError("Missing cross-connects")
        return result

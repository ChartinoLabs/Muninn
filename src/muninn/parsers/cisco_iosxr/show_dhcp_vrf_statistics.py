"""IOS-XR DHCP message statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_dhcp_vrf_statistics import ResultWithNulls

MessageType = Annotated[str, SchemaDoc("DHCP or BOOTP message type.")]


class Counters(TypedDict, total=False):
    """Packet counters for a message type."""

    receive: int
    transmit: int
    drop: int


class Statistics(TypedDict):
    """Statistics for a DHCP role."""

    mode: str
    message_types: dict[MessageType, Counters]


class Result(TypedDict):
    """DHCP statistics grouped by VRF and IP family."""

    vrfs: dict[VrfName, dict[AddressFamily, Statistics]]


def _statistics(lines: Lines, mode: str) -> Statistics:
    lines.require(r"TYPE\s+\|\s+RECEIVE\s+\|\s+TRANSMIT\s+\|\s+DROP\s+\|")
    lines.require("-+")
    stats = Statistics(mode=mode, message_types={})
    while m := lines.take(
        rf"([^\s|]+)\s*\|\s*{NUMBER}?\s*\|\s*{NUMBER}?\s*\|\s*{NUMBER}?\s*\|"
    ):
        check_new(stats["message_types"], m[1], m[0])
        stats["message_types"][m[1]] = cast(
            Counters, numbers(receive=m[2], transmit=m[3], drop=m[4])
        )
    if not stats["message_types"]:
        raise ValueError(lines.line or "Missing DHCP statistics")
    return stats


@register(
    OS.CISCO_IOSXR,
    (
        r"show dhcp vrf (?P<vrf>[^\s|]+) (?P<ip_type>ipv[46]) "
        r"(?P<mode>[^\s|]+) statistics"
    ),
    doc_template="show dhcp vrf <vrf> <ip-type> <mode> statistics",
)
class ShowDhcpVrfStatisticsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read DHCP message statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            m = lines.require(r"DHCP (\S+) (.+) Statistics for VRF (\S+):")
            families = result["vrfs"].setdefault(m[3], {})
            check_new(families, m[1], m[0])
            families[m[1]] = _statistics(lines, m[2])
        if not result["vrfs"]:
            raise ValueError("Missing DHCP statistics")
        return result

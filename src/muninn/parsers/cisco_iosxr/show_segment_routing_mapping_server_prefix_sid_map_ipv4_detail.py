"""Parse IOS-XR show segment-routing mapping-server prefix-sid-map ipv4 detail."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_mapping_server_prefix_sid_map_ipv4_detail import (  # noqa: E501
        ResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """A prefix SID range and its optional upper bounds."""

    sid_index: int
    range: int
    last_prefix: str
    last_sid_index: int
    flags: str


class Result(TypedDict):
    """Mapping server entries by starting IPv4 prefix."""

    prefixes: dict[Prefix, Mapping]


@register(
    OS.CISCO_IOSXR, "show segment-routing mapping-server prefix-sid-map ipv4 detail"
)
class ShowSegmentRoutingMappingServerPrefixSidMapIpv4DetailParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show segment-routing mapping-server prefix-sid-map ipv4 detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("Prefix")
        result = Result(prefixes={})
        while lines.line:
            prefix = lines.require(IPV4_PREFIX)[0]
            check_new(result["prefixes"], prefix, prefix)
            entry = result["prefixes"][prefix] = Mapping(
                **numbers(
                    sid_index=lines.require(rf"SID Index:\s+{NUMBER}")[1],
                    range=lines.require(rf"Range:\s+{NUMBER}")[1],
                )
            )
            last = lines.take(rf"Last Prefix:\s+({IPV4_PREFIX}|{MISSING})")
            if last and not placeholder(last[1]):
                entry["last_prefix"] = last[1]
            index = lines.take(rf"Last SID Index:\s+{NUMBER}")
            if index and index[1].isdecimal():
                entry["last_sid_index"] = int(index[1])
            flags = lines.take(r"Flags:\s*(.*)")
            if flags and flags[1] and not placeholder(flags[1]):
                entry["flags"] = flags[1]
        if not result["prefixes"]:
            raise ValueError("Missing prefix SID mappings")
        return result

"""Parse IOS-XR traceroute."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, without_prompt
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.traceroute import ResultWithNulls


HopNumber = Annotated[str, SchemaDoc("Hop number printed by traceroute.")]


class Hop(TypedDict):
    """Responder and probe results in send order. An asterisk marks a timeout."""

    address: NotRequired[str]
    mpls_labels: NotRequired[list[int]]
    mpls_exp: NotRequired[int]
    rtt_ms: list[int | str]


class Result(TypedDict):
    """Destination and hops along the route."""

    destination: str
    hops: dict[HopNumber, Hop]


_HOP = (
    rf"(\d+)\s+(?:({IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:.]+)\s+|(?=\*(?:\s+\*)*$))"
    r"(?:\[MPLS: Labels? (\d+(?:/\d+)*) Exp (\d+)\]\s+)?"
    r"((?:\d+ msec|\*)(?:\s+(?:\d+ msec|\*))*)"
)


@register(OS.CISCO_IOSXR, "traceroute")
@register(
    OS.CISCO_IOSXR,
    r"traceroute vrf (?P<vrf>[^\s|]+) (?P<address>[^\s|]+)",
    doc_template="traceroute vrf <vrf> <address>",
)
class TracerouteParser(BaseParser[Result, "ResultWithNulls"]):
    """Read traceroute."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        # One transcript ends with an operator's indented note about the MPLS label.
        output = re.sub(
            r"\n-> traceroute to [^\n]+\n\s*\([^\n]+\)\s*\Z", "", without_prompt(output)
        )
        output = re.sub(r"^\s*(?:\S+#[ \t]*)?traceroute\b[^\n]*\n", "", output)
        lines = Lines(output)
        lines.require(r"Type escape sequence to abort\.")
        destination = lines.require(r"Tracing the route to (\S+)")[1]
        result = Result(destination=destination, hops={})
        while lines.line:
            row = lines.require(_HOP)
            check_new(result["hops"], row[1], row[0])
            hop = result["hops"][row[1]] = Hop(
                rtt_ms=[
                    int(t) if t.isdecimal() else t
                    for t in re.findall(r"\d+|\*", row[5])
                ],
            )
            if row[2]:
                hop["address"] = row[2]
            if row[3]:
                hop["mpls_labels"] = [int(label) for label in row[3].split("/")]
                hop["mpls_exp"] = int(row[4])
        if not result["hops"]:
            raise ValueError("Missing traceroute hops")
        return result

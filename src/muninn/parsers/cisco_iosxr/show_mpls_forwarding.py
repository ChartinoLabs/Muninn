"""IOS XR MPLS forwarding table, including ECMP and wrapped VPN aggregates."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, placeholder
from muninn.parsers.cisco_iosxr._forwarding import PREFIX_ROW, TE_ROW, interface
from muninn.parsers.cisco_iosxr._igp_lines import Lines
from muninn.parsers.cisco_iosxr._system_tables import columns, integers
from muninn.parsers.cisco_iosxr.show_mpls_forwarding_interface import LocalLabel
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_forwarding import ForwardingResultWithNulls

TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]


class SegmentRoutingEntry(TypedDict):
    """Forwarding columns for a segment routing label."""

    outgoing_label: NotRequired[str]
    prefix_or_id: str
    outgoing_interface: NotRequired[str]
    next_hop: NotRequired[str]
    bytes_switched: NotRequired[int]


class ForwardingResult(TypedDict, total=False):
    """Next hops by prefix and egress, plus per-VRF aggregate dispositions."""

    segment_routing: dict[LocalLabel, SegmentRoutingEntry]
    prefixes: dict[Prefix, dict[InterfaceName, list[str]]]
    aggregates: dict[VrfName, str]
    tunnels: dict[TunnelId, dict[InterfaceName, list[str]]]


_SR_ROW = re.compile(r"(\d+)\s+(\S+)\s+(SR \S+ \(idx \d+\))\s+(\S+)\s+(\S+)\s+(\S+)")


def _segment_row(line: str, starts: list[int]) -> tuple[str, SegmentRoutingEntry]:
    if match := _SR_ROW.fullmatch(line):
        label, outgoing, prefix, port, hop, count = match.groups()
    else:
        # When a column is blank the remaining fields must not move left.
        label, outgoing, prefix, port, hop, count = columns(line, *starts)
        if (
            not label.isdecimal()
            or not re.fullmatch(r"SR \S+ \(idx \d+\)", prefix)
            or any(" " in cell for cell in (outgoing, port, hop))
        ):
            raise ValueError(line)
    entry = SegmentRoutingEntry(prefix_or_id=prefix)
    if outgoing and not placeholder(outgoing):
        entry["outgoing_label"] = outgoing
    if port and not placeholder(port):
        entry["outgoing_interface"] = interface(port)
    if hop and not placeholder(hop):
        entry["next_hop"] = hop
    if numbers := integers(line, bytes_switched=count):
        entry["bytes_switched"] = numbers["bytes_switched"]
    return label, entry


def _segment_routing(lines: Lines) -> ForwardingResult:
    lines.require(r"Local\s+Outgoing\s+Prefix\s+Outgoing\s+Next Hop\s+Bytes")
    lines.require(r"Label\s+Label\s+or ID\s+Interface\s+Switched")
    separator = lines.require(r"-+(?:\s+-+){5}")[0]
    starts = [m.start() for m in re.finditer(r"-+", separator)][1:]
    labels: dict[str, SegmentRoutingEntry] = {}
    while lines.line:
        line = lines.require(".+")[0]
        label, entry = _segment_row(line, starts)
        check_new(labels, label, line)
        labels[label] = entry
    if not labels:
        raise ValueError("No MPLS forwarding rows")
    return {"segment_routing": labels}


_AGG = re.compile(r"^\d+\s+Aggregate\s+(\S+): Per-VRF Aggr\[V\]\s+(\S+)\s+\d+\s*$")


@register(OS.CISCO_IOSXR, r"show mpls forwarding prefix (?P<prefix>\d[\d./]+)")
@register(OS.CISCO_IOSXR, "show mpls forwarding")
class ShowMplsForwardingParser(
    BaseParser[ForwardingResult, "ForwardingResultWithNulls"]
):
    """Read all next hops, including rows with a blank local label."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ForwardingResult:
        """Group by forwarding destination, egress and next hop."""
        result: ForwardingResult = {}
        unwrapped = re.sub(r"\\\s*\n\s*", " ", output)
        for line in unwrapped.splitlines():
            if agg := _AGG.match(line):
                result.setdefault("aggregates", {})[agg[1]] = agg[2]
                continue
            if match := PREFIX_ROW.match(line):
                group = result.setdefault("prefixes", {})
            elif match := TE_ROW.match(line):
                group = result.setdefault("tunnels", {})
            else:
                continue
            hops = group.setdefault(match[1], {}).setdefault(interface(match[2]), [])
            if match[3] not in hops:
                hops.append(match[3])
        # Preserve the released destination maps for tables containing those rows.
        return result or _segment_routing(Lines(unwrapped))

"""IOS XR MPLS forwarding table, including ECMP and wrapped VPN aggregates."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._forwarding import PREFIX_ROW, TE_ROW, interface
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_forwarding import ForwardingResultWithNulls

TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]


class ForwardingResult(TypedDict, total=False):
    """Next hops by prefix and egress, plus per-VRF aggregate dispositions."""

    prefixes: dict[Prefix, dict[InterfaceName, list[str]]]
    aggregates: dict[VrfName, str]
    tunnels: dict[TunnelId, dict[InterfaceName, list[str]]]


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
        for line in re.sub(r"\\\s*\n\s*", " ", output).splitlines():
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
        if not result:
            raise ValueError("No MPLS forwarding rows")
        return result

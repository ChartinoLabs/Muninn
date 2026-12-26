"""Parse IOS-XE show isis ipv6 fast-reroute ti-lfa fwd-ids output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._isis import NUMBER, fields, number, reported
from muninn.registry import register
from muninn.schema import IsisInstance, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_ipv6_fast_reroute_ti_lfa_fwd_ids import (
        ShowIsisIpv6FastRerouteTiLfaFwdIdsResultWithNulls,
    )


ForwardingId = Annotated[str, SchemaDoc("SRv6 forwarding ID.")]
SidIndex = Annotated[str, SchemaDoc("Index of the compressed SID.")]
Node = Annotated[str, SchemaDoc("Node in the uncompressed SID list.")]


class CompressedSid(TypedDict, total=False):
    """SID and maximum depths."""

    sid: str
    msd_sl: int
    end_pop: int


class NodeSid(TypedDict):
    """Uncompressed SID with its endpoint behavior."""

    node_type: str
    sid: str
    behavior: str
    flavors: str


class CompressedList(TypedDict):
    """Indexed compressed SIDs."""

    sid_count: NotRequired[int]
    sids: dict[SidIndex, CompressedSid]


class UncompressedList(TypedDict):
    """Uncompressed SIDs by node."""

    sid_count: NotRequired[int]
    nodes: dict[Node, NodeSid]


class ForwardingEntry(TypedDict, total=False):
    """Next hop, outgoing interface, and reported SID lists."""

    via: str
    interface: str
    interface_index: int
    compressed: CompressedList
    uncompressed: UncompressedList


class ShowIsisIpv6FastRerouteTiLfaFwdIdsResult(TypedDict):
    """SRv6 forwarding IDs by IS-IS instance."""

    tags: dict[IsisInstance, dict[ForwardingId, ForwardingEntry]]


_FWD = rf"SRv6-Fwd-Id: (\d+) via (\S+) (\S+) \(({NUMBER})\)"
_LIST = rf"(Uncompressed|Compressed) SID List, SID count: ({NUMBER})"


def _compressed(lines: list[str]) -> dict:
    sids: dict = {}
    for line in lines:
        match = re.fullmatch(
            rf"SID\[(\d+)\]: (\S+), MSD SL:({NUMBER}) End-POP:({NUMBER})", line
        )
        if not match:
            raise ValueError(f"Invalid compressed SID: {line}")
        entry = CompressedSid()
        fields(
            entry, line, sid=match[2], msd_sl=number(match[3]), end_pop=number(match[4])
        )
        add(sids, match[1], entry, line)
    return sids


def _nodes(lines: list[str]) -> dict:
    nodes: dict = {}
    for line in lines:
        match = re.fullmatch(r"(\S+) node: (\S+) SID (\S+) (\S+) \((.+)\)", line)
        if not match:
            raise ValueError(f"Invalid node SID: {line}")
        add(
            nodes,
            match[2],
            NodeSid(
                node_type=match[1], sid=match[3], behavior=match[4], flavors=match[5]
            ),
            line,
        )
    return nodes


def _forwarding(lines: list[str]) -> dict:
    entries: dict = {}
    for header, body in blocks(lines, _FWD):
        entry: dict = {}
        fields(entry, header[0], via=header[2], interface_index=number(header[4]))
        if reported(header[3]):
            entry["interface"] = canonical_interface_name(header[3], os=OS.CISCO_IOSXE)
        for group, rows in blocks(body, _LIST):
            data: dict = {}
            fields(data, group[0], sid_count=number(group[2]))
            if group[1] == "Compressed":
                data["sids"] = _compressed(rows)
            else:
                data["nodes"] = _nodes(rows)
            add(entry, group[1].lower(), data, group[0])
        add(entries, header[1], entry, header[0])
    return entries


@register(
    OS.CISCO_IOSXE,
    r"show isis ipv6 fast-reroute ti-lfa fwd-ids (?P<fwd_id>\d+)",
    doc_template="show isis ipv6 fast-reroute ti-lfa fwd-ids <fwd-id>",
)
@register(OS.CISCO_IOSXE, "show isis ipv6 fast-reroute ti-lfa fwd-ids")
class ShowIsisIpv6FastRerouteTiLfaFwdIdsParser(
    BaseParser[
        ShowIsisIpv6FastRerouteTiLfaFwdIdsResult,
        "ShowIsisIpv6FastRerouteTiLfaFwdIdsResultWithNulls",
    ]
):
    """Parse show isis ipv6 fast-reroute ti-lfa fwd-ids."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisIpv6FastRerouteTiLfaFwdIdsResult:
        """Read the reported isis ipv6 fast-reroute ti-lfa fwd-ids data."""
        result = ShowIsisIpv6FastRerouteTiLfaFwdIdsResult(tags={})
        output = re.sub(r"(SRv6-Fwd-Id: \d+ via \S+)\s+(\S+)\s+\(", r"\1 \2 (", output)
        for header, body in blocks(cli_lines(output), r"Tag (\S+):"):
            add(result["tags"], header[1], _forwarding(body), header[0])
        if not result["tags"]:
            raise ValueError("Missing IS-IS tags")
        return result
